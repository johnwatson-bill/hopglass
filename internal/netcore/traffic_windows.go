//go:build windows

package netcore

import (
	"encoding/binary"
	"fmt"
	"net"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	procGetIfTable2         = modIphlpapi.NewProc("GetIfTable2")
	procGetExtendedTcpTable = modIphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable = modIphlpapi.NewProc("GetExtendedUdpTable")
)

// MIB_IF_ROW2 exact layout on Windows x64 (1352 bytes).
// Reference: netioapi.h (IF_MAX_STRING_SIZE=256, IF_MAX_PHYS_ADDRESS_LENGTH=32).
type mibIfRow2 struct {
	InterfaceLuid               uint64
	InterfaceIndex              uint32
	InterfaceGuid               windows.GUID
	Alias                       [257]uint16
	Description                 [257]uint16
	PhysicalAddressLength       uint32
	PhysicalAddress             [32]byte
	PermanentPhysicalAddress    [32]byte
	Mtu                         uint32
	Type                        uint32
	TunnelType                  uint32
	MediaType                   uint32
	PhysicalMediumType          uint32
	AccessType                  uint32
	DirectionType               uint32
	InterfaceAndOperStatusFlags byte
	_                           [3]byte
	OperStatus                  uint32
	AdminStatus                 uint32
	MediaConnectState           uint32
	NetworkGuid                 windows.GUID
	ConnectionType              uint32
	_                           uint32
	TransmitLinkSpeed           uint64
	ReceiveLinkSpeed            uint64
	InOctets                    uint64
	InUcastPkts                 uint64
	InNUcastPkts                uint64
	InDiscards                  uint64
	InErrors                    uint64
	InUnknownProtos             uint64
	InUcastOctets               uint64
	InMulticastOctets           uint64
	InBroadcastOctets           uint64
	OutOctets                   uint64
	OutUcastPkts                uint64
	OutNUcastPkts               uint64
	OutDiscards                 uint64
	OutErrors                   uint64
	OutUcastOctets              uint64
	OutMulticastOctets          uint64
	OutBroadcastOctets          uint64
	OutQLen                     uint64
}

type mibIfTable2 struct {
	NumEntries uint32
	_          uint32
	Table      [1]mibIfRow2
}

// ListAdapterTraffic reads 64-bit byte & packet counters for all Windows interfaces via GetIfTable2.
func ListAdapterTraffic() ([]AdapterTrafficStats, error) {
	var tbl *mibIfTable2
	r, _, _ := procGetIfTable2.Call(uintptr(unsafe.Pointer(&tbl)))
	if r != 0 {
		return nil, fmt.Errorf("GetIfTable2 failed: %d", r)
	}
	if tbl == nil {
		return nil, nil
	}
	defer procFreeMibTable.Call(uintptr(unsafe.Pointer(tbl)))

	n := int(tbl.NumEntries)
	rows := unsafe.Slice(&tbl.Table[0], n)
	out := make([]AdapterTrafficStats, 0, n)
	for i := range rows {
		row := &rows[i]
		// Skip software loopback (24) and NDIS/WFP filter miniports (bit 1 = FilterInterface)
		if row.Type == 24 || (row.InterfaceAndOperStatusFlags&0x02) != 0 {
			continue
		}
		alias := windows.UTF16ToString(row.Alias[:])
		if alias == "" {
			continue
		}
		link := row.ReceiveLinkSpeed
		if row.TransmitLinkSpeed > link {
			link = row.TransmitLinkSpeed
		}
		// Windows reports ^uint64(0) when link speed is unknown
		if link > 1000_000_000_000 {
			link = 0
		}
		out = append(out, AdapterTrafficStats{
			IfIndex:      row.InterfaceIndex,
			Alias:        alias,
			Description:  windows.UTF16ToString(row.Description[:]),
			IsUp:         row.OperStatus == windows.IfOperStatusUp,
			LinkSpeedBps: link,
			InOctets:     row.InOctets,
			OutOctets:    row.OutOctets,
			InPackets:    row.InUcastPkts + row.InNUcastPkts,
			OutPackets:   row.OutUcastPkts + row.OutNUcastPkts,
			Errors:       row.InErrors + row.OutErrors,
			Discards:     row.InDiscards + row.OutDiscards,
		})
	}
	return out, nil
}

type mibTCPRowOwnerPID struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPid  uint32
}

type mibUDPRowOwnerPID struct {
	LocalAddr uint32
	LocalPort uint32
	OwningPid uint32
}

func ntohsPort(p uint32) uint16 {
	var b [2]byte
	b[0] = byte(p & 0xFF)
	b[1] = byte((p >> 8) & 0xFF)
	return binary.BigEndian.Uint16(b[:])
}

func tcpStateString(st uint32) string {
	switch st {
	case 1:
		return "CLOSED"
	case 2:
		return "LISTEN"
	case 3:
		return "SYN_SENT"
	case 4:
		return "SYN_RCVD"
	case 5:
		return "ESTABLISHED"
	case 6:
		return "FIN_WAIT1"
	case 7:
		return "FIN_WAIT2"
	case 8:
		return "CLOSE_WAIT"
	case 9:
		return "CLOSING"
	case 10:
		return "LAST_ACK"
	case 11:
		return "TIME_WAIT"
	case 12:
		return "DELETE_TCB"
	default:
		return fmt.Sprintf("STATE_%d", st)
	}
}

func buildPIDNameMap() map[uint32]string {
	m := map[uint32]string{0: "System Idle", 4: "System"}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return m
	}
	defer windows.CloseHandle(snap)

	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		return m
	}
	for {
		m[pe.ProcessID] = windows.UTF16ToString(pe.ExeFile[:])
		if err := windows.Process32Next(snap, &pe); err != nil {
			break
		}
	}
	return m
}

// ListConnections returns all IPv4 TCP connections/listeners and UDP listeners with owning process names.
func ListConnections() ([]ConnectionEntry, error) {
	pids := buildPIDNameMap()
	var out []ConnectionEntry

	// 1. TCP Table (AF_INET = 2, TCP_TABLE_OWNER_PID_ALL = 5)
	var tcpSize uint32 = 32768
	var tcpBuf []byte
	for i := 0; i < 4; i++ {
		tcpBuf = make([]byte, tcpSize)
		r, _, _ := procGetExtendedTcpTable.Call(
			uintptr(unsafe.Pointer(&tcpBuf[0])),
			uintptr(unsafe.Pointer(&tcpSize)),
			1, // sort
			uintptr(windows.AF_INET),
			5, // TCP_TABLE_OWNER_PID_ALL
			0,
		)
		if r == 0 {
			break
		}
		if r != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
			tcpBuf = nil
			break
		}
	}
	if len(tcpBuf) >= 4 {
		cnt := int(binary.LittleEndian.Uint32(tcpBuf[:4]))
		rowSz := int(unsafe.Sizeof(mibTCPRowOwnerPID{}))
		for i := 0; i < cnt && 4+(i+1)*rowSz <= len(tcpBuf); i++ {
			row := (*mibTCPRowOwnerPID)(unsafe.Pointer(&tcpBuf[4+i*rowSz]))
			lIP := uint32ToIPv4(row.LocalAddr).String()
			lPort := ntohsPort(row.LocalPort)
			rIP := uint32ToIPv4(row.RemoteAddr).String()
			rPort := ntohsPort(row.RemotePort)
			state := tcpStateString(row.State)
			rem := fmt.Sprintf("%s:%d", rIP, rPort)
			if row.State == 2 || (row.RemoteAddr == 0 && rPort == 0) {
				rem = "*:*"
			}
			pName := pids[row.OwningPid]
			if pName == "" {
				pName = fmt.Sprintf("PID %d", row.OwningPid)
			}
			out = append(out, ConnectionEntry{
				Proto:       "TCP",
				LocalAddr:   fmt.Sprintf("%s:%d", lIP, lPort),
				RemoteAddr:  rem,
				State:       state,
				PID:         row.OwningPid,
				ProcessName: pName,
			})
		}
	}

	// 2. UDP Table (AF_INET = 2, UDP_TABLE_OWNER_PID = 1)
	var udpSize uint32 = 16384
	var udpBuf []byte
	for i := 0; i < 4; i++ {
		udpBuf = make([]byte, udpSize)
		r, _, _ := procGetExtendedUdpTable.Call(
			uintptr(unsafe.Pointer(&udpBuf[0])),
			uintptr(unsafe.Pointer(&udpSize)),
			1,
			uintptr(windows.AF_INET),
			1, // UDP_TABLE_OWNER_PID
			0,
		)
		if r == 0 {
			break
		}
		if r != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
			udpBuf = nil
			break
		}
	}
	if len(udpBuf) >= 4 {
		cnt := int(binary.LittleEndian.Uint32(udpBuf[:4]))
		rowSz := int(unsafe.Sizeof(mibUDPRowOwnerPID{}))
		for i := 0; i < cnt && 4+(i+1)*rowSz <= len(udpBuf); i++ {
			row := (*mibUDPRowOwnerPID)(unsafe.Pointer(&udpBuf[4+i*rowSz]))
			lIP := uint32ToIPv4(row.LocalAddr).String()
			lPort := ntohsPort(row.LocalPort)
			pName := pids[row.OwningPid]
			if pName == "" {
				pName = fmt.Sprintf("PID %d", row.OwningPid)
			}
			out = append(out, ConnectionEntry{
				Proto:       "UDP",
				LocalAddr:   fmt.Sprintf("%s:%d", lIP, lPort),
				RemoteAddr:  "*:*",
				State:       "LISTEN",
				PID:         row.OwningPid,
				ProcessName: pName,
			})
		}
	}

	sortConnections(out)
	return out, nil
}

// Unused helper guard for net package import symmetry
var _ = net.IPv4zero
