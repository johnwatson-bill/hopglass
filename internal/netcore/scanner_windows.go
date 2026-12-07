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
	procSendARP     = modIphlpapi.NewProc("SendARP")
	procGetIpNetTbl = modIphlpapi.NewProc("GetIpNetTable")
)

// SendARPProbe resolves the L2 MAC address of a local IPv4 address using Windows SendARP.
func SendARPProbe(dstIP, srcIP net.IP) (string, bool) {
	dst := ipv4ToUint32(dstIP)
	src := uint32(0)
	if srcIP != nil {
		src = ipv4ToUint32(srcIP)
	}
	var mac [8]byte
	macLen := uint32(6)
	r, _, _ := procSendARP.Call(
		uintptr(dst),
		uintptr(src),
		uintptr(unsafe.Pointer(&mac[0])),
		uintptr(unsafe.Pointer(&macLen)),
	)
	if r != 0 || macLen < 6 {
		return "", false
	}
	return fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]), true
}

type mibIPNetRow struct {
	Index       uint32
	PhysAddrLen uint32
	PhysAddr    [8]byte
	Addr        uint32
	Type        uint32
}

// ListARPTable reads the Windows IPv4 ARP Neighbor Table.
func ListARPTable() ([]ARPEntry, error) {
	ifaces, _ := ListInterfaces()
	idxName := make(map[uint32]string, len(ifaces))
	for _, inf := range ifaces {
		idxName[inf.Index] = inf.Name
	}

	var size uint32 = 16384
	var buf []byte
	for i := 0; i < 4; i++ {
		buf = make([]byte, size)
		r, _, _ := procGetIpNetTbl.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 1)
		if r == 0 {
			break
		}
		if r != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
			return nil, fmt.Errorf("GetIpNetTable failed: %d", r)
		}
	}
	if len(buf) < 4 {
		return nil, nil
	}

	count := int(binary.LittleEndian.Uint32(buf[:4]))
	rowSz := int(unsafe.Sizeof(mibIPNetRow{}))
	out := make([]ARPEntry, 0, count)
	for i := 0; i < count && 4+(i+1)*rowSz <= len(buf); i++ {
		row := (*mibIPNetRow)(unsafe.Pointer(&buf[4+i*rowSz]))
		if row.PhysAddrLen < 6 {
			continue
		}
		mac := fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X",
			row.PhysAddr[0], row.PhysAddr[1], row.PhysAddr[2],
			row.PhysAddr[3], row.PhysAddr[4], row.PhysAddr[5])
		if mac == "00:00:00:00:00:00" || mac == "FF:FF:FF:FF:FF:FF" {
			continue
		}
		typ := "Other"
		switch row.Type {
		case 3:
			typ = "Dynamic"
		case 4:
			typ = "Static"
		case 2:
			typ = "Invalid"
		}
		ifName := idxName[row.Index]
		if ifName == "" {
			ifName = fmt.Sprintf("IF #%d", row.Index)
		}
		out = append(out, ARPEntry{
			IP:        uint32ToIPv4(row.Addr).String(),
			MAC:       mac,
			Vendor:    LookupOUIVendor(mac),
			Type:      typ,
			Interface: ifName,
		})
	}
	return out, nil
}
