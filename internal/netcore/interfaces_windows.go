//go:build windows

package netcore

import (
	"fmt"
	"net"
	"sort"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modIphlpapi          = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetIpForwardTbl2 = modIphlpapi.NewProc("GetIpForwardTable2")
	procFreeMibTable     = modIphlpapi.NewProc("FreeMibTable")
)

func sockaddrToIP(sa *syscall.RawSockaddrAny) net.IP {
	if sa == nil {
		return nil
	}
	switch sa.Addr.Family {
	case syscall.AF_INET:
		v4 := (*syscall.RawSockaddrInet4)(unsafe.Pointer(sa))
		ip := make(net.IP, 4)
		copy(ip, v4.Addr[:])
		return ip
	case syscall.AF_INET6:
		v6 := (*syscall.RawSockaddrInet6)(unsafe.Pointer(sa))
		ip := make(net.IP, 16)
		copy(ip, v6.Addr[:])
		return ip
	}
	return nil
}

func classifyIfType(ifType uint32, name, desc string) string {
	low := strings.ToLower(name + " " + desc)
	switch {
	case strings.Contains(low, "wireguard") || strings.Contains(low, "openvpn") ||
		strings.Contains(low, "wintun") || strings.Contains(low, "tap-windows") ||
		strings.Contains(low, "tailscale") || strings.Contains(low, "zerotier") ||
		strings.Contains(low, "vpn") || strings.Contains(low, "amnezia"):
		return "VPN / Tunnel"
	case strings.Contains(low, "virtual") || strings.Contains(low, "hyper-v") ||
		strings.Contains(low, "vmware") || strings.Contains(low, "vbox") ||
		strings.Contains(low, "wsl"):
		return "Virtual"
	}
	switch ifType {
	case 6:
		return "Ethernet"
	case 71:
		return "Wi-Fi"
	case 24:
		return "Loopback"
	case 131:
		return "Tunnel"
	case 23:
		return "PPP"
	case 53:
		return "Virtual"
	default:
		return fmt.Sprintf("Other (%d)", ifType)
	}
}

func operStatusString(st uint32) (string, bool) {
	switch st {
	case windows.IfOperStatusUp:
		return "Up", true
	case windows.IfOperStatusDown:
		return "Down", false
	case windows.IfOperStatusTesting:
		return "Testing", false
	case windows.IfOperStatusDormant:
		return "Dormant", false
	case windows.IfOperStatusNotPresent:
		return "Not Present", false
	case windows.IfOperStatusLowerLayerDown:
		return "Lower Layer Down", false
	default:
		return "Unknown", false
	}
}

// ListInterfaces enumerates all Windows network adapters via GetAdaptersAddresses.
func ListInterfaces() ([]InterfaceInfo, error) {
	flags := uint32(windows.GAA_FLAG_INCLUDE_PREFIX | windows.GAA_FLAG_INCLUDE_GATEWAYS)
	size := uint32(32768)
	var buf []byte
	for i := 0; i < 4; i++ {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == nil {
			break
		}
		if err != windows.ERROR_BUFFER_OVERFLOW {
			return nil, fmt.Errorf("GetAdaptersAddresses: %w", err)
		}
		if i == 3 {
			return nil, err
		}
	}

	var result []InterfaceInfo
	for aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); aa != nil; aa = aa.Next {
		name := windows.UTF16PtrToString(aa.FriendlyName)
		desc := windows.UTF16PtrToString(aa.Description)
		statusStr, isUp := operStatusString(aa.OperStatus)

		var mac string
		if aa.PhysicalAddressLength > 0 {
			n := int(aa.PhysicalAddressLength)
			if n > len(aa.PhysicalAddress) {
				n = len(aa.PhysicalAddress)
			}
			parts := make([]string, n)
			for i := 0; i < n; i++ {
				parts[i] = fmt.Sprintf("%02X", aa.PhysicalAddress[i])
			}
			mac = strings.Join(parts, ":")
		}

		info := InterfaceInfo{
			Index:       aa.IfIndex,
			IPv6Index:   aa.Ipv6IfIndex,
			Name:        name,
			Description: desc,
			Type:        classifyIfType(aa.IfType, name, desc),
			Status:      statusStr,
			IsUp:        isUp,
			MAC:         mac,
			MTU:         aa.Mtu,
		}

		for ua := aa.FirstUnicastAddress; ua != nil; ua = ua.Next {
			if ua.Address.Sockaddr == nil {
				continue
			}
			ip := sockaddrToIP(ua.Address.Sockaddr)
			if ip == nil {
				continue
			}
			if ip4 := ip.To4(); ip4 != nil {
				cidr := fmt.Sprintf("%s/%d", ip4.String(), ua.OnLinkPrefixLength)
				info.IPv4 = append(info.IPv4, cidr)
				if info.IPv4Addr == "" {
					info.IPv4Addr = ip4.String()
					info.IPv4Mask = prefixToIPv4Mask(ua.OnLinkPrefixLength)
				}
			} else {
				cidr := fmt.Sprintf("%s/%d", ip.String(), ua.OnLinkPrefixLength)
				info.IPv6 = append(info.IPv6, cidr)
			}
		}

		for gw := aa.FirstGatewayAddress; gw != nil; gw = gw.Next {
			if gw.Address.Sockaddr == nil {
				continue
			}
			if ip := sockaddrToIP(gw.Address.Sockaddr); ip != nil {
				info.Gateways = append(info.Gateways, ip.String())
			}
		}

		for dns := aa.FirstDnsServerAddress; dns != nil; dns = dns.Next {
			if dns.Address.Sockaddr == nil {
				continue
			}
			if ip := sockaddrToIP(dns.Address.Sockaddr); ip != nil {
				s := ip.String()
				// Skip site-local fec0:: Windows legacy placeholder DNS addresses
				if strings.HasPrefix(s, "fec0:") {
					continue
				}
				info.DNSServers = append(info.DNSServers, s)
			}
		}

		result = append(result, info)
	}

	// Sort: Up adapters with IPv4 first, non-loopback before loopback, then alphabetically.
	sort.SliceStable(result, func(i, j int) bool {
		a, b := result[i], result[j]
		aScore := adapterSortScore(a)
		bScore := adapterSortScore(b)
		if aScore != bScore {
			return aScore > bScore
		}
		return strings.ToLower(a.Name) < strings.ToLower(b.Name)
	})

	return result, nil
}

// Windows IP_ADDRESS_PREFIX + SOCKADDR_INET + MIB_IPFORWARD_ROW2 (x64 layout)
// SOCKADDR_INET is a 28-byte union (SOCKADDR_IN6 is 28 bytes).
type sockaddrInet struct {
	Family uint16
	Data   [26]byte
}

func (s *sockaddrInet) IP() net.IP {
	switch s.Family {
	case syscall.AF_INET:
		// offset 0: family(2), offset 2: port(2), offset 4..7: addr(4)
		ip := make(net.IP, 4)
		copy(ip, s.Data[2:6])
		return ip
	case syscall.AF_INET6:
		// offset 0: family(2), offset 2: port(2), offset 4: flowinfo(4), offset 8..23: addr(16)
		ip := make(net.IP, 16)
		copy(ip, s.Data[6:22])
		return ip
	}
	return nil
}

type ipAddressPrefix struct {
	Prefix       sockaddrInet
	PrefixLength uint8
	_            [3]byte
}

// MIB_IPFORWARD_ROW2 exact layout (104 bytes on Windows amd64):
//
//	0..7:   InterfaceLuid (uint64)
//	8..11:  InterfaceIndex (uint32)
//	12..43: DestinationPrefix (IP_ADDRESS_PREFIX: 32 bytes)
//	44..71: NextHop (SOCKADDR_INET: 28 bytes)
//	72:     SitePrefixLength (uint8)
//	73..75: pad(3)
//	76..79: ValidLifetime (uint32)
//	80..83: PreferredLifetime (uint32)
//	84..87: Metric (uint32)
//	88..91: Protocol (uint32)
//	92:     Loopback (uint8)
//	93:     AutoconfigureAddress (uint8)
//	94:     Publish (uint8)
//	95:     Immortal (uint8)
//	96..99: Age (uint32)
//	100..103: Origin (uint32)
type mibIPForwardRow2 struct {
	InterfaceLuid        uint64
	InterfaceIndex       uint32
	DestinationPrefix    ipAddressPrefix
	NextHop              sockaddrInet
	SitePrefixLength     uint8
	_                    [3]byte
	ValidLifetime        uint32
	PreferredLifetime    uint32
	Metric               uint32
	Protocol             uint32
	Loopback             uint8
	AutoconfigureAddress uint8
	Publish              uint8
	Immortal             uint8
	Age                  uint32
	Origin               uint32
}

type mibIPForwardTable2 struct {
	NumEntries uint32
	_          uint32 // 8-byte alignment for Table[0].InterfaceLuid
	Table      [1]mibIPForwardRow2
}

func routeProtocolName(p uint32) string {
	switch p {
	case 2:
		return "Local"
	case 3:
		return "NetMgmt"
	case 4:
		return "ICMP"
	case 10006:
		return "Autostatic"
	case 10007:
		return "Static"
	case 10008:
		return "Static (Non-DOD)"
	default:
		return fmt.Sprintf("Proto %d", p)
	}
}

// ListRoutes fetches the current Windows IPv4 and IPv6 routing table via GetIpForwardTable2.
func ListRoutes() ([]RouteEntry, error) {
	ifaces, _ := ListInterfaces()
	idxToName := make(map[uint32]string, len(ifaces))
	for _, iface := range ifaces {
		if iface.Index != 0 {
			idxToName[iface.Index] = iface.Name
		}
		if iface.IPv6Index != 0 {
			idxToName[iface.IPv6Index] = iface.Name
		}
	}

	var tblPtr *mibIPForwardTable2
	r, _, _ := procGetIpForwardTbl2.Call(uintptr(windows.AF_UNSPEC), uintptr(unsafe.Pointer(&tblPtr)))
	if r != 0 {
		return nil, fmt.Errorf("GetIpForwardTable2 failed: %d", r)
	}
	if tblPtr == nil {
		return nil, nil
	}
	defer procFreeMibTable.Call(uintptr(unsafe.Pointer(tblPtr)))

	count := int(tblPtr.NumEntries)
	rows := unsafe.Slice(&tblPtr.Table[0], count)

	routes := make([]RouteEntry, 0, count)
	for i := range rows {
		row := &rows[i]
		dstIP := row.DestinationPrefix.Prefix.IP()
		if dstIP == nil {
			continue
		}
		fam := "IPv4"
		if row.DestinationPrefix.Prefix.Family == syscall.AF_INET6 {
			fam = "IPv6"
		}
		gwIP := row.NextHop.IP()
		gwStr := "On-link"
		if gwIP != nil && !gwIP.IsUnspecified() {
			gwStr = gwIP.String()
		}
		ifName := idxToName[row.InterfaceIndex]
		if ifName == "" {
			ifName = fmt.Sprintf("IF #%d", row.InterfaceIndex)
		}

		routes = append(routes, RouteEntry{
			Family:      fam,
			Destination: fmt.Sprintf("%s/%d", dstIP.String(), row.DestinationPrefix.PrefixLength),
			Gateway:     gwStr,
			Interface:   ifName,
			IfIndex:     row.InterfaceIndex,
			Metric:      row.Metric,
			Protocol:    routeProtocolName(row.Protocol),
		})
	}

	// Put IPv4 first, then default routes (prefix /0) first, then lower metric.
	sort.SliceStable(routes, func(i, j int) bool {
		if routes[i].Family != routes[j].Family {
			return routes[i].Family == "IPv4"
		}
		iDef := strings.HasSuffix(routes[i].Destination, "/0")
		jDef := strings.HasSuffix(routes[j].Destination, "/0")
		if iDef != jDef {
			return iDef
		}
		if routes[i].Metric != routes[j].Metric {
			return routes[i].Metric < routes[j].Metric
		}
		return routes[i].Destination < routes[j].Destination
	})

	return routes, nil
}
