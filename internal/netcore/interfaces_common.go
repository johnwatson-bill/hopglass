package netcore

import (
	"fmt"
	"net"
	"strings"
)

// InterfaceInfo describes a network adapter in full detail (Windows & macOS).
type InterfaceInfo struct {
	Index       uint32
	IPv6Index   uint32
	Name        string
	Description string
	Type        string
	Status      string
	IsUp        bool
	MAC         string
	MTU         uint32
	IPv4        []string // CIDR list e.g. 192.168.1.10/24
	IPv4Addr    string   // primary IPv4 address
	IPv4Mask    string   // primary IPv4 subnet mask
	IPv6        []string
	Gateways    []string
	DNSServers  []string
}

// DisplayLabel returns the UI selector format: "Interface Name — Local IP".
func (i InterfaceInfo) DisplayLabel() string {
	ip := i.IPv4Addr
	if ip == "" && len(i.IPv6) > 0 {
		ip = strings.Split(i.IPv6[0], "/")[0]
	}
	if ip == "" {
		return i.Name
	}
	return fmt.Sprintf("%s — %s", i.Name, ip)
}

// RouteEntry describes a single entry from the OS IP routing table.
type RouteEntry struct {
	Family      string
	Destination string
	Gateway     string
	Interface   string
	IfIndex     uint32
	Metric      uint32
	Protocol    string
}

func prefixToIPv4Mask(prefix uint8) string {
	if prefix > 32 {
		prefix = 32
	}
	m := net.CIDRMask(int(prefix), 32)
	return fmt.Sprintf("%d.%d.%d.%d", m[0], m[1], m[2], m[3])
}

func adapterSortScore(i InterfaceInfo) int {
	score := 0
	if i.IsUp {
		score += 100
	}
	if i.IPv4Addr != "" {
		score += 50
	}
	if len(i.Gateways) > 0 {
		score += 30
	}
	if i.Type != "Loopback" {
		score += 20
	}
	return score
}

// ActiveBindableInterfaces returns Up non-loopback adapters that have a usable IPv4 address.
func ActiveBindableInterfaces() ([]InterfaceInfo, error) {
	all, err := ListInterfaces()
	if err != nil {
		return nil, err
	}
	var out []InterfaceInfo
	for _, iface := range all {
		if iface.IsUp && iface.Type != "Loopback" && iface.IPv4Addr != "" {
			out = append(out, iface)
		}
	}
	return out, nil
}

// GatewayForBinding returns the IPv4 gateway of the selected interface, falling back to the default gateway.
func GatewayForBinding(bind SourceBinding) string {
	all, err := ListInterfaces()
	if err != nil {
		return ""
	}
	if !bind.IsAuto() {
		for _, iface := range all {
			if iface.Index == bind.IfIndex || (bind.InterfaceName != "" && iface.Name == bind.InterfaceName) {
				for _, gw := range iface.Gateways {
					if ip := net.ParseIP(gw); ip != nil && ip.To4() != nil && !ip.IsUnspecified() {
						return ip.String()
					}
				}
			}
		}
	}
	for _, iface := range all {
		if !iface.IsUp || iface.Type == "Loopback" {
			continue
		}
		for _, gw := range iface.Gateways {
			if ip := net.ParseIP(gw); ip != nil && ip.To4() != nil && !ip.IsUnspecified() {
				return ip.String()
			}
		}
	}
	return ""
}

// DefaultGatewayIP returns the first IPv4 default gateway found among active adapters.
func DefaultGatewayIP() string {
	return GatewayForBinding(SourceBinding{})
}
