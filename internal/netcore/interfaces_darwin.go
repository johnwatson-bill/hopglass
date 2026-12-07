//go:build darwin

package netcore

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"sort"
	"strings"
	"time"
)

func classifyMacOSInterfaceType(devName, hwPort string) string {
	lowDev := strings.ToLower(devName)
	lowPort := strings.ToLower(hwPort)
	switch {
	case lowDev == "lo0":
		return "Loopback"
	case strings.Contains(lowPort, "wi-fi") || strings.Contains(lowPort, "airport"):
		return "Wi-Fi"
	case strings.HasPrefix(lowDev, "utun") || strings.HasPrefix(lowDev, "ipsec") || strings.HasPrefix(lowDev, "ppp") ||
		strings.Contains(lowPort, "vpn") || strings.Contains(lowPort, "wireguard"):
		return "VPN / Tunnel"
	case strings.Contains(lowPort, "ethernet") || strings.Contains(lowPort, "lan") || strings.Contains(lowPort, "thunderbolt"):
		return "Ethernet"
	case strings.HasPrefix(lowDev, "bridge"):
		return "Bridge"
	case strings.HasPrefix(lowDev, "en"):
		return "Ethernet"
	default:
		return "Other"
	}
}

func runDarwinCmd(timeout time.Duration, bin string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, args...).Output()
	return string(out), err
}

// ListInterfaces enumerates all macOS network interfaces with IPv4/IPv6, gateways, DNS, MAC, and MTU.
func ListInterfaces() ([]InterfaceInfo, error) {
	netIfs, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("net.Interfaces: %w", err)
	}

	hwRaw, _ := runDarwinCmd(2*time.Second, "/usr/sbin/networksetup", "-listallhardwareports")
	hwPorts := parseMacOSHardwarePorts(hwRaw)

	dnsRaw, _ := runDarwinCmd(2*time.Second, "/usr/sbin/scutil", "--dns")
	globalDNS, dnsByIface := parseMacOSScutilDNS(dnsRaw)

	// Collect default IPv4 gateways per interface via netstat -rn -f inet
	ifIdxMap := make(map[string]uint32, len(netIfs))
	for _, nif := range netIfs {
		ifIdxMap[nif.Name] = uint32(nif.Index)
	}
	rtRaw, _ := runDarwinCmd(2*time.Second, "/usr/sbin/netstat", "-rn", "-f", "inet")
	routes := parseMacOSNetstatRoutes(rtRaw, "IPv4", ifIdxMap)
	gwByIface := make(map[string][]string)
	for _, r := range routes {
		if r.Destination == "0.0.0.0/0" && r.Gateway != "" && r.Gateway != "On-link" {
			if ip := net.ParseIP(r.Gateway); ip != nil && ip.To4() != nil {
				gwByIface[r.Interface] = append(gwByIface[r.Interface], ip.String())
			}
		}
	}

	var out []InterfaceInfo
	for _, nif := range netIfs {
		isUp := nif.Flags&net.FlagUp != 0
		status := "Down"
		if isUp {
			status = "Up"
		}
		hp := hwPorts[nif.Name]
		ifType := classifyMacOSInterfaceType(nif.Name, hp)
		if nif.Flags&net.FlagLoopback != 0 {
			ifType = "Loopback"
		}
		displayName := nif.Name
		desc := nif.Name
		if hp != "" {
			displayName = fmt.Sprintf("%s (%s)", hp, nif.Name)
			desc = hp
		}

		info := InterfaceInfo{
			Index:       uint32(nif.Index),
			IPv6Index:   uint32(nif.Index),
			Name:        displayName,
			Description: desc,
			Type:        ifType,
			Status:      status,
			IsUp:        isUp,
			MAC:         strings.ToUpper(nif.HardwareAddr.String()),
			MTU:         uint32(nif.MTU),
			Gateways:    gwByIface[nif.Name],
		}
		if len(dnsByIface[nif.Name]) > 0 {
			info.DNSServers = append([]string(nil), dnsByIface[nif.Name]...)
		} else if len(info.Gateways) > 0 && len(globalDNS) > 0 {
			info.DNSServers = append([]string(nil), globalDNS...)
		}

		addrs, _ := nif.Addrs()
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			ones, _ := ipNet.Mask.Size()
			if v4 := ipNet.IP.To4(); v4 != nil {
				cidr := fmt.Sprintf("%s/%d", v4.String(), ones)
				info.IPv4 = append(info.IPv4, cidr)
				if info.IPv4Addr == "" {
					info.IPv4Addr = v4.String()
					info.IPv4Mask = prefixToIPv4Mask(uint8(ones))
				}
			} else if ipNet.IP.To16() != nil {
				info.IPv6 = append(info.IPv6, fmt.Sprintf("%s/%d", ipNet.IP.String(), ones))
			}
		}

		out = append(out, info)
	}

	sort.SliceStable(out, func(i, j int) bool {
		si, sj := adapterSortScore(out[i]), adapterSortScore(out[j])
		if si != sj {
			return si > sj
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// ListRoutes fetches the current macOS IPv4 and IPv6 routing table via `netstat -rn`.
func ListRoutes() ([]RouteEntry, error) {
	netIfs, _ := net.Interfaces()
	ifIdx := make(map[string]uint32, len(netIfs))
	for _, nif := range netIfs {
		ifIdx[nif.Name] = uint32(nif.Index)
	}

	raw4, err := runDarwinCmd(3*time.Second, "/usr/sbin/netstat", "-rn", "-f", "inet")
	if err != nil {
		return nil, fmt.Errorf("netstat -rn -f inet: %w", err)
	}
	routes := parseMacOSNetstatRoutes(raw4, "IPv4", ifIdx)

	if raw6, err6 := runDarwinCmd(3*time.Second, "/usr/sbin/netstat", "-rn", "-f", "inet6"); err6 == nil {
		routes = append(routes, parseMacOSNetstatRoutes(raw6, "IPv6", ifIdx)...)
	}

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
