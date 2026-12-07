//go:build darwin

package netcore

import (
	"fmt"
	"net"
	"time"
)

// ListAdapterTraffic reads 64-bit byte & packet counters for all macOS interfaces via `netstat -ibn`.
func ListAdapterTraffic() ([]AdapterTrafficStats, error) {
	netIfs, _ := net.Interfaces()
	ifIdx := make(map[string]uint32, len(netIfs))
	isUp := make(map[string]bool, len(netIfs))
	for _, nif := range netIfs {
		ifIdx[nif.Name] = uint32(nif.Index)
		isUp[nif.Name] = nif.Flags&net.FlagUp != 0
	}
	hwRaw, _ := runDarwinCmd(2*time.Second, "/usr/sbin/networksetup", "-listallhardwareports")
	hwPorts := parseMacOSHardwarePorts(hwRaw)

	raw, err := runDarwinCmd(2*time.Second, "/usr/sbin/netstat", "-ibn")
	if err != nil {
		return nil, fmt.Errorf("netstat -ibn: %w", err)
	}
	return parseMacOSNetstatTraffic(raw, ifIdx, hwPorts, isUp), nil
}

// ListConnections enumerates active TCP & UDP sockets with owning process names via `lsof -nP -iTCP -iUDP`,
// automatically falling back to `/usr/sbin/netstat -anv` if `lsof` fails or returns no entries.
func ListConnections() ([]ConnectionEntry, error) {
	raw, err := runDarwinCmd(4*time.Second, "/usr/sbin/lsof", "-nP", "-iTCP", "-iUDP")
	if err == nil || raw != "" {
		if parsed := parseMacOSLsofConnections(raw); len(parsed) > 0 {
			return parsed, nil
		}
	}
	nsRaw, nsErr := runDarwinCmd(4*time.Second, "/usr/sbin/netstat", "-anv")
	if nsErr != nil && nsRaw == "" {
		if err != nil {
			return nil, fmt.Errorf("lsof: %w; netstat: %v", err, nsErr)
		}
		return nil, fmt.Errorf("netstat -anv: %w", nsErr)
	}
	return parseMacOSNetstatConnections(nsRaw), nil
}
