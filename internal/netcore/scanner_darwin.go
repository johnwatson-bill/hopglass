//go:build darwin

package netcore

import (
	"context"
	"net"
	"os/exec"
	"time"
)

// SendARPProbe triggers OS ARP resolution for a local IPv4 address via a brief UDP datagram
// and queries the macOS kernel ARP neighbor table (`arp -n <ip>`).
func SendARPProbe(dstIP, srcIP net.IP) (string, bool) {
	v4 := dstIP.To4()
	if v4 == nil {
		return "", false
	}
	// Trigger kernel ARP lookup with a tiny UDP probe to discard port 9
	d := net.Dialer{Timeout: 120 * time.Millisecond}
	if src := srcIP.To4(); src != nil {
		d.LocalAddr = &net.UDPAddr{IP: src}
	}
	if conn, err := d.Dial("udp4", net.JoinHostPort(v4.String(), "9")); err == nil {
		_, _ = conn.Write([]byte{0})
		_ = conn.Close()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/arp", "-n", v4.String()).Output()
	if err != nil {
		return "", false
	}
	entries := parseMacOSARPOutput(string(out))
	for _, e := range entries {
		if e.IP == v4.String() && e.MAC != "" {
			return e.MAC, true
		}
	}
	return "", false
}

// ListARPTable reads the macOS IPv4 ARP Neighbor Table via `/usr/sbin/arp -an`.
func ListARPTable() ([]ARPEntry, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/arp", "-an").Output()
	if err != nil {
		return nil, err
	}
	return parseMacOSARPOutput(string(out)), nil
}
