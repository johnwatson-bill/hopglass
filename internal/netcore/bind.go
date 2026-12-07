package netcore

import (
	"context"
	"net"
	"strings"
	"time"

	"golang.org/x/net/idna"
)

// SourceBinding specifies the local network interface and IP address to bind outgoing traffic to.
type SourceBinding struct {
	InterfaceName string
	LocalIP       net.IP // nil means OS default route (Auto)
	IfIndex       uint32 // 0 means OS default
}

// IsAuto returns true when no specific source interface is selected.
func (b SourceBinding) IsAuto() bool {
	return len(b.LocalIP) == 0 && b.IfIndex == 0
}

// LocalIPv4 returns the 4-byte IPv4 address if bound to an IPv4 interface, or nil.
func (b SourceBinding) LocalIPv4() net.IP {
	if b.LocalIP == nil {
		return nil
	}
	return b.LocalIP.To4()
}

// BindFromInterface builds a SourceBinding from an InterfaceInfo.
func BindFromInterface(iface InterfaceInfo) SourceBinding {
	var ip net.IP
	if iface.IPv4Addr != "" {
		ip = net.ParseIP(iface.IPv4Addr).To4()
	}
	return SourceBinding{
		InterfaceName: iface.Name,
		LocalIP:       ip,
		IfIndex:       iface.Index,
	}
}

// MakeTCPDialer creates a TCP net.Dialer strictly bound to bind (and optional ttl > 0).
func MakeTCPDialer(bind SourceBinding, timeout time.Duration, ttl int) *net.Dialer {
	d := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 15 * time.Second,
		Control:   MakeControl(bind, ttl),
	}
	if bind.LocalIP != nil {
		d.LocalAddr = &net.TCPAddr{IP: bind.LocalIP}
	}
	return d
}

// MakeUDPDialer creates a UDP net.Dialer strictly bound to bind.
func MakeUDPDialer(bind SourceBinding, timeout time.Duration) *net.Dialer {
	d := &net.Dialer{
		Timeout: timeout,
		Control: MakeControl(bind, 0),
	}
	if bind.LocalIP != nil {
		d.LocalAddr = &net.UDPAddr{IP: bind.LocalIP}
	}
	return d
}

// MakeResolver creates a net.Resolver whose DNS queries are bound to the selected interface.
func MakeResolver(bind SourceBinding) *net.Resolver {
	if bind.IsAuto() {
		return net.DefaultResolver
	}
	// JUSTIFIED-BY: on Windows with CGO_ENABLED=0, Go's PreferGo resolver has no /etc/resolv.conf
	// and passes loopback 127.0.0.1:53 / [::1]:53 to Dial, which hangs for 5s when bound to a
	// physical interface IP. Redirect loopback placeholders to the interface's real IPv4 DNS server.
	// UPGRADE: remove loopback override if Go stdlib reads Windows per-interface DNS servers natively.
	ifaceDNS := resolveSystemDNSServer(bind)
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			target := address
			if h, _, err := net.SplitHostPort(address); err == nil {
				if ip := net.ParseIP(h); ip == nil || ip.IsLoopback() {
					target = ifaceDNS
				}
			} else {
				target = ifaceDNS
			}
			netProto := network
			if bind.LocalIPv4() != nil {
				if strings.HasPrefix(network, "tcp") {
					netProto = "tcp4"
				} else {
					netProto = "udp4"
				}
			}
			d := MakeUDPDialer(bind, 2500*time.Millisecond)
			if strings.HasPrefix(netProto, "tcp") {
				d = MakeTCPDialer(bind, 2500*time.Millisecond, 0)
			}
			return d.DialContext(ctx, netProto, target)
		},
	}
}

// CleanHostInput normalizes a user-entered host, IP, or pasted URL into a bare host/IP string.
// Examples: "https://cloudflare.com/cdn-cgi/trace" -> "cloudflare.com", " 1.1.1.1:443 " -> "1.1.1.1".
func CleanHostInput(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if idx := strings.Index(s, "://"); idx >= 0 {
		s = s[idx+3:]
	}
	if idx := strings.IndexAny(s, "/?#"); idx >= 0 {
		s = s[:idx]
	}
	if at := strings.LastIndex(s, "@"); at >= 0 {
		s = s[at+1:]
	}
	// Strip :port for IPv4/domain (keep bare IPv6 intact; unwrap [ipv6]:port)
	if strings.HasPrefix(s, "[") {
		if h, _, err := net.SplitHostPort(s); err == nil {
			s = h
		} else {
			s = strings.Trim(s, "[]")
		}
	} else if strings.Count(s, ":") == 1 {
		if h, _, err := net.SplitHostPort(s); err == nil {
			s = h
		}
	}
	return strings.TrimSuffix(strings.TrimSpace(s), ".")
}

func lookupIPv4ViaDNS(ctx context.Context, host, server string, bind SourceBinding, timeout time.Duration) (net.IP, error) {
	subCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	res := LookupDNS(subCtx, host, "A", server, bind)
	if res.Error != "" {
		return nil, &net.DNSError{Err: res.Error, Name: host, Server: res.Server}
	}
	for _, rec := range res.Records {
		if rec.Type == "A" {
			if ip := net.ParseIP(strings.TrimSpace(rec.Value)); ip != nil {
				if v4 := ip.To4(); v4 != nil {
					return v4, nil
				}
			}
		}
	}
	return nil, &net.DNSError{Err: "no IPv4 A record (" + res.Rcode + ")", Name: host, Server: res.Server}
}

// ResolveIPv4 resolves a hostname or IP string to an IPv4 address using the selected binding.
// Supports Punycode/IDN domains (e.g. яндекс.рф) and per-interface DNS servers on Windows.
func ResolveIPv4(ctx context.Context, host string, bind SourceBinding) (net.IP, error) {
	host = CleanHostInput(host)
	if host == "" {
		return nil, &net.DNSError{Err: "empty host", Name: host}
	}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return v4, nil
		}
	}

	asciiHost := host
	if converted, err := idna.Lookup.ToASCII(host); err == nil && converted != "" {
		asciiHost = converted
	}

	var lastErr error
	if !bind.IsAuto() {
		// 1. Race the interface's configured DNS server and 1.1.1.1 in parallel over bind
		// (1.2s cap so firewalled/VPN-blocked UDP/53 falls back quickly instead of stalling 5s).
		raceCtx, raceCancel := context.WithTimeout(ctx, 1200*time.Millisecond)
		type dnsRes struct {
			ip  net.IP
			err error
		}
		servers := []string{"System", "1.1.1.1"}
		ch := make(chan dnsRes, len(servers))
		for _, srv := range servers {
			go func(s string) {
				ip, err := lookupIPv4ViaDNS(raceCtx, asciiHost, s, bind, 1200*time.Millisecond)
				ch <- dnsRes{ip: ip, err: err}
			}(srv)
		}
		for range servers {
			r := <-ch
			if r.err == nil && r.ip != nil {
				raceCancel()
				return r.ip, nil
			}
			if r.err != nil {
				lastErr = r.err
			}
		}
		raceCancel()
		if ctx.Err() != nil {
			return nil, lastErr
		}

		// 2. Final fallback to Windows OS resolver (covers hosts file, local LAN names, and VPN DNS)
		subCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		ips, err := net.DefaultResolver.LookupIP(subCtx, "ip4", asciiHost)
		cancel()
		if err == nil {
			for _, ip := range ips {
				if v4 := ip.To4(); v4 != nil {
					return v4, nil
				}
			}
		} else {
			lastErr = err
		}
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, &net.DNSError{Err: "no IPv4 address found", Name: host}
	}

	// Auto binding: Windows native resolver first (supports hosts, split-DNS, VPN), then 1.1.1.1 fallback
	subCtx, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
	ips, err := net.DefaultResolver.LookupIP(subCtx, "ip4", asciiHost)
	cancel()
	if err == nil {
		for _, ip := range ips {
			if v4 := ip.To4(); v4 != nil {
				return v4, nil
			}
		}
	} else {
		lastErr = err
	}
	if ctx.Err() == nil {
		if ip, err2 := lookupIPv4ViaDNS(ctx, asciiHost, "1.1.1.1", bind, 2500*time.Millisecond); err2 == nil {
			return ip, nil
		} else if lastErr == nil {
			lastErr = err2
		}
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, &net.DNSError{Err: "no IPv4 address found", Name: host}
}
