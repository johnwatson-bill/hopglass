package netcore

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"hopglass/internal/i18n"
)

// PortResult describes the outcome of checking a single TCP port.
type PortResult struct {
	Port      int
	Service   string
	State     string // "Open", "Closed", "Filtered"
	LatencyMs float64
	Detail    string
}

// MTUStep records one probe in the Path MTU Discovery binary search.
type MTUStep struct {
	MTU     int
	Payload int
	Status  string // "OK", "Fragmented (DF)", "Timeout"
	RTTMs   float64
}

// MTUResult summarizes Path MTU Discovery.
type MTUResult struct {
	Target      string
	ResolvedIP  string
	OptimalMTU  int
	MaxPayload  int
	Steps       []MTUStep
	SummaryNote string
	Error       string
}

var commonServices = map[int]string{
	21:    "FTP",
	22:    "SSH",
	23:    "Telnet",
	25:    "SMTP",
	53:    "DNS",
	80:    "HTTP",
	110:   "POP3",
	123:   "NTP",
	143:   "IMAP",
	443:   "HTTPS",
	445:   "SMB",
	465:   "SMTPS",
	587:   "SMTP-Sub",
	993:   "IMAPS",
	995:   "POP3S",
	1080:  "SOCKS",
	1194:  "OpenVPN",
	1433:  "MSSQL",
	3306:  "MySQL",
	3389:  "RDP",
	5432:  "PostgreSQL",
	5900:  "VNC",
	6379:  "Redis",
	8080:  "HTTP-Alt",
	8443:  "HTTPS-Alt",
	9090:  "Admin",
	51820: "WireGuard",
}

// ParsePorts parses specifications like "80, 443, 22, 3389, 8000-8010".
func ParsePorts(spec string) ([]int, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, errors.New(i18n.T("укажите хотя бы один порт (например: 80, 443, 22, 8000-8010)", "specify at least one port (e.g. 80, 443, 22, 8000-8010)"))
	}
	seen := make(map[int]bool)
	var ports []int

	parts := strings.Split(spec, ",")
	for _, raw := range parts {
		token := strings.TrimSpace(raw)
		if token == "" {
			continue
		}
		if strings.Contains(token, "-") {
			bounds := strings.SplitN(token, "-", 2)
			a, err1 := strconv.Atoi(strings.TrimSpace(bounds[0]))
			b, err2 := strconv.Atoi(strings.TrimSpace(bounds[1]))
			if err1 != nil || err2 != nil || a < 1 || b > 65535 || a > b {
				return nil, fmt.Errorf(i18n.T("некорректный диапазон портов: %q", "invalid port range: %q"), token)
			}
			for p := a; p <= b; p++ {
				if !seen[p] {
					seen[p] = true
					ports = append(ports, p)
				}
				if len(ports) > 1024 {
					return nil, errors.New(i18n.T("максимум 1024 порта за одну проверку", "maximum 1024 ports per scan"))
				}
			}
		} else {
			p, err := strconv.Atoi(token)
			if err != nil || p < 1 || p > 65535 {
				return nil, fmt.Errorf(i18n.T("некорректный порт: %q", "invalid port: %q"), token)
			}
			if !seen[p] {
				seen[p] = true
				ports = append(ports, p)
			}
		}
	}

	if len(ports) == 0 {
		return nil, errors.New(i18n.T("список портов пуст", "port list is empty"))
	}
	sort.Ints(ports)
	return ports, nil
}

// ScanTCPPorts scans the specified ports against host using interface-bound TCP handshakes.
func ScanTCPPorts(ctx context.Context, host string, ports []int, bind SourceBinding, timeout time.Duration, onProgress func([]PortResult)) ([]PortResult, string, error) {
	host = CleanHostInput(host)
	if host == "" {
		return nil, "", errors.New(i18n.T("введите хост или IP-адрес", "enter host or IP address"))
	}
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}

	dstIP, err := ResolveIPv4(ctx, host, bind)
	if err != nil {
		return nil, "", fmt.Errorf(i18n.T("не удалось разрешить %s: %w", "failed to resolve %s: %w"), host, err)
	}

	results := make([]PortResult, len(ports))
	for i, p := range ports {
		svc := commonServices[p]
		if svc == "" {
			svc = "-"
		}
		results[i] = PortResult{Port: p, Service: svc, State: "Pending"}
	}

	var mu sync.Mutex
	jobs := make(chan int, len(ports))
	for i := range ports {
		jobs <- i
	}
	close(jobs)

	workers := 32
	if len(ports) < workers {
		workers = len(ports)
	}

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				if ctx.Err() != nil {
					return
				}
				port := ports[idx]
				dialer := MakeTCPDialer(bind, timeout, 0)
				addr := fmt.Sprintf("%s:%d", dstIP.String(), port)

				start := time.Now()
				conn, dErr := dialer.DialContext(ctx, "tcp4", addr)
				elapsedMs := float64(time.Since(start).Microseconds()) / 1000.0

				res := PortResult{
					Port:      port,
					Service:   results[idx].Service,
					LatencyMs: elapsedMs,
				}
				if dErr == nil {
					_ = conn.Close()
					res.State = "Open"
					res.Detail = "TCP SYN-ACK"
				} else {
					var netErr net.Error
					low := strings.ToLower(dErr.Error())
					if errors.As(dErr, &netErr) && netErr.Timeout() {
						res.State = "Filtered"
						res.Detail = "Timeout"
					} else if strings.Contains(low, "refused") || strings.Contains(low, "активно отверг") {
						res.State = "Closed"
						res.Detail = "TCP RST"
					} else {
						res.State = "Filtered"
						res.Detail = dErr.Error()
					}
				}

				mu.Lock()
				results[idx] = res
				snap := make([]PortResult, len(results))
				copy(snap, results)
				mu.Unlock()

				if onProgress != nil {
					onProgress(snap)
				}
			}
		}()
	}
	wg.Wait()

	return results, dstIP.String(), nil
}

// DiscoverPathMTU runs binary search with the IP Don't Fragment (DF) flag to determine Path MTU.
// Total IPv4 packet size = payload + 20 (IPv4 header) + 8 (ICMP header) = payload + 28.
func DiscoverPathMTU(ctx context.Context, host string, bind SourceBinding, onStep func(MTUResult)) MTUResult {
	host = CleanHostInput(host)
	res := MTUResult{Target: host}
	if host == "" {
		res.Error = i18n.T("введите целевой хост или IP-адрес", "enter target host or IP address")
		return res
	}

	dstIP, err := ResolveIPv4(ctx, host, bind)
	if err != nil {
		res.Error = i18n.Tf("не удалось разрешить %s: %v", "failed to resolve %s: %v", host, err)
		return res
	}
	res.ResolvedIP = dstIP.String()
	srcIP := bind.LocalIPv4()

	// Probe with 1 automatic confirmation retry on transient timeout (prevents false low MTU on noisy links)
	probe := func(mtu int) (ok bool, step MTUStep) {
		payload := mtu - 28
		if payload < 0 {
			payload = 0
		}
		var r ICMPResult
		for attempt := 0; attempt < 2; attempt++ {
			if ctx.Err() != nil {
				break
			}
			r = SendICMPEcho(srcIP, dstIP, 64, payload, true, 1200*time.Millisecond)
			if r.Reached || r.PacketTooBig {
				break
			}
		}
		st := MTUStep{
			MTU:     mtu,
			Payload: payload,
			RTTMs:   float64(r.RTT.Microseconds()) / 1000.0,
		}
		if r.Reached {
			st.Status = "OK"
			return true, st
		}
		if r.PacketTooBig {
			st.Status = "Fragmented (DF)"
			return false, st
		}
		st.Status = "Timeout / Blocked"
		return false, st
	}

	emit := func() {
		if onStep != nil {
			cp := res
			cp.Steps = append([]MTUStep(nil), res.Steps...)
			onStep(cp)
		}
	}

	// Quick check at standard Ethernet MTU 1500 first
	ok1500, st1500 := probe(1500)
	res.Steps = append(res.Steps, st1500)
	emit()
	if ctx.Err() != nil {
		return res
	}
	if ok1500 {
		res.OptimalMTU = 1500
		res.MaxPayload = 1500 - 28
		res.SummaryNote = i18n.T("Стандартный Ethernet MTU 1500 байт проходит без фрагментации.", "Standard Ethernet MTU 1500 bytes passes without fragmentation.")
		emit()
		return res
	}

	// Verify base reachability at 576 bytes (minimum IPv4 path MTU)
	okMin, stMin := probe(576)
	res.Steps = append(res.Steps, stMin)
	emit()
	if ctx.Err() != nil {
		return res
	}
	if !okMin {
		// Try tiny 68-byte check to distinguish unreachable host from extreme tunnel MTU
		okTiny, stTiny := probe(68)
		res.Steps = append(res.Steps, stTiny)
		emit()
		if !okTiny {
			res.Error = i18n.T("Узел не отвечает на ICMP Echo (возможно, ICMP заблокирован фаерволом).", "Host does not reply to ICMP Echo (ICMP may be blocked by firewall).")
			emit()
			return res
		}
	}

	low := 576
	if !okMin {
		low = 68
	}
	high := 1499
	best := low

	for low <= high && ctx.Err() == nil {
		mid := (low + high) / 2
		ok, st := probe(mid)
		res.Steps = append(res.Steps, st)
		if ok {
			best = mid
			low = mid + 1
		} else {
			high = mid - 1
		}
		emit()
	}

	res.OptimalMTU = best
	res.MaxPayload = best - 28
	switch {
	case best >= 1492 && best < 1500:
		res.SummaryNote = i18n.Tf("Оптимальный Path MTU: %d байт (типично для PPPoE).", "Optimal Path MTU: %d bytes (typical for PPPoE).", best)
	case best >= 1400 && best <= 1440:
		res.SummaryNote = i18n.Tf("Оптимальный Path MTU: %d байт (типично для WireGuard / VPN-туннеля).", "Optimal Path MTU: %d bytes (typical for WireGuard / VPN tunnel).", best)
	default:
		res.SummaryNote = i18n.Tf("Оптимальный Path MTU: %d байт (макс. ICMP payload %d байт без фрагментации).", "Optimal Path MTU: %d bytes (max ICMP payload %d bytes without fragmentation).", best, best-28)
	}
	emit()
	return res
}
