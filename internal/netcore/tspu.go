package netcore

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/idna"
	"hopglass/internal/i18n"
)

// TSPUServiceMode selects which protocol checks to run during DPI/TSPU diagnosis.
type TSPUServiceMode string

const (
	TSPUModeHTTPS TSPUServiceMode = "https"
	TSPUModeHTTP  TSPUServiceMode = "http"
	TSPUModeSSH   TSPUServiceMode = "ssh"
	TSPUModeTCP   TSPUServiceMode = "tcp"
)

// TSPUStageStatus represents the outcome of an individual diagnostic step.
type TSPUStageStatus string

const (
	TSPUStagePending TSPUStageStatus = "pending"
	TSPUStageRunning TSPUStageStatus = "running"
	TSPUStageOK      TSPUStageStatus = "ok"
	TSPUStageWarn    TSPUStageStatus = "warn"
	TSPUStageBlocked TSPUStageStatus = "blocked"
	TSPUStageError   TSPUStageStatus = "error"
	TSPUStageSkipped TSPUStageStatus = "skipped"
)

// TSPUVerdictCode classifies the final diagnosis.
type TSPUVerdictCode string

const (
	VerdictRunning      TSPUVerdictCode = "running"
	VerdictAccessible   TSPUVerdictCode = "accessible"
	VerdictTSPUBlocked  TSPUVerdictCode = "tspu_blocked"
	VerdictTargetDown   TSPUVerdictCode = "target_down"
	VerdictInconclusive TSPUVerdictCode = "inconclusive"
)

// TSPUCheckRequest configures a full TSPU/DPI diagnostic run.
type TSPUCheckRequest struct {
	Target           string
	Mode             TSPUServiceMode
	Port             int            // 0 = default port for Mode (443, 80, 22)
	Binding          SourceBinding  // Primary interface to diagnose (usually direct Wi-Fi/Ethernet or Auto)
	CompareBinding   *SourceBinding // Optional secondary interface (e.g. VPN) for route comparison
	UseExternalCheck bool           // Query independent foreign nodes via check-host.net
}

// TSPUStage records the result of one step in the diagnostic pipeline.
type TSPUStage struct {
	ID         string
	Name       string
	Status     TSPUStageStatus
	Summary    string
	Detail     string
	DurationMs float64
}

// ExternalNodeResult records the check outcome from a single foreign vantage point.
type ExternalNodeResult struct {
	Node    string
	Country string
	City    string
	OK      bool
	Detail  string
	TimeMs  float64
}

// TSPUVerdict summarizes the final conclusion in plain Russian.
type TSPUVerdict struct {
	Code        TSPUVerdictCode
	Confidence  string // Высокая, Средняя, Низкая
	Title       string
	Explanation string
	Hint        string
}

// TSPUCheckResult is a full snapshot of a TSPU diagnostic session (safe to copy to UI).
type TSPUCheckResult struct {
	Target        string
	Host          string
	Port          int
	IsIP          bool
	Mode          TSPUServiceMode
	ResolvedIP    string
	LocalDNSIPs   []string
	DoHIPS        []string
	Stages        []TSPUStage
	ExternalNodes []ExternalNodeResult
	ExternalLink  string
	Verdict       TSPUVerdict
	StartedAt     time.Time
	FinishedAt    time.Time
	Done          bool
	Error         string
	Signals       tspuSignals
}

// tspuSignals captures structured boolean/numeric evidence for deterministic verdict evaluation.
type tspuSignals struct {
	IsIP                bool
	Mode                TSPUServiceMode
	DNSBlocked          bool
	DNSSpoofed          bool
	DNSNonExistent      bool
	ICMPReachable       bool
	TCPOK               bool
	TCPTimeout          bool
	TCPReset            bool
	TCPRefused          bool
	TLSRealOK           bool
	TLSRealReset        bool
	TLSRealTimeout      bool
	TLSControlOK        bool // Neutral SNI on same IP succeeded while real SNI failed
	Payload16KStall     bool
	PayloadOK           bool
	HTTPStubDetected    bool
	HTTPReset           bool
	HTTPOK              bool
	SSHOK               bool
	SSHResetAfterBanner bool
	SSHBannerTimeout    bool
	ExternalAttempted   bool
	ExternalTotal       int
	ExternalOK          int
	CompareAttempted    bool
	CompareOK           bool
	CompareLabel        string
	LocalInterfaceLabel string
}

// ParsedTSPUTarget holds normalized target fields.
type ParsedTSPUTarget struct {
	Host  string
	ASCII string
	Port  int
	IsIP  bool
	Mode  TSPUServiceMode
}

// ParseTSPUTarget normalizes user input (URL, domain, IP, or host:port) according to mode and optional explicit port.
func ParseTSPUTarget(raw string, mode TSPUServiceMode, explicitPort int) (ParsedTSPUTarget, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ParsedTSPUTarget{}, errors.New(i18n.T("введите домен, URL или IP-адрес (например, discord.com или 1.2.3.4:22)", "enter a domain, URL, or IP address (e.g. discord.com or 1.2.3.4:22)"))
	}
	if mode == "" {
		mode = TSPUModeHTTPS
	}

	var host string
	var parsedPort int

	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.Hostname() == "" {
			return ParsedTSPUTarget{}, fmt.Errorf(i18n.T("некорректный адрес: %q", "invalid address: %q"), raw)
		}
		host = u.Hostname()
		if p := u.Port(); p != "" {
			if n, convErr := strconv.Atoi(p); convErr == nil && n > 0 && n <= 65535 {
				parsedPort = n
			} else {
				return ParsedTSPUTarget{}, fmt.Errorf(i18n.T("некорректный порт: %q", "invalid port: %q"), p)
			}
		}
		if strings.EqualFold(u.Scheme, "http") && mode == TSPUModeHTTPS && explicitPort == 0 && parsedPort == 0 {
			mode = TSPUModeHTTP
		}
	} else {
		// Strip any accidental path/query/userinfo
		if idx := strings.IndexAny(s, "/?#"); idx >= 0 {
			s = s[:idx]
		}
		if at := strings.LastIndex(s, "@"); at >= 0 {
			s = s[at+1:]
		}
		if strings.HasPrefix(s, "[") {
			if h, p, err := net.SplitHostPort(s); err == nil {
				host = h
				if n, convErr := strconv.Atoi(p); convErr == nil && n > 0 && n <= 65535 {
					parsedPort = n
				} else {
					return ParsedTSPUTarget{}, fmt.Errorf(i18n.T("некорректный порт: %q", "invalid port: %q"), p)
				}
			} else {
				host = strings.Trim(s, "[]")
			}
		} else if strings.Count(s, ":") == 1 {
			if h, p, err := net.SplitHostPort(s); err == nil {
				host = h
				if n, convErr := strconv.Atoi(p); convErr == nil && n > 0 && n <= 65535 {
					parsedPort = n
				} else {
					return ParsedTSPUTarget{}, fmt.Errorf(i18n.T("некорректный порт: %q", "invalid port: %q"), p)
				}
			} else {
				host = s
			}
		} else {
			host = s
		}
	}

	host = strings.TrimSuffix(strings.TrimSpace(host), ".")
	if host == "" {
		return ParsedTSPUTarget{}, fmt.Errorf(i18n.T("не удалось выделить хост из %q", "could not extract host from %q"), raw)
	}

	port := explicitPort
	if port <= 0 {
		port = parsedPort
	}
	if port <= 0 {
		switch mode {
		case TSPUModeHTTP:
			port = 80
		case TSPUModeSSH:
			port = 22
		case TSPUModeTCP:
			return ParsedTSPUTarget{}, errors.New(i18n.T("для режима TCP укажите номер порта (например, 1.2.3.4:5432 или в поле порта)", "for TCP mode specify a port number (e.g. 1.2.3.4:5432 or in the port field)"))
		default:
			port = 443
		}
	}
	if port < 1 || port > 65535 {
		return ParsedTSPUTarget{}, fmt.Errorf(i18n.T("порт должен быть в диапазоне 1–65535 (получено %d)", "port must be in range 1–65535 (got %d)"), port)
	}

	ip := net.ParseIP(host)
	isIP := ip != nil
	asciiHost := host
	if !isIP {
		if converted, err := idna.Lookup.ToASCII(host); err == nil && converted != "" {
			asciiHost = converted
		}
	}

	return ParsedTSPUTarget{
		Host:  host,
		ASCII: asciiHost,
		Port:  port,
		IsIP:  isIP,
		Mode:  mode,
	}, nil
}

// RunTSPUCheck runs the full non-blocking-friendly TSPU/DPI diagnostic pipeline.
// onUpdate (optional) is invoked after each stage completes so the UI updates live.
func RunTSPUCheck(ctx context.Context, req TSPUCheckRequest, onUpdate func(TSPUCheckResult)) TSPUCheckResult {
	res := TSPUCheckResult{
		Target:    strings.TrimSpace(req.Target),
		Mode:      req.Mode,
		StartedAt: time.Now(),
		Verdict: TSPUVerdict{
			Code:  VerdictRunning,
			Title: i18n.T("Выполняется диагностика...", "Running diagnostics..."),
		},
	}

	parsed, err := ParseTSPUTarget(req.Target, req.Mode, req.Port)
	if err != nil {
		res.Error = err.Error()
		res.Done = true
		res.FinishedAt = time.Now()
		res.Verdict = TSPUVerdict{
			Code:        VerdictInconclusive,
			Confidence:  i18n.T("Низкая", "Low"),
			Title:       i18n.T("Некорректный адрес", "Invalid address"),
			Explanation: err.Error(),
		}
		if onUpdate != nil {
			onUpdate(cloneTSPUResult(res))
		}
		return res
	}

	res.Host = parsed.Host
	res.Port = parsed.Port
	res.IsIP = parsed.IsIP
	res.Mode = parsed.Mode
	res.Signals.IsIP = parsed.IsIP
	res.Signals.Mode = parsed.Mode
	if req.Binding.IsAuto() {
		res.Signals.LocalInterfaceLabel = i18n.T("Авто (маршрут ОС)", "Auto (OS route)")
	} else {
		res.Signals.LocalInterfaceLabel = req.Binding.InterfaceName
	}

	// Pre-populate stages so UI shows the full checklist immediately.
	res.Stages = buildInitialTSPUStages(parsed, req)
	emit := func() {
		if onUpdate != nil {
			onUpdate(cloneTSPUResult(res))
		}
	}
	setStage := func(id string, status TSPUStageStatus, summary, detail string, dur time.Duration) {
		for i := range res.Stages {
			if res.Stages[i].ID == id {
				res.Stages[i].Status = status
				res.Stages[i].Summary = summary
				res.Stages[i].Detail = detail
				res.Stages[i].DurationMs = float64(dur.Microseconds()) / 1000.0
				break
			}
		}
		emit()
	}

	emit()

	// Stage 1: DNS vs DoH (skipped for raw IP targets)
	targetIP := parsed.Host
	if parsed.IsIP {
		res.ResolvedIP = parsed.Host
		setStage("dns", TSPUStageSkipped, i18n.T("Пропущено (указан IP-адрес)", "Skipped (IP address given)"), i18n.T("Для проверки по голому IP этап DNS не требуется.", "DNS check is not required for a bare IP address."), 0)
	} else {
		if ctx.Err() != nil {
			return finalizeCanceledTSPU(res, emit)
		}
		setStage("dns", TSPUStageRunning, i18n.T("Сверяем системный DNS и шифрованный DoH...", "Comparing system DNS and encrypted DoH..."), "", 0)
		t0 := time.Now()
		ipResolved, stStatus, stSum, stDet := runTSPUDNSStage(ctx, parsed.ASCII, req.Binding, &res)
		setStage("dns", stStatus, stSum, stDet, time.Since(t0))
		if ipResolved != "" {
			targetIP = ipResolved
			res.ResolvedIP = ipResolved
		}
	}

	// If DNS could not resolve any IP at all, skip direct IP tests but still run external/compare if helpful.
	hasTargetIP := net.ParseIP(targetIP) != nil

	// Stage 2: ICMP Ping (fast reachability signal)
	if !hasTargetIP {
		setStage("icmp", TSPUStageSkipped, i18n.T("Нет IP-адреса для пинга", "No IP address to ping"), "", 0)
	} else if ctx.Err() != nil {
		return finalizeCanceledTSPU(res, emit)
	} else {
		setStage("icmp", TSPUStageRunning, i18n.T("Отправляем ICMP-эхо (2 пакета)...", "Sending ICMP echo (2 packets)..."), "", 0)
		t0 := time.Now()
		stStatus, stSum, stDet := runTSPUICMPStage(ctx, targetIP, req.Binding, &res.Signals)
		setStage("icmp", stStatus, stSum, stDet, time.Since(t0))
	}

	// Stage 3: TCP Connect
	if !hasTargetIP {
		setStage("tcp", TSPUStageSkipped, i18n.T("Нет IP-адреса для TCP-подключения", "No IP address for TCP connect"), "", 0)
	} else if ctx.Err() != nil {
		return finalizeCanceledTSPU(res, emit)
	} else {
		setStage("tcp", TSPUStageRunning, i18n.Tf("Подключаемся к %s:%d...", "Connecting to %s:%d...", targetIP, parsed.Port), "", 0)
		t0 := time.Now()
		stStatus, stSum, stDet := runTSPUTCPStage(ctx, targetIP, parsed.Port, req.Binding, &res.Signals)
		setStage("tcp", stStatus, stSum, stDet, time.Since(t0))
	}

	// Stage 4: Protocol DPI inspection (depends on mode and TCP result)
	if ctx.Err() != nil {
		return finalizeCanceledTSPU(res, emit)
	}
	switch parsed.Mode {
	case TSPUModeHTTPS:
		if !res.Signals.TCPOK {
			setStage("tls_sni", TSPUStageSkipped, i18n.T("Пропущено (TCP-соединение не установлено)", "Skipped (TCP connection failed)"), "", 0)
			setStage("payload_16k", TSPUStageSkipped, i18n.T("Пропущено (TCP-соединение не установлено)", "Skipped (TCP connection failed)"), "", 0)
		} else {
			setStage("tls_sni", TSPUStageRunning, i18n.T("Проверяем TLS-рукопожатие и контрольный SNI...", "Checking TLS handshake and control SNI..."), "", 0)
			t0 := time.Now()
			stStatus, stSum, stDet := runTSPUTLSStage(ctx, targetIP, parsed, req.Binding, &res.Signals)
			setStage("tls_sni", stStatus, stSum, stDet, time.Since(t0))

			if ctx.Err() != nil {
				return finalizeCanceledTSPU(res, emit)
			}
			if !res.Signals.TLSRealOK {
				setStage("payload_16k", TSPUStageSkipped, i18n.T("Пропущено (TLS не установлен)", "Skipped (TLS handshake failed)"), "", 0)
			} else {
				setStage("payload_16k", TSPUStageRunning, i18n.T("Читаем поток данных (ловим обрыв на ~16 КБ)...", "Reading stream (detecting ~16 KB DPI stall)..."), "", 0)
				t1 := time.Now()
				pStatus, pSum, pDet := runTSPUPayload16KStage(ctx, targetIP, parsed, req.Binding, &res.Signals)
				setStage("payload_16k", pStatus, pSum, pDet, time.Since(t1))
			}
		}

	case TSPUModeHTTP:
		if !res.Signals.TCPOK {
			setStage("http_dpi", TSPUStageSkipped, i18n.T("Пропущено (TCP-соединение не установлено)", "Skipped (TCP connection failed)"), "", 0)
		} else {
			setStage("http_dpi", TSPUStageRunning, i18n.T("Отправляем HTTP-запрос и проверяем ответ на заглушку...", "Sending HTTP request and checking for block page..."), "", 0)
			t0 := time.Now()
			stStatus, stSum, stDet := runTSPUHTTPStage(ctx, targetIP, parsed, req.Binding, &res.Signals)
			setStage("http_dpi", stStatus, stSum, stDet, time.Since(t0))
		}

	case TSPUModeSSH:
		if !res.Signals.TCPOK {
			setStage("ssh_dpi", TSPUStageSkipped, i18n.T("Пропущено (TCP-соединение не установлено)", "Skipped (TCP connection failed)"), "", 0)
		} else {
			setStage("ssh_dpi", TSPUStageRunning, i18n.T("Читаем SSH-баннер и проверяем стабильность обмена...", "Reading SSH banner and checking handshake stability..."), "", 0)
			t0 := time.Now()
			stStatus, stSum, stDet := runTSPUSSHStage(ctx, targetIP, parsed.Port, req.Binding, &res.Signals)
			setStage("ssh_dpi", stStatus, stSum, stDet, time.Since(t0))
		}

	case TSPUModeTCP:
		if !res.Signals.TCPOK {
			setStage("tcp_dpi", TSPUStageSkipped, i18n.T("Пропущено (TCP-соединение не установлено)", "Skipped (TCP connection failed)"), "", 0)
		} else {
			setStage("tcp_dpi", TSPUStageRunning, i18n.T("Проверяем удержание TCP-канала (1.5 с)...", "Checking TCP stream stability (1.5s)..."), "", 0)
			t0 := time.Now()
			stStatus, stSum, stDet := runTSPUTCPHoldStage(ctx, targetIP, parsed.Port, req.Binding)
			setStage("tcp_dpi", stStatus, stSum, stDet, time.Since(t0))
		}
	}

	// Stage 5: Independent foreign vantage points (check-host.net)
	if req.UseExternalCheck {
		if ctx.Err() != nil {
			return finalizeCanceledTSPU(res, emit)
		}
		setStage("external", TSPUStageRunning, i18n.T("Опрашиваем независимые узлы в Европе и США...", "Querying independent nodes in Europe & US..."), "", 0)
		t0 := time.Now()
		stStatus, stSum, stDet := runTSPUExternalStage(ctx, targetIP, parsed, req.Binding, &res)
		setStage("external", stStatus, stSum, stDet, time.Since(t0))
	}

	// Stage 6: Secondary interface comparison (e.g. VPN)
	if req.CompareBinding != nil && !req.CompareBinding.IsAuto() {
		if ctx.Err() != nil {
			return finalizeCanceledTSPU(res, emit)
		}
		res.Signals.CompareLabel = req.CompareBinding.InterfaceName
		setStage("compare", TSPUStageRunning, i18n.Tf("Проверяем через адаптер «%s»...", "Testing via adapter %q...", req.CompareBinding.InterfaceName), "", 0)
		t0 := time.Now()
		stStatus, stSum, stDet := runTSPUCompareStage(ctx, targetIP, parsed, *req.CompareBinding, &res.Signals)
		setStage("compare", stStatus, stSum, stDet, time.Since(t0))
	}

	res.Verdict = EvaluateTSPUVerdict(res.Signals)
	res.Done = true
	res.FinishedAt = time.Now()
	emit()
	return res
}

func finalizeCanceledTSPU(res TSPUCheckResult, emit func()) TSPUCheckResult {
	for i := range res.Stages {
		if res.Stages[i].Status == TSPUStageRunning || res.Stages[i].Status == TSPUStagePending {
			res.Stages[i].Status = TSPUStageSkipped
			res.Stages[i].Summary = i18n.T("Остановлено пользователем", "Stopped by user")
		}
	}
	res.Done = true
	res.FinishedAt = time.Now()
	res.Verdict = TSPUVerdict{
		Code:        VerdictInconclusive,
		Confidence:  i18n.T("Низкая", "Low"),
		Title:       i18n.T("Проверка остановлена", "Check stopped"),
		Explanation: i18n.T("Диагностика была прервана до завершения всех этапов.", "Diagnostics were canceled before all stages finished."),
	}
	emit()
	return res
}

func buildInitialTSPUStages(parsed ParsedTSPUTarget, req TSPUCheckRequest) []TSPUStage {
	pending := i18n.T("Ожидание...", "Pending...")
	stages := []TSPUStage{
		{ID: "dns", Name: i18n.T("1. DNS и сверка с DoH", "1. DNS vs DoH check"), Status: TSPUStagePending, Summary: pending},
		{ID: "icmp", Name: i18n.T("2. Доступность узла (ICMP)", "2. Host reachability (ICMP)"), Status: TSPUStagePending, Summary: pending},
		{ID: "tcp", Name: i18n.Tf("3. TCP-порт %d", "3. TCP port %d", parsed.Port), Status: TSPUStagePending, Summary: pending},
	}
	switch parsed.Mode {
	case TSPUModeHTTPS:
		stages = append(stages,
			TSPUStage{ID: "tls_sni", Name: i18n.T("4. TLS и контрольный тест SNI", "4. TLS & control SNI test"), Status: TSPUStagePending, Summary: pending},
			TSPUStage{ID: "payload_16k", Name: i18n.T("5. Поток данных (тест 16 КБ)", "5. Stream payload (16 KB test)"), Status: TSPUStagePending, Summary: pending},
		)
	case TSPUModeHTTP:
		stages = append(stages,
			TSPUStage{ID: "http_dpi", Name: i18n.T("4. HTTP-ответ и детектор заглушки", "4. HTTP response & block page check"), Status: TSPUStagePending, Summary: pending},
		)
	case TSPUModeSSH:
		stages = append(stages,
			TSPUStage{ID: "ssh_dpi", Name: i18n.T("4. SSH-баннер и DPI-фильтр", "4. SSH banner & DPI filter"), Status: TSPUStagePending, Summary: pending},
		)
	case TSPUModeTCP:
		stages = append(stages,
			TSPUStage{ID: "tcp_dpi", Name: i18n.T("4. Удержание TCP-соединения", "4. TCP connection hold"), Status: TSPUStagePending, Summary: pending},
		)
	}
	if req.UseExternalCheck {
		stages = append(stages, TSPUStage{
			ID:      "external",
			Name:    i18n.T("Внешняя проверка (Европа/США)", "External check (Europe/US)"),
			Status:  TSPUStagePending,
			Summary: pending,
		})
	}
	if req.CompareBinding != nil && !req.CompareBinding.IsAuto() {
		stages = append(stages, TSPUStage{
			ID:      "compare",
			Name:    i18n.Tf("Сравнение через «%s»", "Compare via %q", req.CompareBinding.InterfaceName),
			Status:  TSPUStagePending,
			Summary: pending,
		})
	}
	return stages
}

func cloneTSPUResult(r TSPUCheckResult) TSPUCheckResult {
	out := r
	out.Stages = append([]TSPUStage(nil), r.Stages...)
	out.ExternalNodes = append([]ExternalNodeResult(nil), r.ExternalNodes...)
	out.LocalDNSIPs = append([]string(nil), r.LocalDNSIPs...)
	out.DoHIPS = append([]string(nil), r.DoHIPS...)
	return out
}

// --- Stage 1: DNS vs DoH ---

type dohJSONResponse struct {
	Status int `json:"Status"`
	Answer []struct {
		Type int    `json:"type"`
		Data string `json:"data"`
	} `json:"Answer"`
}

func queryDoHA(ctx context.Context, asciiHost string, bind SourceBinding) ([]string, int, string, error) {
	endpoints := []struct {
		name string
		url  string
	}{
		{"Google DoH", "https://dns.google/resolve?name=" + url.QueryEscape(asciiHost) + "&type=A"},
		{"Cloudflare DoH", "https://1.1.1.1/dns-query?name=" + url.QueryEscape(asciiHost) + "&type=A"},
	}

	var lastErr error
	for _, ep := range endpoints {
		subCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		ips, status, err := fetchDoHEndpoint(subCtx, ep.url, bind)
		cancel()
		if err == nil {
			return ips, status, ep.name, nil
		}
		lastErr = err
	}
	return nil, -1, "", lastErr
}

func fetchDoHEndpoint(ctx context.Context, rawURL string, bind SourceBinding) ([]string, int, error) {
	dialer := MakeTCPDialer(bind, 3500*time.Millisecond, 0)
	tr := &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
		DialContext: func(dCtx context.Context, network, addr string) (net.Conn, error) {
			h, p, sErr := net.SplitHostPort(addr)
			if sErr != nil {
				return dialer.DialContext(dCtx, network, addr)
			}
			ipStr, rErr := resolveHTTPTargetIP(dCtx, h, bind)
			if rErr != nil {
				return nil, rErr
			}
			dialNet := network
			if bind.LocalIPv4() != nil {
				dialNet = "tcp4"
			}
			return dialer.DialContext(dCtx, dialNet, net.JoinHostPort(ipStr, p))
		},
		TLSHandshakeTimeout:   3500 * time.Millisecond,
		ResponseHeaderTimeout: 3500 * time.Millisecond,
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{Transport: tr, Timeout: 4 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, -1, err
	}
	req.Header.Set("Accept", "application/dns-json")
	req.Header.Set("User-Agent", UserAgentPresets[0].Value)

	resp, err := client.Do(req)
	if err != nil {
		return nil, -1, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, -1, fmt.Errorf("DoH HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return nil, -1, err
	}
	var parsed dohJSONResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, -1, err
	}
	var ips []string
	for _, ans := range parsed.Answer {
		if ans.Type == 1 {
			if ip := net.ParseIP(strings.TrimSpace(ans.Data)); ip != nil && ip.To4() != nil {
				ips = append(ips, ip.To4().String())
			}
		}
	}
	return ips, parsed.Status, nil
}

func isSuspiciousSpoofIP(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	if v4.IsLoopback() || v4.IsUnspecified() || v4.IsPrivate() || v4.IsLinkLocalUnicast() {
		return true
	}
	// CGNAT 100.64.0.0/10 is often used for ISP captive/block pages.
	if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
		return true
	}
	return false
}

func runTSPUDNSStage(ctx context.Context, asciiHost string, bind SourceBinding, res *TSPUCheckResult) (string, TSPUStageStatus, string, string) {
	var (
		localIPs  []string
		localErr  error
		dohIPs    []string
		dohStatus int
		dohName   string
		dohErr    error
	)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		lCtx, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
		defer cancel()
		ip, err := ResolveIPv4(lCtx, asciiHost, bind)
		if err == nil && ip != nil {
			localIPs = []string{ip.String()}
		} else {
			localErr = err
		}
	}()
	go func() {
		defer wg.Done()
		dohIPs, dohStatus, dohName, dohErr = queryDoHA(ctx, asciiHost, bind)
	}()
	wg.Wait()

	res.LocalDNSIPs = localIPs
	res.DoHIPS = dohIPs

	// Case 1: Both agree domain does not exist (NXDOMAIN = 3)
	if len(localIPs) == 0 && dohErr == nil && dohStatus == 3 {
		res.Signals.DNSNonExistent = true
		return "", TSPUStageError, i18n.T("Домен не существует (NXDOMAIN)", "Domain does not exist (NXDOMAIN)"), i18n.Tf("Ни локальный DNS, ни %s не нашли записей A для %s.", "Neither local DNS nor %s found A records for %s.", dohName, asciiHost)
	}

	// Case 2: Local DNS failed, but DoH resolved a real public IP -> DNS block!
	if len(localIPs) == 0 && len(dohIPs) > 0 {
		res.Signals.DNSBlocked = true
		return dohIPs[0], TSPUStageBlocked,
			i18n.Tf("DNS-блокировка: DoH вернул %s, локальный DNS не ответил", "DNS block: DoH returned %s, local DNS failed", dohIPs[0]),
			i18n.Tf("Локальный DNS: ошибка (%v). %s: %s. Дальнейшие тесты пойдут на IP из DoH.", "Local DNS error (%v). %s: %s. Further tests will use the DoH IP.", localErr, dohName, strings.Join(dohIPs, ", "))
	}

	// Case 3: Local DNS returned a loopback/private/CGNAT stub IP while DoH returned a public IP -> DNS spoofing!
	if len(localIPs) > 0 && len(dohIPs) > 0 && isSuspiciousSpoofIP(localIPs[0]) && !isSuspiciousSpoofIP(dohIPs[0]) {
		res.Signals.DNSSpoofed = true
		return dohIPs[0], TSPUStageBlocked,
			i18n.Tf("Подмена DNS: локально %s (заглушка), по DoH %s", "DNS spoofing: local %s (stub), DoH %s", localIPs[0], dohIPs[0]),
			i18n.Tf("Провайдер подменил ответ на %s. Реальный IP по %s: %s.", "ISP spoofed response to %s. Real IP via %s: %s.", localIPs[0], dohName, strings.Join(dohIPs, ", "))
	}

	// Case 4: Both failed
	if len(localIPs) == 0 && len(dohIPs) == 0 {
		return "", TSPUStageError, i18n.T("Не удалось получить IP-адрес", "Failed to resolve IP address"), i18n.Tf("Локальный DNS: %v; DoH: %v", "Local DNS: %v; DoH: %v", localErr, dohErr)
	}

	// Case 5: Local DNS succeeded (DoH either matched or was unavailable)
	chosen := localIPs[0]
	if dohErr != nil {
		return chosen, TSPUStageOK,
			i18n.Tf("IP: %s (DoH недоступен)", "IP: %s (DoH unavailable)", chosen),
			i18n.Tf("Локальный DNS: %s. Шифрованный DoH не ответил (%v).", "Local DNS: %s. Encrypted DoH failed (%v).", chosen, dohErr)
	}
	if len(dohIPs) > 0 {
		return chosen, TSPUStageOK,
			i18n.Tf("IP: %s (совпадает с %s)", "IP: %s (matches %s)", chosen, dohName),
			i18n.Tf("Локальный DNS: %s; %s: %s. Подмены DNS нет.", "Local DNS: %s; %s: %s. No DNS spoofing.", chosen, dohName, strings.Join(dohIPs, ", "))
	}
	return chosen, TSPUStageOK, fmt.Sprintf("IP: %s", chosen), i18n.T("Локальный DNS вернул IPv4-адрес.", "Local DNS returned an IPv4 address.")
}

// --- Stage 2: ICMP ---

func runTSPUICMPStage(ctx context.Context, ipStr string, bind SourceBinding, sig *tspuSignals) (TSPUStageStatus, string, string) {
	dstIP := net.ParseIP(ipStr).To4()
	if dstIP == nil {
		return TSPUStageSkipped, i18n.T("Пинг пропущен (IPv6)", "Ping skipped (IPv6)"), i18n.T("Нативный ICMP-пинг HopGlass работает по IPv4.", "HopGlass native ICMP ping uses IPv4.")
	}
	var okCount int
	var bestRTT time.Duration
	for i := 0; i < 2; i++ {
		if ctx.Err() != nil {
			break
		}
		r := SendICMPEcho(bind.LocalIPv4(), dstIP, 64, 32, false, 1000*time.Millisecond)
		if r.Reached {
			okCount++
			if bestRTT == 0 || r.RTT < bestRTT {
				bestRTT = r.RTT
			}
		}
	}
	if okCount > 0 {
		sig.ICMPReachable = true
		return TSPUStageOK,
			i18n.Tf("Пинг проходит (%d/2, %.1f мс)", "Ping OK (%d/2, %.1f ms)", okCount, float64(bestRTT.Microseconds())/1000.0),
			i18n.T("Базовый маршрут до IP-адреса работает.", "Basic route to the IP address works.")
	}
	return TSPUStageWarn,
		i18n.T("ICMP не отвечает (0/2)", "ICMP no reply (0/2)"),
		i18n.T("Узел не отвечает на пинг — это нормально, если на сервере закрыт ICMP, либо пакеты фильтруются.", "Host does not reply to ping — normal if ICMP is blocked on the server or filtered.")
}

// --- Stage 3: TCP Connect ---

func classifyNetErr(err error) (isTimeout, isReset, isRefused bool) {
	if err == nil {
		return false, false, false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		isTimeout = true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		isTimeout = true
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline exceeded") {
		isTimeout = true
	}
	// Windows Winsock error codes: WSAECONNRESET (10054), WSAECONNREFUSED (10061), WSAECONNABORTED (10053)
	var errno syscall.Errno
	if errors.As(err, &errno) {
		switch errno {
		case 10054, 10053:
			isReset = true
		case 10061:
			isRefused = true
		}
	}
	if strings.Contains(msg, "forcibly closed") || strings.Contains(msg, "connection reset") || strings.Contains(msg, "broken pipe") || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		isReset = true
	}
	if strings.Contains(msg, "actively refused") || strings.Contains(msg, "connection refused") {
		isRefused = true
	}
	return isTimeout, isReset, isRefused
}

func dialTSPUConn(ctx context.Context, ipStr string, port int, bind SourceBinding, timeout time.Duration) (net.Conn, error) {
	dCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	dialer := MakeTCPDialer(bind, timeout, 0)
	network := "tcp"
	if ip := net.ParseIP(ipStr); ip != nil && ip.To4() != nil {
		network = "tcp4"
	} else if bind.LocalIPv4() != nil {
		network = "tcp4"
	}
	return dialer.DialContext(dCtx, network, net.JoinHostPort(ipStr, strconv.Itoa(port)))
}

func runTSPUTCPStage(ctx context.Context, ipStr string, port int, bind SourceBinding, sig *tspuSignals) (TSPUStageStatus, string, string) {
	t0 := time.Now()
	conn, err := dialTSPUConn(ctx, ipStr, port, bind, 5*time.Second)
	dur := time.Since(t0)
	if err == nil {
		_ = conn.Close()
		sig.TCPOK = true
		return TSPUStageOK,
			i18n.Tf("TCP-соединение установлено (%.1f мс)", "TCP connection established (%.1f ms)", float64(dur.Microseconds())/1000.0),
			i18n.Tf("Порт %d на %s принимает подключения.", "Port %d on %s accepts connections.", port, ipStr)
	}
	isTimeout, isReset, isRefused := classifyNetErr(err)
	sig.TCPTimeout = isTimeout
	sig.TCPReset = isReset
	sig.TCPRefused = isRefused

	if isRefused {
		return TSPUStageError,
			i18n.Tf("Порт %d закрыт (Connection Refused)", "Port %d closed (Connection Refused)", port),
			i18n.T("Сервер сам отклонил подключение — обычно сервис остановлен или закрыт файрволом на сервере.", "The server actively refused the connection — usually the service is stopped or firewalled on the server.")
	}
	if isReset {
		return TSPUStageBlocked,
			i18n.T("Принудительный сброс соединения (TCP RST)", "Connection forcibly reset (TCP RST)"),
			i18n.Tf("Подключение к %s:%d было принудительно сброшено (%v).", "Connection to %s:%d was forcibly reset (%v).", ipStr, port, err)
	}
	if isTimeout {
		return TSPUStageWarn,
			i18n.T("Нет ответа на TCP SYN (тайм-аут 5 с)", "No reply to TCP SYN (5s timeout)"),
			i18n.T("Пакеты тихо пропадают: это может быть блокировка IP/порта на ТСПУ либо выключенный сервер. Уточняем по внешней проверке.", "Packets are silently dropped: could be IP/port blocking by DPI or a down server. Checking external nodes.")
	}
	return TSPUStageError, i18n.Tf("Ошибка TCP: %v", "TCP error: %v", err), err.Error()
}

// --- Stage 4A: HTTPS TLS + Control SNI test ---

func probeTLSHandshake(ctx context.Context, ipStr string, port int, serverName string, bind SourceBinding) (state tls.ConnectionState, err error) {
	conn, err := dialTSPUConn(ctx, ipStr, port, bind, 4*time.Second)
	if err != nil {
		return state, err
	}
	defer conn.Close()

	hCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	// JUSTIFIED-BY: TSPU/DPI probe inspects whether TLS handshake completes or gets dropped/reset by DPI;
	// certificate expiry or SNI mismatch (e.g. control SNI) must NOT be mistaken for a DPI drop.
	// UPGRADE: none — diagnostic probe by design.
	tc := tls.Client(conn, &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
		NextProtos:         []string{"http/1.1"},
	})
	if err := tc.HandshakeContext(hCtx); err != nil {
		return state, err
	}
	return tc.ConnectionState(), nil
}

// isServerTLSAlert returns true when the remote server itself replied with a TLS protocol alert
// (e.g. unrecognized_name / handshake_failure), proving packets reached the server past DPI.
func isServerTLSAlert(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "remote error: tls:")
}

func runTSPUTLSStage(ctx context.Context, ipStr string, parsed ParsedTSPUTarget, bind SourceBinding, sig *tspuSignals) (TSPUStageStatus, string, string) {
	sni := parsed.ASCII
	if parsed.IsIP {
		sni = ""
	}
	state, err := probeTLSHandshake(ctx, ipStr, parsed.Port, sni, bind)
	if err == nil {
		sig.TLSRealOK = true
		cn := ""
		if len(state.PeerCertificates) > 0 {
			cn = state.PeerCertificates[0].Subject.CommonName
		}
		return TSPUStageOK,
			i18n.Tf("TLS установлен (%s)", "TLS established (%s)", tlsVersionName(state.Version)),
			i18n.Tf("Рукопожатие с SNI %q прошло успешно. Сертификат: %q.", "Handshake with SNI %q succeeded. Certificate: %q.", sni, cn)
	}

	isTimeout, isReset, _ := classifyNetErr(err)
	sig.TLSRealTimeout = isTimeout
	sig.TLSRealReset = isReset

	// If target is a raw IP, SNI control comparison is not applicable.
	if parsed.IsIP {
		return TSPUStageWarn,
			i18n.Tf("TLS не установлен: %s", "TLS failed: %s", shortErr(err)),
			i18n.T("Проверка по IP-адресу без домена — контрольный SNI-тест не применяется.", "Bare IP check without domain — control SNI test does not apply.")
	}

	// Control test: dial the EXACT SAME IP:port with a neutral, unblocked SNI!
	// If the server responds (valid handshake OR server TLS alert), DPI is blocking the real SNI.
	controlSNI := "example.com"
	if strings.EqualFold(parsed.ASCII, "example.com") {
		controlSNI = "ya.ru"
	}
	_, ctrlErr := probeTLSHandshake(ctx, ipStr, parsed.Port, controlSNI, bind)
	if ctrlErr == nil || isServerTLSAlert(ctrlErr) {
		sig.TLSControlOK = true
		reason := i18n.T("тихий обрыв (тайм-аут)", "silent drop (timeout)")
		if isReset {
			reason = i18n.T("принудительный сброс (RST)", "forced reset (RST)")
		}
		return TSPUStageBlocked,
			i18n.Tf("ТСПУ блокирует по SNI (%s)", "DPI/TSPU blocks by SNI (%s)", reason),
			i18n.Tf("На %s:%d с реальным именем %q соединение обрывается (%s), но с нейтральным SNI %q тот же сервер отвечает по TLS!", "On %s:%d with real SNI %q the connection fails (%s), but with neutral SNI %q the same server responds over TLS!", ipStr, parsed.Port, parsed.Host, shortErr(err), controlSNI)
	}

	return TSPUStageWarn,
		i18n.Tf("TLS оборвался (%s)", "TLS failed (%s)", shortErr(err)),
		i18n.Tf("Контрольный SNI (%q) на том же IP тоже не прошёл (%s). Возможна блокировка IP или сбой TLS на сервере.", "Control SNI (%q) on the same IP also failed (%s). Possible IP block or server TLS issue.", controlSNI, shortErr(ctrlErr))
}

// --- Stage 4B: 16 KB DPI Throttle / Stall Test (HTTPS) ---

func runTSPUPayload16KStage(ctx context.Context, ipStr string, parsed ParsedTSPUTarget, bind SourceBinding, sig *tspuSignals) (TSPUStageStatus, string, string) {
	conn, err := dialTSPUConn(ctx, ipStr, parsed.Port, bind, 4*time.Second)
	if err != nil {
		return TSPUStageWarn, i18n.T("Не удалось открыть соединение для теста потока", "Failed to open connection for stream test"), shortErr(err)
	}
	defer conn.Close()

	sni := parsed.ASCII
	if parsed.IsIP {
		sni = ""
	}
	// JUSTIFIED-BY: 16KB DPI stall check runs after TLS probe; we inspect stream behavior even on self-signed certs.
	// UPGRADE: none — diagnostic probe by design.
	tc := tls.Client(conn, &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
		NextProtos:         []string{"http/1.1"},
	})
	hCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	err = tc.HandshakeContext(hCtx)
	cancel()
	if err != nil {
		return TSPUStageWarn, i18n.T("TLS оборвался при повторном соединении", "TLS failed on reconnect"), shortErr(err)
	}

	hostHdr := parsed.Host
	if parsed.Port != 443 {
		hostHdr = net.JoinHostPort(parsed.Host, strconv.Itoa(parsed.Port))
	}
	rawReq := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
		hostHdr, UserAgentPresets[0].Value)

	_ = tc.SetWriteDeadline(time.Now().Add(3 * time.Second))
	if _, err := tc.Write([]byte(rawReq)); err != nil {
		return TSPUStageWarn, i18n.T("Ошибка отправки HTTP-запроса", "Failed to send HTTP request"), shortErr(err)
	}

	_ = tc.SetReadDeadline(time.Now().Add(4 * time.Second))
	br := bufio.NewReaderSize(tc, 16*1024)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		isTimeout, isReset, _ := classifyNetErr(err)
		if isReset {
			sig.HTTPReset = true
			return TSPUStageBlocked, i18n.T("Сброс соединения после HTTP-запроса (RST)", "Connection reset after HTTP request (RST)"), shortErr(err)
		}
		if isTimeout {
			sig.Payload16KStall = true
			return TSPUStageBlocked, i18n.T("Зависание при ожидании HTTP-заголовков (тайм-аут)", "Stalled waiting for HTTP headers (timeout)"), i18n.T("TLS прошёл, но ответ сервера заблокирован или завис.", "TLS succeeded, but server response was blocked or stalled.")
		}
		return TSPUStageWarn, i18n.T("Ошибка чтения HTTP-заголовков", "Error reading HTTP headers"), shortErr(err)
	}
	defer resp.Body.Close()

	if stubReason := detectISPBlockPage(resp.StatusCode, resp.Header.Get("Location"), ""); stubReason != "" {
		sig.HTTPStubDetected = true
		return TSPUStageBlocked, stubReason, fmt.Sprintf("HTTP %d, Location: %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	// Read body in chunks up to 64 KB with a 3.5s per-chunk read deadline to detect the classic 16 KB TSPU freeze.
	const targetBytes = 64 * 1024
	buf := make([]byte, 4096)
	var total int
	var sample strings.Builder
	var stalled bool
	var readErr error

	for total < targetBytes {
		if ctx.Err() != nil {
			break
		}
		_ = tc.SetReadDeadline(time.Now().Add(3500 * time.Millisecond))
		n, rErr := resp.Body.Read(buf)
		if n > 0 {
			total += n
			if sample.Len() < 4096 {
				take := n
				if sample.Len()+take > 4096 {
					take = 4096 - sample.Len()
				}
				sample.Write(buf[:take])
			}
		}
		if rErr != nil {
			if errors.Is(rErr, io.EOF) {
				break
			}
			isTimeout, isReset, _ := classifyNetErr(rErr)
			if isTimeout || isReset {
				stalled = true
			}
			readErr = rErr
			break
		}
	}

	if stubReason := detectISPBlockPage(resp.StatusCode, resp.Header.Get("Location"), sample.String()); stubReason != "" {
		sig.HTTPStubDetected = true
		return TSPUStageBlocked, stubReason, i18n.Tf("HTTP %d, прочитано %d байт", "HTTP %d, read %d bytes", resp.StatusCode, total)
	}

	// Classic TSPU 16 KB drop signature: connection stalled mid-stream around 8..32 KB before EOF/Content-Length!
	if stalled && total >= 4096 && total <= 36*1024 {
		sig.Payload16KStall = true
		return TSPUStageBlocked,
			i18n.Tf("Характерный обрыв ТСПУ на %.1f КБ!", "Characteristic DPI stall at %.1f KB!", float64(total)/1024.0),
			i18n.Tf("HTTP %d получен, но поток намертво завис/оборвался после %d байт (%s). Это типичная блокировка ТСПУ по лимиту 16 КБ.", "HTTP %d received, but stream stalled/dropped after %d bytes (%s). Typical DPI 16 KB limit block.", resp.StatusCode, total, shortErr(readErr))
	}
	if stalled {
		sig.Payload16KStall = true
		return TSPUStageBlocked,
			i18n.Tf("Поток завис после %.1f КБ", "Stream stalled after %.1f KB", float64(total)/1024.0),
			i18n.Tf("HTTP %d, но передача данных прервалась: %s.", "HTTP %d, but transfer was interrupted: %s.", resp.StatusCode, shortErr(readErr))
	}

	sig.PayloadOK = true
	return TSPUStageOK,
		i18n.Tf("HTTP %d, данные идут стабильно (%.1f КБ)", "HTTP %d, stream stable (%.1f KB)", resp.StatusCode, float64(total)/1024.0),
		i18n.T("Обрыва на 16 КБ и страниц-заглушек не обнаружено.", "No 16 KB drop or block pages detected.")
}

// --- Stage 4C: Plain HTTP (port 80) DPI / Stub detection ---

func detectISPBlockPage(statusCode int, location, bodySample string) string {
	if statusCode == 451 {
		return i18n.T("HTTP 451 (Доступ ограничен по юридическим причинам)", "HTTP 451 (Unavailable For Legal Reasons)")
	}
	locLow := strings.ToLower(location)
	stubMarkers := []string{
		"warning.rt.ru", "block.mts.ru", "blocked.mts.ru", "block.beeline.ru",
		"megasite.megafon.ru", "zapret-info", "eais.rkn.gov.ru", "blocklist.rkn",
		"fz139", "149-fz", "forbidden.domru", "lawfilter",
	}
	for _, m := range stubMarkers {
		if strings.Contains(locLow, m) {
			return i18n.Tf("Редирект на страницу-заглушку провайдера (%s)", "Redirect to ISP block page (%s)", m)
		}
	}
	bodyLow := strings.ToLower(bodySample)
	for _, m := range stubMarkers {
		if strings.Contains(bodyLow, m) {
			return i18n.Tf("Обнаружена страница-заглушка провайдера (%s)", "ISP block page detected (%s)", m)
		}
	}
	if strings.Contains(bodyLow, "доступ к запрашиваемому ресурсу ограничен") ||
		strings.Contains(bodyLow, "единый реестр доменных имен") {
		return i18n.T("Обнаружена страница-заглушка провайдера (реестр ограничений)", "ISP block page detected (restriction registry)")
	}
	return ""
}

func runTSPUHTTPStage(ctx context.Context, ipStr string, parsed ParsedTSPUTarget, bind SourceBinding, sig *tspuSignals) (TSPUStageStatus, string, string) {
	conn, err := dialTSPUConn(ctx, ipStr, parsed.Port, bind, 4*time.Second)
	if err != nil {
		return TSPUStageWarn, i18n.T("Не удалось открыть HTTP-соединение", "Failed to open HTTP connection"), shortErr(err)
	}
	defer conn.Close()

	hostHdr := parsed.Host
	if parsed.Port != 80 {
		hostHdr = net.JoinHostPort(parsed.Host, strconv.Itoa(parsed.Port))
	}
	rawReq := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: */*\r\nConnection: close\r\n\r\n",
		hostHdr, UserAgentPresets[0].Value)

	_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte(rawReq)); err != nil {
		return TSPUStageWarn, i18n.T("Ошибка отправки HTTP-запроса", "Failed to send HTTP request"), shortErr(err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReaderSize(conn, 8192)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		isTimeout, isReset, _ := classifyNetErr(err)
		if isReset {
			sig.HTTPReset = true
			return TSPUStageBlocked, i18n.T("DPI сбросил HTTP-соединение после заголовка Host (RST)", "DPI reset HTTP connection after Host header (RST)"), shortErr(err)
		}
		if isTimeout {
			return TSPUStageWarn, i18n.T("Тайм-аут ожидания HTTP-ответа", "HTTP response timeout"), shortErr(err)
		}
		return TSPUStageWarn, i18n.T("Ошибка чтения HTTP-ответа", "Error reading HTTP response"), shortErr(err)
	}
	defer resp.Body.Close()

	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if stubReason := detectISPBlockPage(resp.StatusCode, resp.Header.Get("Location"), string(bodyBytes)); stubReason != "" {
		sig.HTTPStubDetected = true
		return TSPUStageBlocked, stubReason, fmt.Sprintf("HTTP %d, Location: %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	sig.HTTPOK = true
	return TSPUStageOK,
		i18n.Tf("HTTP %d (заглушек нет)", "HTTP %d (no block page)", resp.StatusCode),
		i18n.Tf("Сервер ответил %s, Location: %q.", "Server replied %s, Location: %q.", resp.Status, resp.Header.Get("Location"))
}

// --- Stage 4D: SSH Banner & DPI Check ---

func runTSPUSSHStage(ctx context.Context, ipStr string, port int, bind SourceBinding, sig *tspuSignals) (TSPUStageStatus, string, string) {
	conn, err := dialTSPUConn(ctx, ipStr, port, bind, 4*time.Second)
	if err != nil {
		return TSPUStageWarn, i18n.T("Не удалось открыть SSH-соединение", "Failed to open SSH connection"), shortErr(err)
	}
	defer conn.Close()

	_ = conn.SetReadDeadline(time.Now().Add(4 * time.Second))
	br := bufio.NewReader(conn)
	bannerLine, err := br.ReadString('\n')
	if err != nil {
		isTimeout, isReset, _ := classifyNetErr(err)
		if isReset {
			sig.SSHResetAfterBanner = true
			return TSPUStageBlocked, i18n.T("Сброс соединения до получения SSH-баннера (RST)", "Connection reset before SSH banner (RST)"), shortErr(err)
		}
		if isTimeout {
			sig.SSHBannerTimeout = true
			return TSPUStageWarn, i18n.T("TCP открыт, но SSH-баннер не пришёл (тайм-аут)", "TCP open, but SSH banner timed out"), i18n.T("Либо порт не принадлежит SSH, либо DPI/файрвол режет обмен.", "Either port is not SSH, or DPI/firewall blocks the exchange.")
		}
		return TSPUStageWarn, i18n.T("Ошибка чтения SSH-баннера", "Error reading SSH banner"), shortErr(err)
	}
	banner := strings.TrimSpace(bannerLine)
	if !strings.HasPrefix(banner, "SSH-") {
		return TSPUStageWarn,
			i18n.Tf("Ответ не похож на SSH: %q", "Reply does not look like SSH: %q", truncateTSPU(banner, 48)),
			i18n.T("Сервер ответил на порту, но строка приветствия не начинается с SSH-.", "Server replied on the port, but banner does not start with SSH-.")
	}

	// Send client banner and verify DPI does not RST the connection when KEXINIT begins.
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte("SSH-2.0-HopGlass_Diag\r\n")); err != nil {
		sig.SSHResetAfterBanner = true
		return TSPUStageBlocked, i18n.T("Соединение оборвалось при отправке SSH-баннера", "Connection dropped while sending SSH banner"), shortErr(err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(2500 * time.Millisecond))
	kexProbe := make([]byte, 16)
	n, kErr := br.Read(kexProbe)
	if kErr != nil && n == 0 {
		_, isReset, _ := classifyNetErr(kErr)
		if isReset {
			sig.SSHResetAfterBanner = true
			return TSPUStageBlocked,
				i18n.T("DPI оборвал SSH сразу после обмена баннерами (RST)", "DPI dropped SSH right after banner exchange (RST)"),
				i18n.Tf("Баннер %q получен, но сразу после ответа клиента соединение сброшено (%s).", "Banner %q received, but connection was reset right after client reply (%s).", truncateTSPU(banner, 60), shortErr(kErr))
		}
	}

	sig.SSHOK = true
	return TSPUStageOK,
		i18n.Tf("SSH отвечает (%s)", "SSH responding (%s)", truncateTSPU(banner, 48)),
		i18n.T("Приветствие SSH-сервера получено и соединение не сброшено при начале обмена ключами.", "SSH server greeting received and connection remained open during key exchange.")
}

// --- Stage 4E: Generic TCP Stability Check ---

func runTSPUTCPHoldStage(ctx context.Context, ipStr string, port int, bind SourceBinding) (TSPUStageStatus, string, string) {
	conn, err := dialTSPUConn(ctx, ipStr, port, bind, 4*time.Second)
	if err != nil {
		return TSPUStageWarn, i18n.T("Не удалось открыть соединение", "Failed to open connection"), shortErr(err)
	}
	defer conn.Close()

	_ = conn.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
	buf := make([]byte, 128)
	n, err := conn.Read(buf)
	if n > 0 {
		preview := strings.TrimSpace(string(buf[:n]))
		return TSPUStageOK,
			i18n.Tf("Сервис активен, получен баннер (%d байт)", "Service active, banner received (%d bytes)", n),
			i18n.Tf("Ответ сервиса: %q", "Service reply: %q", truncateTSPU(preview, 80))
	}
	if err != nil {
		isTimeout, isReset, _ := classifyNetErr(err)
		if isTimeout {
			return TSPUStageOK,
				i18n.T("TCP-канал стабильно удерживается (1.5 с)", "TCP stream stays stable (1.5s)"),
				i18n.T("Мгновенного сброса DPI (RST) нет; сервис ждёт команду клиента.", "No immediate DPI reset (RST); service is waiting for client data.")
		}
		if isReset {
			return TSPUStageWarn,
				i18n.T("Соединение сразу закрыто после подключения", "Connection closed immediately after connect"),
				shortErr(err)
		}
	}
	return TSPUStageOK, i18n.T("TCP-соединение установлено и стабильно", "TCP connection established and stable"), ""
}

// --- Stage 5: External Foreign Check (check-host.net) ---

var (
	checkHostNodesMu     sync.Mutex
	checkHostNodesCached []string
	checkHostNodesAt     time.Time
)

func makeExternalHTTPClient(bind SourceBinding, timeout time.Duration) (*http.Client, func()) {
	dialer := MakeTCPDialer(bind, timeout, 0)
	tr := &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
		DialContext: func(dCtx context.Context, network, addr string) (net.Conn, error) {
			h, p, sErr := net.SplitHostPort(addr)
			if sErr != nil {
				return dialer.DialContext(dCtx, network, addr)
			}
			ipStr, rErr := resolveHTTPTargetIP(dCtx, h, bind)
			if rErr != nil {
				return nil, rErr
			}
			dialNet := network
			if bind.LocalIPv4() != nil {
				dialNet = "tcp4"
			}
			return dialer.DialContext(dCtx, dialNet, net.JoinHostPort(ipStr, p))
		},
		TLSHandshakeTimeout:   4 * time.Second,
		ResponseHeaderTimeout: timeout,
	}
	return &http.Client{Transport: tr, Timeout: timeout}, tr.CloseIdleConnections
}

func pickForeignCheckHostNodes(ctx context.Context, client *http.Client) []string {
	checkHostNodesMu.Lock()
	if len(checkHostNodesCached) > 0 && time.Since(checkHostNodesAt) < 10*time.Minute {
		out := append([]string(nil), checkHostNodesCached...)
		checkHostNodesMu.Unlock()
		return out
	}
	checkHostNodesMu.Unlock()

	nCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(nCtx, http.MethodGet, "https://check-host.net/nodes/hosts", nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return nil
	}
	var payload struct {
		Nodes map[string]struct {
			Location []string `json:"location"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil
	}

	// Prefer independent European & US vantage points (avoid censored jurisdictions).
	preferredCC := []string{"de", "nl", "us", "fi", "fr", "gb", "ch", "se", "at", "pl"}
	byCC := make(map[string][]string)
	for nodeName, info := range payload.Nodes {
		if len(info.Location) == 0 {
			continue
		}
		cc := strings.ToLower(info.Location[0])
		byCC[cc] = append(byCC[cc], nodeName)
	}
	for cc := range byCC {
		sort.Strings(byCC[cc])
	}

	var picked []string
	for _, cc := range preferredCC {
		if list := byCC[cc]; len(list) > 0 {
			picked = append(picked, list[0])
			if len(picked) >= 4 {
				break
			}
		}
	}
	if len(picked) > 0 {
		checkHostNodesMu.Lock()
		checkHostNodesCached = append([]string(nil), picked...)
		checkHostNodesAt = time.Now()
		checkHostNodesMu.Unlock()
	}
	return picked
}

type checkHostStartResp struct {
	OK            int                 `json:"ok"`
	RequestID     string              `json:"request_id"`
	PermanentLink string              `json:"permanent_link"`
	Nodes         map[string][]string `json:"nodes"`
}

func runTSPUExternalStage(ctx context.Context, ipStr string, parsed ParsedTSPUTarget, bind SourceBinding, res *TSPUCheckResult) (TSPUStageStatus, string, string) {
	extCtx, cancel := context.WithTimeout(ctx, 13*time.Second)
	defer cancel()

	client, cleanup := makeExternalHTTPClient(bind, 5*time.Second)
	defer cleanup()

	nodes := pickForeignCheckHostNodes(extCtx, client)

	// Decide check-http (for web domains) vs check-tcp (for raw IP, SSH, custom TCP ports)
	useHTTP := !parsed.IsIP && (parsed.Mode == TSPUModeHTTPS || parsed.Mode == TSPUModeHTTP)
	var apiURL string
	if useHTTP {
		scheme := "https"
		if parsed.Mode == TSPUModeHTTP {
			scheme = "http"
		}
		targetURL := fmt.Sprintf("%s://%s", scheme, parsed.ASCII)
		if (scheme == "https" && parsed.Port != 443) || (scheme == "http" && parsed.Port != 80) {
			targetURL = fmt.Sprintf("%s://%s:%d", scheme, parsed.ASCII, parsed.Port)
		}
		apiURL = "https://check-host.net/check-http?host=" + url.QueryEscape(targetURL)
	} else {
		hostPort := net.JoinHostPort(parsed.ASCII, strconv.Itoa(parsed.Port))
		if ipStr != "" && net.ParseIP(ipStr) != nil {
			hostPort = net.JoinHostPort(ipStr, strconv.Itoa(parsed.Port))
		}
		apiURL = "https://check-host.net/check-tcp?host=" + url.QueryEscape(hostPort)
	}
	if len(nodes) > 0 {
		for _, n := range nodes {
			apiURL += "&node=" + url.QueryEscape(n)
		}
	} else {
		apiURL += "&max_nodes=4"
	}

	req, err := http.NewRequestWithContext(extCtx, http.MethodGet, apiURL, nil)
	if err != nil {
		return TSPUStageWarn, i18n.T("Ошибка подготовки внешнего запроса", "Failed to build external request"), shortErr(err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return TSPUStageWarn, i18n.T("Внешний сервис check-host.net недоступен", "External service check-host.net unavailable"), i18n.Tf("Не удалось связаться с check-host.net (%s). Вердикт построен по локальным тестам.", "Could not reach check-host.net (%s). Verdict is based on local checks.", shortErr(err))
	}
	body, rErr := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	_ = resp.Body.Close()
	if rErr != nil || resp.StatusCode != http.StatusOK {
		return TSPUStageWarn, fmt.Sprintf("check-host.net HTTP %d", resp.StatusCode), i18n.T("Внешняя проверка временно недоступна.", "External check is temporarily unavailable.")
	}

	var startResp checkHostStartResp
	if err := json.Unmarshal(body, &startResp); err != nil || startResp.RequestID == "" {
		return TSPUStageWarn, i18n.T("Некорректный ответ check-host.net", "Invalid check-host.net response"), i18n.T("Внешняя проверка не вернула request_id.", "External check did not return request_id.")
	}
	res.ExternalLink = startResp.PermanentLink
	res.Signals.ExternalAttempted = true

	// Poll /check-result/<id> up to 5 times (every 1.4s) until all nodes finish.
	resultURL := "https://check-host.net/check-result/" + url.PathEscape(startResp.RequestID)
	var rawResults map[string]json.RawMessage
pollLoop:
	for attempt := 0; attempt < 5; attempt++ {
		wait := 1600 * time.Millisecond
		if attempt == 0 {
			wait = 2200 * time.Millisecond
		}
		select {
		case <-extCtx.Done():
			break pollLoop
		case <-time.After(wait):
		}
		if extCtx.Err() != nil {
			break
		}
		pReq, pErr := http.NewRequestWithContext(extCtx, http.MethodGet, resultURL, nil)
		if pErr != nil {
			continue
		}
		pReq.Header.Set("Accept", "application/json")
		pResp, pErr := client.Do(pReq)
		if pErr != nil {
			continue
		}
		pBody, _ := io.ReadAll(io.LimitReader(pResp.Body, 128*1024))
		_ = pResp.Body.Close()
		var decoded map[string]json.RawMessage
		if json.Unmarshal(pBody, &decoded) != nil {
			continue
		}
		rawResults = decoded
		pending := 0
		for _, v := range decoded {
			if strings.TrimSpace(string(v)) == "null" {
				pending++
			}
		}
		if len(decoded) > 0 && pending == 0 {
			break
		}
	}

	nodeResults := parseCheckHostResults(useHTTP, startResp.Nodes, rawResults)
	res.ExternalNodes = nodeResults

	var okCnt, totalCnt int
	var parts []string
	for _, nr := range nodeResults {
		totalCnt++
		if nr.OK {
			okCnt++
			parts = append(parts, i18n.Tf("%s: OK (%.0f мс)", "%s: OK (%.0f ms)", nr.Country, nr.TimeMs))
		} else {
			parts = append(parts, fmt.Sprintf("%s: %s", nr.Country, nr.Detail))
		}
	}
	res.Signals.ExternalTotal = totalCnt
	res.Signals.ExternalOK = okCnt

	if totalCnt == 0 {
		return TSPUStageWarn, i18n.T("Зарубежные узлы не успели ответить", "Foreign nodes timed out"), i18n.T("Попробуйте повторить проверку через несколько секунд.", "Try running the check again in a few seconds.")
	}
	if okCnt > 0 {
		return TSPUStageOK,
			i18n.Tf("Из-за рубежа ДОСТУПЕН (%d из %d узлов)", "REACHABLE from abroad (%d of %d nodes)", okCnt, totalCnt),
			strings.Join(parts, " | ")
	}
	return TSPUStageError,
		i18n.Tf("Из-за рубежа НЕДОСТУПЕН (0 из %d узлов)", "UNREACHABLE from abroad (0 of %d nodes)", totalCnt),
		strings.Join(parts, " | ")
}

func parseCheckHostResults(useHTTP bool, nodeMeta map[string][]string, raw map[string]json.RawMessage) []ExternalNodeResult {
	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var out []ExternalNodeResult
	for _, node := range keys {
		rawVal := strings.TrimSpace(string(raw[node]))
		if rawVal == "" || rawVal == "null" {
			continue
		}
		country := node
		city := ""
		if meta, ok := nodeMeta[node]; ok && len(meta) >= 2 {
			country = strings.ToUpper(meta[0])
			if len(meta) >= 3 {
				city = meta[2]
			}
		}
		nr := ExternalNodeResult{Node: node, Country: country, City: city}
		if useHTTP {
			// Format: [[1, 0.046, "OK", "200", "1.2.3.4"]]
			var arr [][]json.RawMessage
			if json.Unmarshal(raw[node], &arr) == nil && len(arr) > 0 && len(arr[0]) >= 3 {
				var okFlag int
				var sec float64
				var msg string
				var code string
				_ = json.Unmarshal(arr[0][0], &okFlag)
				_ = json.Unmarshal(arr[0][1], &sec)
				_ = json.Unmarshal(arr[0][2], &msg)
				if len(arr[0]) >= 4 {
					if json.Unmarshal(arr[0][3], &code) != nil {
						var codeNum int
						if json.Unmarshal(arr[0][3], &codeNum) == nil && codeNum > 0 {
							code = strconv.Itoa(codeNum)
						}
					}
				}
				nr.TimeMs = sec * 1000.0
				nr.OK = okFlag == 1
				if nr.OK {
					if code != "" {
						nr.Detail = strings.TrimSpace(fmt.Sprintf("HTTP %s %s", code, msg))
					} else if msg != "" {
						nr.Detail = "HTTP " + msg
					} else {
						nr.Detail = "HTTP OK"
					}
				} else {
					if msg == "" {
						msg = i18n.T("недоступен", "unreachable")
					}
					nr.Detail = msg
				}
				out = append(out, nr)
			}
		} else {
			// Format: [{"address":"1.2.3.4","time":0.082}] or [{"error":"Connection timed out"}]
			var arr []struct {
				Address string  `json:"address"`
				Time    float64 `json:"time"`
				Error   string  `json:"error"`
			}
			if json.Unmarshal(raw[node], &arr) == nil && len(arr) > 0 {
				item := arr[0]
				if item.Error == "" && item.Address != "" {
					nr.OK = true
					nr.TimeMs = item.Time * 1000.0
					nr.Detail = i18n.T("порт открыт", "port open")
				} else {
					nr.OK = false
					if item.Error != "" {
						nr.Detail = item.Error
					} else {
						nr.Detail = i18n.T("порт закрыт", "port closed")
					}
				}
				out = append(out, nr)
			}
		}
	}
	return out
}

// --- Stage 6: Secondary Adapter / VPN Comparison ---

func runTSPUCompareStage(ctx context.Context, ipStr string, parsed ParsedTSPUTarget, cmpBind SourceBinding, sig *tspuSignals) (TSPUStageStatus, string, string) {
	sig.CompareAttempted = true
	cCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	// Resolve via compare interface if needed (e.g. if primary DNS was blocked)
	targetIP := ipStr
	if !parsed.IsIP {
		if ip, err := ResolveIPv4(cCtx, parsed.ASCII, cmpBind); err == nil && ip != nil {
			targetIP = ip.String()
		}
	}
	if net.ParseIP(targetIP) == nil {
		return TSPUStageError, i18n.T("Не удалось получить IP через второй адаптер", "Failed to resolve IP via secondary adapter"), ""
	}

	switch parsed.Mode {
	case TSPUModeHTTPS:
		_, err := probeTLSHandshake(cCtx, targetIP, parsed.Port, func() string {
			if parsed.IsIP {
				return ""
			}
			return parsed.ASCII
		}(), cmpBind)
		if err != nil {
			return TSPUStageError, i18n.Tf("Через «%s» тоже не открывается", "Also failed via %q", cmpBind.InterfaceName), shortErr(err)
		}
		sig.CompareOK = true
		return TSPUStageOK, i18n.Tf("Через «%s» HTTPS работает!", "HTTPS works via %q!", cmpBind.InterfaceName), i18n.T("TLS-соединение установлено успешно через альтернативный маршрут.", "TLS connection succeeded via alternative route.")

	case TSPUModeHTTP:
		var dummy tspuSignals
		st, sum, det := runTSPUHTTPStage(cCtx, targetIP, parsed, cmpBind, &dummy)
		if st == TSPUStageOK {
			sig.CompareOK = true
			return TSPUStageOK, i18n.Tf("Через «%s» HTTP работает!", "HTTP works via %q!", cmpBind.InterfaceName), sum
		}
		return TSPUStageError, i18n.Tf("Через «%s» HTTP не прошёл", "HTTP failed via %q", cmpBind.InterfaceName), det

	case TSPUModeSSH:
		var dummy tspuSignals
		st, sum, det := runTSPUSSHStage(cCtx, targetIP, parsed.Port, cmpBind, &dummy)
		if st == TSPUStageOK {
			sig.CompareOK = true
			return TSPUStageOK, i18n.Tf("Через «%s» SSH работает!", "SSH works via %q!", cmpBind.InterfaceName), sum
		}
		return TSPUStageError, i18n.Tf("Через «%s» SSH не отвечает", "SSH failed via %q", cmpBind.InterfaceName), det

	default:
		conn, err := dialTSPUConn(cCtx, targetIP, parsed.Port, cmpBind, 5*time.Second)
		if err != nil {
			return TSPUStageError, i18n.Tf("Через «%[1]s» порт %[2]d тоже недоступен", "Port %[2]d also unreachable via %[1]q", cmpBind.InterfaceName, parsed.Port), shortErr(err)
		}
		_ = conn.Close()
		sig.CompareOK = true
		return TSPUStageOK, i18n.Tf("Через «%[1]s» порт %[2]d открыт!", "Port %[2]d open via %[1]q!", cmpBind.InterfaceName, parsed.Port), i18n.T("Подключение прошло по альтернативному адаптеру.", "Connection succeeded via alternative adapter.")
	}
}

// EvaluateTSPUVerdict derives a clear, honest diagnosis from collected signals.
func EvaluateTSPUVerdict(s tspuSignals) TSPUVerdict {
	// 1. Domain genuinely does not exist in both local DNS and DoH
	if s.DNSNonExistent {
		return TSPUVerdict{
			Code:        VerdictTargetDown,
			Confidence:  i18n.T("Высокая", "High"),
			Title:       i18n.T("Домен не существует (не ТСПУ)", "Domain does not exist (not DPI/TSPU)"),
			Explanation: i18n.T("Ни ваш провайдер, ни независимый шифрованный DNS (DoH) не нашли IP-адрес этого домена. Проверьте правильность написания адреса или продление домена.", "Neither your ISP DNS nor encrypted DoH found an IP address for this domain. Check the spelling or domain registration."),
			Hint:        i18n.T("ТСПУ здесь ни при чём — проверьте опечатки в имени сайта.", "DPI/TSPU is not involved — check for typos in the domain name."),
		}
	}

	// 2. Direct, locally-proven DPI/TSPU signatures
	var dpiReasons []string
	if s.DNSBlocked {
		dpiReasons = append(dpiReasons, i18n.T("локальный DNS не отдаёт адрес, хотя шифрованный DoH его находит", "local DNS fails to resolve while encrypted DoH succeeds"))
	}
	if s.DNSSpoofed {
		dpiReasons = append(dpiReasons, i18n.T("провайдер подменяет DNS-ответ на IP-заглушку", "ISP spoofs the DNS reply with a stub IP"))
	}
	if s.TLSControlOK {
		dpiReasons = append(dpiReasons, i18n.T("контрольный тест SNI подтвердил: тот же сервер отвечает на нейтральное имя, но обрывает целевое", "control SNI test confirmed: the same server accepts a neutral SNI but drops the target SNI"))
	}
	if s.Payload16KStall {
		dpiReasons = append(dpiReasons, i18n.T("поток данных зависает после первых ~16 КБ (характерный почерк ТСПУ)", "data stream stalls after the first ~16 KB (characteristic DPI/TSPU signature)"))
	}
	if s.HTTPStubDetected {
		dpiReasons = append(dpiReasons, i18n.T("обнаружена страница-заглушка провайдера", "ISP block page detected"))
	}
	if s.HTTPReset {
		dpiReasons = append(dpiReasons, i18n.T("HTTP-соединение принудительно сброшено (RST) сразу после отправки заголовка Host", "HTTP connection forcibly reset (RST) right after sending the Host header"))
	}
	if s.SSHResetAfterBanner {
		dpiReasons = append(dpiReasons, i18n.T("TCP-порт открыт, но соединение принудительно сбрасывается (RST) на этапе обмена SSH-баннером", "TCP port is open, but connection is forcibly reset (RST) during SSH banner exchange"))
	}

	if len(dpiReasons) > 0 {
		return TSPUVerdict{
			Code:        VerdictTSPUBlocked,
			Confidence:  i18n.T("Высокая", "High"),
			Title:       i18n.T("Обнаружена блокировка ТСПУ / DPI", "DPI / TSPU blocking detected"),
			Explanation: i18n.T("Причина: ", "Reason: ") + strings.Join(dpiReasons, "; ") + ".",
			Hint:        i18n.T("Сам ресурс работает, но трафик фильтруется оборудованием провайдера (ТСПУ).", "The target service is up, but traffic is filtered by ISP DPI equipment (TSPU)."),
		}
	}

	// Determine whether the service worked cleanly on the primary (local) interface
	localWorked := false
	switch s.Mode {
	case TSPUModeHTTPS:
		localWorked = s.TCPOK && s.TLSRealOK && s.PayloadOK
	case TSPUModeHTTP:
		localWorked = s.TCPOK && s.HTTPOK
	case TSPUModeSSH:
		localWorked = s.TCPOK && s.SSHOK
	case TSPUModeTCP:
		localWorked = s.TCPOK
	}

	if localWorked {
		return TSPUVerdict{
			Code:        VerdictAccessible,
			Confidence:  i18n.T("Высокая", "High"),
			Title:       i18n.T("Ресурс доступен — блокировки ТСПУ нет", "Resource is reachable — no DPI/TSPU block"),
			Explanation: i18n.Tf("Подключение через «%s» прошло все этапы без обрывов, подмен DNS, заглушек и зависания потока.", "Connection via %q passed all stages with no drops, DNS spoofing, block pages, or stream stalls.", s.LocalInterfaceLabel),
			Hint:        i18n.T("Если сайт всё равно не открывается в браузере, проверьте расширения, кэш браузера, DoH или блокировку QUIC (HTTP/3).", "If the site still fails in your browser, check browser extensions, cache, DoH, or QUIC (HTTP/3) blocking."),
		}
	}

	// 3. Local connection failed, but foreign vantage points or secondary VPN interface succeeded -> TSPU / ISP block!
	externalReachable := s.ExternalAttempted && s.ExternalOK > 0
	compareReachable := s.CompareAttempted && s.CompareOK
	if externalReachable || compareReachable {
		var proof []string
		if externalReachable {
			proof = append(proof, i18n.Tf("из-за рубежа ресурс доступен (%d из %d узлов)", "reachable from abroad (%d of %d nodes)", s.ExternalOK, s.ExternalTotal))
		}
		if compareReachable {
			proof = append(proof, i18n.Tf("через адаптер «%s» подключение проходит", "connection succeeds via adapter %q", s.CompareLabel))
		}
		conf := i18n.T("Высокая", "High")
		if !compareReachable && s.ExternalOK == 1 && s.ExternalTotal > 2 {
			conf = i18n.T("Средняя", "Medium")
		}
		joinWord := i18n.T(" и ", " and ")
		return TSPUVerdict{
			Code:        VerdictTSPUBlocked,
			Confidence:  conf,
			Title:       i18n.T("Блокировка ТСПУ или фильтрация маршрута", "DPI / TSPU block or route filtering"),
			Explanation: i18n.Tf("Через «%s» подключиться не удалось, но %s. Значит сервер жив, а трафик блокируется на стороне провайдера / ТСПУ (либо по геоблокировке для РФ).", "Connection via %q failed, but %s. This means the server is online and traffic is blocked by ISP / DPI (or geo-blocked).", s.LocalInterfaceLabel, strings.Join(proof, joinWord)),
			Hint:        i18n.T("Для точного отличия ТСПУ от геоблокировки самого сервера сравните маршрут в вкладке «Advanced MTR».", "To distinguish DPI/TSPU from server-side geo-blocking, compare the route in the \"Advanced MTR\" tab."),
		}
	}

	// 4. Local connection failed AND independent foreign nodes ALSO failed (or server actively refused)
	externalAllFailed := s.ExternalAttempted && s.ExternalTotal >= 2 && s.ExternalOK == 0
	if externalAllFailed {
		return TSPUVerdict{
			Code:        VerdictTargetDown,
			Confidence:  i18n.T("Высокая", "High"),
			Title:       i18n.T("Сервер / сервис не работает (не ТСПУ)", "Server / service is down (not DPI/TSPU)"),
			Explanation: i18n.Tf("Подключение не прошло ни с вашего ПК, ни с %d независимых зарубежных узлов (0/%d). Сервер выключен, порт закрыт файрволом или на сайте авария.", "Connection failed both from your machine and from %d independent foreign nodes (0/%d). Server is down, port is firewalled, or service has an outage.", s.ExternalTotal, s.ExternalTotal),
			Hint:        i18n.T("Блокировка ТСПУ здесь ни при чём — проблема на стороне самого сервера.", "DPI/TSPU is not involved — the issue is on the destination server."),
		}
	}

	if s.TCPRefused && (!s.CompareAttempted || !s.CompareOK) {
		return TSPUVerdict{
			Code:        VerdictTargetDown,
			Confidence:  i18n.T("Средняя", "Medium"),
			Title:       i18n.T("Порт закрыт на сервере (Connection Refused)", "Port closed on server (Connection Refused)"),
			Explanation: i18n.T("Сервер ответил отказом на подключение. Обычно это означает, что служба на указанном порту не запущена или закрыта файрволом самого сервера.", "The server actively refused the connection. Usually the service is not running on that port or is blocked by the server's firewall."),
			Hint:        i18n.T("Включите внешнюю проверку (Европа/США), чтобы подтвердить статус со стороны мира.", "Enable the external check (Europe/US) to verify global reachability."),
		}
	}

	// 5. Honest inconclusive verdict (e.g. raw IP timeout without external check or VPN)
	return TSPUVerdict{
		Code:        VerdictInconclusive,
		Confidence:  i18n.T("Низкая", "Low"),
		Title:       i18n.T("Недостаточно данных для точного вердикта", "Insufficient data for a definitive verdict"),
		Explanation: i18n.T("Пакеты не доходят (тайм-аут или обрыв), но без внешней проверки из-за рубежа или сравнения с VPN невозможно точно отличить блокировку IP на ТСПУ от выключенного сервера.", "Packets fail (timeout or drop), but without an external foreign check or VPN comparison it is impossible to distinguish an IP DPI block from an offline server."),
		Hint:        i18n.T("Включите галочку «Внешняя проверка (Европа/США)» или выберите второй адаптер (VPN) для сравнения.", "Enable \"External check (Europe/US)\" or select a secondary adapter (VPN) to compare."),
	}
}

func shortErr(err error) string {
	if err == nil {
		return ""
	}
	s := strings.TrimSpace(err.Error())
	if len(s) > 120 {
		return s[:120] + "..."
	}
	return s
}

func truncateTSPU(s string, maxLen int) string {
	r := []rune(s)
	if len(r) <= maxLen {
		return s
	}
	return string(r[:maxLen]) + "..."
}
