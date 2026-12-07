package netcore

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/idna"
	"hopglass/internal/i18n"
)

// UserAgentPreset defines built-in User-Agent choices for HTTP inspection.
type UserAgentPreset struct {
	Label string
	Value string
}

var UserAgentPresets = []UserAgentPreset{
	{
		Label: "Desktop Chrome",
		Value: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
	},
	{
		Label: "iPhone Safari",
		Value: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1",
	},
	{
		Label: "Googlebot",
		Value: "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
	},
	{
		Label: "curl",
		Value: "curl/8.11.0",
	},
	{
		Label: "Custom",
		Value: "",
	},
}

// HTTPInspectRequest configures an HTTP/TLS inspection run.
type HTTPInspectRequest struct {
	RawURL             string
	Method             string // GET, HEAD, POST
	PostBody           string
	UserAgent          string
	FollowRedirects    bool
	InsecureSkipVerify bool
	Binding            SourceBinding
}

// RedirectHop records a single step in the redirect chain.
type RedirectHop struct {
	Step       int
	URL        string
	Method     string
	StatusCode int
	Status     string
	ServerIP   string
	DurationMs float64
	Location   string
	Proto      string
}

// TimingBreakdown captures per-stage timings in milliseconds.
type TimingBreakdown struct {
	DNSMs      float64
	TCPMs      float64
	TLSMs      float64
	TTFBMs     float64
	TransferMs float64
	TotalMs    float64
}

// TLSInfo summarizes the negotiated TLS session and peer leaf certificate.
type TLSInfo struct {
	Enabled       bool
	Version       string
	CipherSuite   string
	CommonName    string
	SANs          []string
	Issuer        string
	NotBefore     time.Time
	NotAfter      time.Time
	DaysRemaining int
	Verified      bool
	VerifyNote    string
}

// HeaderPair holds a single header key/value row.
type HeaderPair struct {
	Key   string
	Value string
}

// HTTPInspectResult contains all collected HTTP, redirect, timing, body, and TLS data.
type HTTPInspectResult struct {
	FinalURL        string
	Method          string
	StatusCode      int
	Status          string
	Proto           string
	HTTP3Advertised bool
	AltSvc          string
	ServerIP        string
	Redirects       []RedirectHop
	Timing          TimingBreakdown
	RequestHeaders  []HeaderPair
	ResponseHeaders []HeaderPair
	ContentType     string
	ContentLength   int64
	BodyRaw         string
	BodyJSON        string
	BodyHTMLPreview string
	BodyTruncated   bool
	TLS             TLSInfo
	Error           string
}

// NormalizeURL ensures a scheme is present (defaults to https://).
func NormalizeURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	return s
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func formatHeaders(h http.Header) []HeaderPair {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]HeaderPair, 0, len(keys))
	for _, k := range keys {
		for _, v := range h[k] {
			out = append(out, HeaderPair{Key: k, Value: v})
		}
	}
	return out
}

// HeadersToText serializes header pairs for clipboard copy.
func HeadersToText(pairs []HeaderPair) string {
	var b strings.Builder
	for _, p := range pairs {
		fmt.Fprintf(&b, "%s: %s\n", p.Key, p.Value)
	}
	return b.String()
}

// InspectHTTP executes the HTTP/TLS inspection with full trace, redirect chain, and cert analysis.
func InspectHTTP(ctx context.Context, reqCfg HTTPInspectRequest) HTTPInspectResult {
	targetURL := NormalizeURL(reqCfg.RawURL)
	if targetURL == "" {
		return HTTPInspectResult{Error: i18n.T("Введите URL для проверки (например, cloudflare.com).", "Enter a URL to inspect (e.g. cloudflare.com).")}
	}
	parsed, err := url.Parse(targetURL)
	if err != nil || parsed.Host == "" {
		return HTTPInspectResult{Error: i18n.Tf("Некорректный URL: %q", "Invalid URL: %q", reqCfg.RawURL)}
	}

	method := strings.ToUpper(strings.TrimSpace(reqCfg.Method))
	if method == "" {
		method = http.MethodGet
	}

	ua := strings.TrimSpace(reqCfg.UserAgent)
	if ua == "" {
		ua = UserAgentPresets[0].Value
	}

	const maxRedirects = 15
	currentURL := targetURL
	currentMethod := method
	currentBody := reqCfg.PostBody

	var hops []RedirectHop
	var finalResult HTTPInspectResult

	for step := 1; step <= maxRedirects+1; step++ {
		hopRes, nextURL, isRedirect, hErr := inspectSingleHop(ctx, currentURL, currentMethod, currentBody, ua, reqCfg.InsecureSkipVerify, reqCfg.Binding)
		if hErr != nil {
			finalResult.Redirects = hops
			finalResult.Error = hErr.Error()
			return finalResult
		}

		hops = append(hops, RedirectHop{
			Step:       step,
			URL:        currentURL,
			Method:     currentMethod,
			StatusCode: hopRes.StatusCode,
			Status:     hopRes.Status,
			ServerIP:   hopRes.ServerIP,
			DurationMs: hopRes.Timing.TotalMs,
			Location:   hopRes.LocationHeader,
			Proto:      hopRes.Proto,
		})

		finalResult = hopRes.Result
		finalResult.Redirects = hops

		if !isRedirect || !reqCfg.FollowRedirects || nextURL == "" {
			break
		}
		if step > maxRedirects {
			finalResult.Error = i18n.Tf("Превышен лимит редиректов (%d).", "Redirect limit exceeded (%d).", maxRedirects)
			break
		}

		// Standard RFC redirect method handling (301/302/303 convert POST to GET and drop body)
		if (hopRes.StatusCode == 301 || hopRes.StatusCode == 302 || hopRes.StatusCode == 303) && currentMethod == http.MethodPost {
			currentMethod = http.MethodGet
			currentBody = ""
		}
		currentURL = nextURL
	}

	return finalResult
}

type singleHopOutcome struct {
	Result         HTTPInspectResult
	StatusCode     int
	Status         string
	ServerIP       string
	Proto          string
	LocationHeader string
	Timing         TimingBreakdown
}

const httpDNSTimeout = 5 * time.Second

// httpResolveIPv4Fn is used by resolveHTTPTargetIP (swappable in unit tests for offline determinism).
var httpResolveIPv4Fn = ResolveIPv4

// resolveHTTPTargetIP resolves host to an IP literal for HTTP inspection without letting
// a blackholed per-interface UDP/53 server burn the entire HTTP client timeout.
func resolveHTTPTargetIP(ctx context.Context, host string, bind SourceBinding) (string, error) {
	if ip := net.ParseIP(host); ip != nil {
		if bind.LocalIPv4() != nil && ip.To4() == nil {
			return "", fmt.Errorf(i18n.T("IPv6-адрес %s недоступен через IPv4-интерфейс %s", "IPv6 address %s is unreachable via IPv4 interface %s"), host, bind.InterfaceName)
		}
		return ip.String(), nil
	}

	// JUSTIFIED-BY: when bound to a physical adapter while a VPN TUN blocks direct UDP/53,
	// net.Resolver{PreferGo: true} retries for 20s and expires http.Client.Timeout before
	// fallback runs. ResolveIPv4 races interface DNS + 1.1.1.1 with a 1.2s cap, falls back
	// to Windows OS resolver, and handles IDN/Punycode domains.
	// UPGRADE: simplify if Go stdlib adds bounded per-interface DNS fallback on Windows.
	dnsCtx, cancel := context.WithTimeout(ctx, httpDNSTimeout)
	defer cancel()

	ip4, err := httpResolveIPv4Fn(dnsCtx, host, bind)
	if err == nil && ip4 != nil {
		return ip4.String(), nil
	}

	// In Auto mode (no IPv4 source binding), fall back to IPv6 for IPv6-only targets.
	if bind.LocalIPv4() == nil && ctx.Err() == nil {
		asciiHost := host
		if converted, idnaErr := idna.Lookup.ToASCII(host); idnaErr == nil && converted != "" {
			asciiHost = converted
		}
		ip6Ctx, ip6Cancel := context.WithTimeout(ctx, 2*time.Second)
		ips, err6 := net.DefaultResolver.LookupIP(ip6Ctx, "ip6", asciiHost)
		ip6Cancel()
		if err6 == nil && len(ips) > 0 {
			return ips[0].String(), nil
		}
	}

	if err == nil {
		err = fmt.Errorf("%s", i18n.T("IP-адрес не найден", "IP address not found"))
	}
	return "", fmt.Errorf("DNS lookup failed for %s: %w", host, err)
}

func inspectSingleHop(
	ctx context.Context,
	rawURL, method, postBody, ua string,
	insecure bool,
	bind SourceBinding,
) (singleHopOutcome, string, bool, error) {
	var out singleHopOutcome

	var (
		tmu                 sync.Mutex
		dnsStart, dnsDone   time.Time
		connStart, connDone time.Time
		tlsStart, tlsDone   time.Time
		wroteReq            time.Time
		firstByte           time.Time
		serverIP            string
		remoteAddr          string
	)

	dialer := MakeTCPDialer(bind, 10*time.Second, 0)

	var verifyWarning string
	// JUSTIFIED-BY: HTTP inspector lets the user explicitly opt in to InsecureSkipVerify via UI checkbox
	// to inspect broken/self-signed certificates (and manually calls leaf.Verify below to display status).
	// UPGRADE: none — diagnostic feature by design.
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS10, // Allow inspecting legacy servers too
		InsecureSkipVerify: insecure,
		Renegotiation:      tls.RenegotiateOnceAsClient,
		NextProtos:         []string{"h2", "http/1.1"},
	}

	transport := &http.Transport{
		Proxy:                 nil, // Direct bound inspection
		DisableKeepAlives:     true,
		ForceAttemptHTTP2:     true,
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
		DialContext: func(dCtx context.Context, network, addr string) (net.Conn, error) {
			host, port, sErr := net.SplitHostPort(addr)
			if sErr != nil {
				return dialer.DialContext(dCtx, network, addr)
			}
			ds := time.Now()
			ipStr, rErr := resolveHTTPTargetIP(dCtx, host, bind)
			dd := time.Now()
			if rErr != nil {
				tmu.Lock()
				dnsStart, dnsDone = ds, dd
				tmu.Unlock()
				return nil, rErr
			}

			dialNet := network
			if bind.LocalIPv4() != nil {
				dialNet = "tcp4"
			}
			target := net.JoinHostPort(ipStr, port)
			cs := time.Now()
			c, cErr := dialer.DialContext(dCtx, dialNet, target)
			cd := time.Now()
			tmu.Lock()
			dnsStart, dnsDone = ds, dd
			connStart, connDone = cs, cd
			serverIP = ipStr
			if cErr == nil && c.RemoteAddr() != nil {
				remoteAddr = c.RemoteAddr().String()
				if h, _, e := net.SplitHostPort(remoteAddr); e == nil {
					serverIP = h
				}
			}
			tmu.Unlock()
			return c, cErr
		},
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   20 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	var bodyReader io.Reader
	if method == http.MethodPost && postBody != "" {
		bodyReader = strings.NewReader(postBody)
	}

	req, err := http.NewRequestWithContext(ctx, method, rawURL, bodyReader)
	if err != nil {
		return out, "", false, fmt.Errorf(i18n.T("ошибка создания запроса: %w", "failed to create request: %w"), err)
	}
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9,ru;q=0.8")
	if method == http.MethodPost && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}

	trace := &httptrace.ClientTrace{
		TLSHandshakeStart: func() {
			tmu.Lock()
			tlsStart = time.Now()
			tmu.Unlock()
		},
		TLSHandshakeDone: func(cs tls.ConnectionState, err error) {
			tmu.Lock()
			tlsDone = time.Now()
			tmu.Unlock()
		},
		WroteRequest: func(info httptrace.WroteRequestInfo) {
			tmu.Lock()
			wroteReq = time.Now()
			tmu.Unlock()
		},
		GotFirstResponseByte: func() {
			tmu.Lock()
			firstByte = time.Now()
			tmu.Unlock()
		},
	}
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))

	overallStart := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return out, "", false, fmt.Errorf(i18n.T("ошибка запроса к %s: %w", "request to %s failed: %w"), rawURL, err)
	}
	defer resp.Body.Close()

	// Read body up to 512 KB for inspection
	const maxBodyBytes = 512 * 1024
	limited := io.LimitReader(resp.Body, maxBodyBytes+1)
	bodyBytes, readErr := io.ReadAll(limited)
	transferDone := time.Now()
	if readErr != nil && !strings.Contains(readErr.Error(), "EOF") {
		// Non-fatal; keep partial body
	}
	truncated := len(bodyBytes) > maxBodyBytes
	if truncated {
		bodyBytes = bodyBytes[:maxBodyBytes]
	}

	// Calculate Timing Breakdown safely under trace mutex
	tmu.Lock()
	ds, dd := dnsStart, dnsDone
	cs, cd := connStart, connDone
	ts, td := tlsStart, tlsDone
	wr, fb := wroteReq, firstByte
	srvIP := serverIP
	tmu.Unlock()

	var timing TimingBreakdown
	if !ds.IsZero() && !dd.IsZero() && dd.After(ds) {
		timing.DNSMs = float64(dd.Sub(ds).Microseconds()) / 1000.0
	}
	if !cs.IsZero() && !cd.IsZero() && cd.After(cs) {
		timing.TCPMs = float64(cd.Sub(cs).Microseconds()) / 1000.0
	}
	if !ts.IsZero() && !td.IsZero() && td.After(ts) {
		timing.TLSMs = float64(td.Sub(ts).Microseconds()) / 1000.0
	}
	if !fb.IsZero() {
		ref := wr
		if ref.IsZero() {
			if !td.IsZero() {
				ref = td
			} else if !cd.IsZero() {
				ref = cd
			} else {
				ref = overallStart
			}
		}
		if fb.After(ref) {
			timing.TTFBMs = float64(fb.Sub(ref).Microseconds()) / 1000.0
		}
		if transferDone.After(fb) {
			timing.TransferMs = float64(transferDone.Sub(fb).Microseconds()) / 1000.0
		}
	}
	timing.TotalMs = float64(transferDone.Sub(overallStart).Microseconds()) / 1000.0
	serverIP = srvIP

	// Inspect TLS certificate if HTTPS
	var tlsInfo TLSInfo
	if resp.TLS != nil {
		tlsInfo.Enabled = true
		tlsInfo.Version = tlsVersionName(resp.TLS.Version)
		tlsInfo.CipherSuite = tls.CipherSuiteName(resp.TLS.CipherSuite)
		if len(resp.TLS.PeerCertificates) > 0 {
			leaf := resp.TLS.PeerCertificates[0]
			tlsInfo.CommonName = leaf.Subject.CommonName
			tlsInfo.SANs = append(tlsInfo.SANs, leaf.DNSNames...)
			for _, ip := range leaf.IPAddresses {
				tlsInfo.SANs = append(tlsInfo.SANs, ip.String())
			}
			if len(leaf.Issuer.Organization) > 0 {
				tlsInfo.Issuer = fmt.Sprintf("%s (%s)", leaf.Issuer.CommonName, strings.Join(leaf.Issuer.Organization, ", "))
			} else {
				tlsInfo.Issuer = leaf.Issuer.CommonName
			}
			tlsInfo.NotBefore = leaf.NotBefore
			tlsInfo.NotAfter = leaf.NotAfter
			tlsInfo.DaysRemaining = int(time.Until(leaf.NotAfter).Hours() / 24)

			if !insecure {
				tlsInfo.Verified = true
				tlsInfo.VerifyNote = i18n.T("Доверенный сертификат", "Trusted certificate")
			} else {
				// Manually verify to inform user whether cert would have passed
				opts := x509.VerifyOptions{
					DNSName:       req.URL.Hostname(),
					Intermediates: x509.NewCertPool(),
				}
				for _, ic := range resp.TLS.PeerCertificates[1:] {
					opts.Intermediates.AddCert(ic)
				}
				if _, vErr := leaf.Verify(opts); vErr != nil {
					tlsInfo.Verified = false
					verifyWarning = vErr.Error()
					tlsInfo.VerifyNote = i18n.T("Не доверенный (", "Untrusted (") + verifyWarning + ")"
				} else {
					tlsInfo.Verified = true
					tlsInfo.VerifyNote = i18n.T("Сертификат валиден (проверка отключена пользователем)", "Certificate valid (verification skipped by user)")
				}
			}
		}
	}

	// Capture sent request headers (including Host)
	reqHdrCopy := req.Header.Clone()
	reqHdrCopy.Set("Host", req.URL.Host)

	altSvc := resp.Header.Get("Alt-Svc")
	h3Adv := strings.Contains(strings.ToLower(altSvc), "h3=") || strings.Contains(strings.ToLower(altSvc), "h3-")
	protoDisplay := resp.Proto
	if h3Adv && !strings.HasPrefix(protoDisplay, "HTTP/3") {
		protoDisplay = resp.Proto + " (HTTP/3 ready)"
	}

	bodyRaw := string(bodyBytes)
	bodyJSON := formatPrettyJSON(bodyBytes)
	bodyHTML := buildHTMLPreview(bodyRaw)

	loc := resp.Header.Get("Location")
	isRedir := resp.StatusCode >= 300 && resp.StatusCode < 400 && loc != ""
	var nextURL string
	if isRedir {
		if locURL, pErr := resp.Request.URL.Parse(loc); pErr == nil {
			nextURL = locURL.String()
		} else {
			nextURL = loc
		}
	}

	res := HTTPInspectResult{
		FinalURL:        rawURL,
		Method:          method,
		StatusCode:      resp.StatusCode,
		Status:          resp.Status,
		Proto:           protoDisplay,
		HTTP3Advertised: h3Adv,
		AltSvc:          altSvc,
		ServerIP:        serverIP,
		Timing:          timing,
		RequestHeaders:  formatHeaders(reqHdrCopy),
		ResponseHeaders: formatHeaders(resp.Header),
		ContentType:     resp.Header.Get("Content-Type"),
		ContentLength:   int64(len(bodyBytes)),
		BodyRaw:         bodyRaw,
		BodyJSON:        bodyJSON,
		BodyHTMLPreview: bodyHTML,
		BodyTruncated:   truncated,
		TLS:             tlsInfo,
	}

	out = singleHopOutcome{
		Result:         res,
		StatusCode:     resp.StatusCode,
		Status:         resp.Status,
		ServerIP:       serverIP,
		Proto:          protoDisplay,
		LocationHeader: loc,
		Timing:         timing,
	}

	return out, nextURL, isRedir, nil
}

func formatPrettyJSON(data []byte) string {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || (trimmed[0] != '{' && trimmed[0] != '[') {
		return ""
	}
	var buf bytes.Buffer
	if err := json.Indent(&buf, trimmed, "", "  "); err != nil {
		return ""
	}
	return buf.String()
}

var (
	reTitle  = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	reScript = regexp.MustCompile(`(?is)<(script|style|noscript)[^>]*>.*?</(script|style|noscript)>`)
	reTag    = regexp.MustCompile(`(?s)<[^>]+>`)
	reSpaces = regexp.MustCompile(`[ \t\r\f]+`)
	reLines  = regexp.MustCompile(`\n{3,}`)
)

func buildHTMLPreview(raw string) string {
	low := strings.ToLower(raw)
	if !strings.Contains(low, "<html") && !strings.Contains(low, "<head") && !strings.Contains(low, "<body") && !strings.Contains(low, "<!doctype") {
		return ""
	}
	var b strings.Builder
	if m := reTitle.FindStringSubmatch(raw); len(m) > 1 {
		title := strings.TrimSpace(reSpaces.ReplaceAllString(m[1], " "))
		if title != "" {
			fmt.Fprintf(&b, "Title: %s\n%s\n\n", title, strings.Repeat("─", 48))
		}
	}
	cleaned := reScript.ReplaceAllString(raw, " ")
	cleaned = strings.ReplaceAll(cleaned, "</p>", "\n")
	cleaned = strings.ReplaceAll(cleaned, "</div>", "\n")
	cleaned = strings.ReplaceAll(cleaned, "<br>", "\n")
	cleaned = strings.ReplaceAll(cleaned, "<br/>", "\n")
	cleaned = strings.ReplaceAll(cleaned, "</li>", "\n")
	cleaned = reTag.ReplaceAllString(cleaned, " ")
	cleaned = reSpaces.ReplaceAllString(cleaned, " ")
	lines := strings.Split(cleaned, "\n")
	var kept []string
	for _, ln := range lines {
		ln = strings.TrimSpace(ln)
		if ln != "" {
			kept = append(kept, ln)
		}
	}
	text := reLines.ReplaceAllString(strings.Join(kept, "\n"), "\n\n")
	if len(text) > 16000 {
		text = text[:16000] + i18n.T("\n... [обрезано]", "\n... [truncated]")
	}
	b.WriteString(text)
	return b.String()
}
