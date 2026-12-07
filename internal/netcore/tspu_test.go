package netcore

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"hopglass/internal/i18n"
)

func TestParseTSPUTarget(t *testing.T) {
	tests := []struct {
		name         string
		raw          string
		mode         TSPUServiceMode
		explicitPort int
		wantHost     string
		wantASCII    string
		wantPort     int
		wantIsIP     bool
		wantMode     TSPUServiceMode
		wantErr      bool
	}{
		{"domain_https", "discord.com", TSPUModeHTTPS, 0, "discord.com", "discord.com", 443, false, TSPUModeHTTPS, false},
		{"url_http_switches_mode", "http://example.com/test?q=1", TSPUModeHTTPS, 0, "example.com", "example.com", 80, false, TSPUModeHTTP, false},
		{"url_https_custom_port", "https://example.com:8443/path", TSPUModeHTTPS, 0, "example.com", "example.com", 8443, false, TSPUModeHTTPS, false},
		{"ip_ssh_default_port", "198.51.100.30", TSPUModeSSH, 0, "198.51.100.30", "198.51.100.30", 22, true, TSPUModeSSH, false},
		{"ip_ssh_inline_port", "198.51.100.30:2222", TSPUModeSSH, 0, "198.51.100.30", "198.51.100.30", 2222, true, TSPUModeSSH, false},
		{"explicit_port_overrides", "198.51.100.30:2222", TSPUModeSSH, 2200, "198.51.100.30", "198.51.100.30", 2200, true, TSPUModeSSH, false},
		{"tcp_without_port_fails", "198.51.100.30", TSPUModeTCP, 0, "", "", 0, false, "", true},
		{"tcp_with_port", "198.51.100.30:5432", TSPUModeTCP, 0, "198.51.100.30", "198.51.100.30", 5432, true, TSPUModeTCP, false},
		{"ipv6_brackets_port", "[::1]:8443", TSPUModeHTTPS, 0, "::1", "::1", 8443, true, TSPUModeHTTPS, false},
		{"idn_cyrillic", "яндекс.рф", TSPUModeHTTPS, 0, "яндекс.рф", "xn--d1acpjx3f.xn--p1ai", 443, false, TSPUModeHTTPS, false},
		{"empty_fails", "   ", TSPUModeHTTPS, 0, "", "", 0, false, "", true},
		{"port_out_of_range", "example.com", TSPUModeTCP, 70000, "", "", 0, false, "", true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseTSPUTarget(tc.raw, tc.mode, tc.explicitPort)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %+v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.Host != tc.wantHost || got.ASCII != tc.wantASCII || got.Port != tc.wantPort || got.IsIP != tc.wantIsIP || got.Mode != tc.wantMode {
				t.Fatalf("got %+v, want host=%q ascii=%q port=%d isIP=%v mode=%q",
					got, tc.wantHost, tc.wantASCII, tc.wantPort, tc.wantIsIP, tc.wantMode)
			}
		})
	}
}

func TestEvaluateTSPUVerdict(t *testing.T) {
	origLang := i18n.Mode()
	t.Cleanup(func() { i18n.SetMode(origLang) })

	tests := []struct {
		name       string
		sig        tspuSignals
		wantCode   TSPUVerdictCode
		wantConfRU string
		wantConfEN string
	}{
		{
			name:       "nxdomain",
			sig:        tspuSignals{Mode: TSPUModeHTTPS, DNSNonExistent: true},
			wantCode:   VerdictTargetDown,
			wantConfRU: "Высокая",
			wantConfEN: "High",
		},
		{
			name:       "dns_blocked",
			sig:        tspuSignals{Mode: TSPUModeHTTPS, DNSBlocked: true},
			wantCode:   VerdictTSPUBlocked,
			wantConfRU: "Высокая",
			wantConfEN: "High",
		},
		{
			name:       "dns_spoofed",
			sig:        tspuSignals{Mode: TSPUModeHTTPS, DNSSpoofed: true},
			wantCode:   VerdictTSPUBlocked,
			wantConfRU: "Высокая",
			wantConfEN: "High",
		},
		{
			name:       "sni_control_proves_dpi",
			sig:        tspuSignals{Mode: TSPUModeHTTPS, TCPOK: true, TLSRealTimeout: true, TLSControlOK: true},
			wantCode:   VerdictTSPUBlocked,
			wantConfRU: "Высокая",
			wantConfEN: "High",
		},
		{
			name:       "payload_16k_stall",
			sig:        tspuSignals{Mode: TSPUModeHTTPS, TCPOK: true, TLSRealOK: true, Payload16KStall: true},
			wantCode:   VerdictTSPUBlocked,
			wantConfRU: "Высокая",
			wantConfEN: "High",
		},
		{
			name:       "http_stub",
			sig:        tspuSignals{Mode: TSPUModeHTTP, TCPOK: true, HTTPStubDetected: true},
			wantCode:   VerdictTSPUBlocked,
			wantConfRU: "Высокая",
			wantConfEN: "High",
		},
		{
			name:       "ssh_reset_after_banner",
			sig:        tspuSignals{Mode: TSPUModeSSH, TCPOK: true, SSHResetAfterBanner: true},
			wantCode:   VerdictTSPUBlocked,
			wantConfRU: "Высокая",
			wantConfEN: "High",
		},
		{
			name:       "https_accessible",
			sig:        tspuSignals{Mode: TSPUModeHTTPS, TCPOK: true, TLSRealOK: true, PayloadOK: true, LocalInterfaceLabel: "Wi-Fi"},
			wantCode:   VerdictAccessible,
			wantConfRU: "Высокая",
			wantConfEN: "High",
		},
		{
			name:       "ssh_accessible",
			sig:        tspuSignals{Mode: TSPUModeSSH, TCPOK: true, SSHOK: true, LocalInterfaceLabel: "Wi-Fi"},
			wantCode:   VerdictAccessible,
			wantConfRU: "Высокая",
			wantConfEN: "High",
		},
		{
			name: "raw_ip_timeout_locally_but_open_abroad",
			sig: tspuSignals{
				IsIP:                true,
				Mode:                TSPUModeSSH,
				TCPTimeout:          true,
				ExternalAttempted:   true,
				ExternalTotal:       4,
				ExternalOK:          4,
				LocalInterfaceLabel: "Wi-Fi",
			},
			wantCode:   VerdictTSPUBlocked,
			wantConfRU: "Высокая",
			wantConfEN: "High",
		},
		{
			name: "raw_ip_timeout_locally_but_vpn_works",
			sig: tspuSignals{
				IsIP:                true,
				Mode:                TSPUModeTCP,
				TCPTimeout:          true,
				CompareAttempted:    true,
				CompareOK:           true,
				CompareLabel:        "happ-xray",
				LocalInterfaceLabel: "Wi-Fi",
			},
			wantCode:   VerdictTSPUBlocked,
			wantConfRU: "Высокая",
			wantConfEN: "High",
		},
		{
			name: "raw_ip_timeout_everywhere_means_target_down",
			sig: tspuSignals{
				IsIP:              true,
				Mode:              TSPUModeSSH,
				TCPTimeout:        true,
				ExternalAttempted: true,
				ExternalTotal:     4,
				ExternalOK:        0,
			},
			wantCode:   VerdictTargetDown,
			wantConfRU: "Высокая",
			wantConfEN: "High",
		},
		{
			name:       "tcp_refused_without_external",
			sig:        tspuSignals{IsIP: true, Mode: TSPUModeTCP, TCPRefused: true},
			wantCode:   VerdictTargetDown,
			wantConfRU: "Средняя",
			wantConfEN: "Medium",
		},
		{
			name:       "raw_ip_timeout_without_external_or_vpn_is_inconclusive",
			sig:        tspuSignals{IsIP: true, Mode: TSPUModeSSH, TCPTimeout: true},
			wantCode:   VerdictInconclusive,
			wantConfRU: "Низкая",
			wantConfEN: "Low",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			i18n.SetMode(i18n.ModeRU)
			vRU := EvaluateTSPUVerdict(tc.sig)
			if vRU.Code != tc.wantCode {
				t.Fatalf("[RU] Verdict.Code = %q, want %q (title=%q)", vRU.Code, tc.wantCode, vRU.Title)
			}
			if vRU.Confidence != tc.wantConfRU {
				t.Fatalf("[RU] Verdict.Confidence = %q, want %q", vRU.Confidence, tc.wantConfRU)
			}
			if vRU.Title == "" || vRU.Explanation == "" {
				t.Fatalf("[RU] Verdict must have non-empty Title and Explanation: %+v", vRU)
			}

			i18n.SetMode(i18n.ModeEN)
			vEN := EvaluateTSPUVerdict(tc.sig)
			if vEN.Code != tc.wantCode {
				t.Fatalf("[EN] Verdict.Code = %q, want %q (title=%q)", vEN.Code, tc.wantCode, vEN.Title)
			}
			if vEN.Confidence != tc.wantConfEN {
				t.Fatalf("[EN] Verdict.Confidence = %q, want %q", vEN.Confidence, tc.wantConfEN)
			}
			if vEN.Title == "" || vEN.Explanation == "" || vEN.Title == vRU.Title {
				t.Fatalf("[EN] Verdict Title/Explanation invalid or untranslated: RU=%q EN=%q", vRU.Title, vEN.Title)
			}
		})
	}
}

func TestHelpers_SpoofIPBlockPageAndCheckHostParser(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "0.0.0.0", "10.1.2.3", "192.168.1.1", "100.64.5.6"} {
		if !isSuspiciousSpoofIP(ip) {
			t.Fatalf("isSuspiciousSpoofIP(%q) = false, want true", ip)
		}
	}
	for _, ip := range []string{"203.0.113.42", "1.1.1.1", "77.88.55.88"} {
		if isSuspiciousSpoofIP(ip) {
			t.Fatalf("isSuspiciousSpoofIP(%q) = true, want false", ip)
		}
	}

	if got := detectISPBlockPage(451, "", ""); got == "" {
		t.Fatal("expected detection for HTTP 451")
	}
	if got := detectISPBlockPage(302, "http://warning.rt.ru/?id=99", ""); !strings.Contains(got, "warning.rt.ru") {
		t.Fatalf("expected warning.rt.ru detection, got %q", got)
	}
	if got := detectISPBlockPage(200, "", "<html><body>Hello world</body></html>"); got != "" {
		t.Fatalf("unexpected false positive: %q", got)
	}

	meta := map[string][]string{
		"de1.node.check-host.net": {"de", "Germany", "Frankfurt"},
		"us1.node.check-host.net": {"us", "USA", "New York"},
		"nl1.node.check-host.net": {"nl", "Netherlands", "Amsterdam"},
	}
	rawTCP := map[string]json.RawMessage{
		"de1.node.check-host.net": json.RawMessage(`[{"address":"203.0.113.42","time":0.045}]`),
		"us1.node.check-host.net": json.RawMessage(`[{"error":"Connection timed out"}]`),
		"nl1.node.check-host.net": json.RawMessage(`null`),
	}
	tcpRes := parseCheckHostResults(false, meta, rawTCP)
	if len(tcpRes) != 2 {
		t.Fatalf("len(tcpRes) = %d, want 2 (null skipped)", len(tcpRes))
	}
	if !tcpRes[0].OK || tcpRes[0].Country != "DE" || int(tcpRes[0].TimeMs) != 45 {
		t.Fatalf("tcpRes[0] = %+v, want DE OK ~45ms", tcpRes[0])
	}
	if tcpRes[1].OK || tcpRes[1].Country != "US" || tcpRes[1].Detail != "Connection timed out" {
		t.Fatalf("tcpRes[1] = %+v, want US failed timeout", tcpRes[1])
	}

	rawHTTP := map[string]json.RawMessage{
		"de1.node.check-host.net": json.RawMessage(`[[1, 0.052, "OK", "200", "1.2.3.4"]]`),
		"us1.node.check-host.net": json.RawMessage(`[[0, 3.01, "Connection timed out", null, "1.2.3.4"]]`),
	}
	httpRes := parseCheckHostResults(true, meta, rawHTTP)
	if len(httpRes) != 2 || !httpRes[0].OK || httpRes[1].OK {
		t.Fatalf("httpRes = %+v, want [OK, fail]", httpRes)
	}
}

func TestRunTSPUCheck_LocalSSHAndHTTPStubAnd16KBStall(t *testing.T) {
	// 1. Local mock SSH server: responds with banner + KEX bytes -> VerdictAccessible
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ssh mock: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = conn.Write([]byte("SSH-2.0-OpenSSH_9.6p1\r\n"))
				br := bufio.NewReader(conn)
				_, _ = br.ReadString('\n')
				_, _ = conn.Write([]byte{0, 0, 0, 12, 4, 20, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10})
			}(c)
		}
	}()

	sshPort := ln.Addr().(*net.TCPAddr).Port
	sshRes := RunTSPUCheck(context.Background(), TSPUCheckRequest{
		Target:           net.JoinHostPort("127.0.0.1", strconv.Itoa(sshPort)),
		Mode:             TSPUModeSSH,
		UseExternalCheck: false,
	}, nil)
	if sshRes.Verdict.Code != VerdictAccessible || !sshRes.Signals.SSHOK {
		t.Fatalf("SSH mock verdict = %q (SSHOK=%v), want accessible", sshRes.Verdict.Code, sshRes.Signals.SSHOK)
	}

	// 2. Local HTTP server simulating ISP block stub redirect
	stubSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "http://warning.rt.ru/?id=42")
		w.WriteHeader(http.StatusFound)
	}))
	defer stubSrv.Close()

	stubRes := RunTSPUCheck(context.Background(), TSPUCheckRequest{
		Target:           stubSrv.URL,
		Mode:             TSPUModeHTTP,
		UseExternalCheck: false,
	}, nil)
	if stubRes.Verdict.Code != VerdictTSPUBlocked || !stubRes.Signals.HTTPStubDetected {
		t.Fatalf("HTTP stub verdict = %q (stub=%v), want tspu_blocked", stubRes.Verdict.Code, stubRes.Signals.HTTPStubDetected)
	}

	// 3. Local HTTPS server simulating classic TSPU 16 KB stream freeze
	stallDone := make(chan struct{})
	defer close(stallDone)
	stallSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", "65536")
		w.WriteHeader(http.StatusOK)
		chunk := make([]byte, 16384)
		for i := range chunk {
			chunk[i] = 'A'
		}
		_, _ = w.Write(chunk)
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		select {
		case <-stallDone:
		case <-r.Context().Done():
		case <-time.After(10 * time.Second):
		}
	}))
	defer stallSrv.Close()

	stallRes := RunTSPUCheck(context.Background(), TSPUCheckRequest{
		Target:           stallSrv.URL,
		Mode:             TSPUModeHTTPS,
		UseExternalCheck: false,
	}, nil)
	if stallRes.Verdict.Code != VerdictTSPUBlocked || !stallRes.Signals.Payload16KStall {
		t.Fatalf("16KB stall verdict = %q (stall=%v, stages=%+v), want tspu_blocked",
			stallRes.Verdict.Code, stallRes.Signals.Payload16KStall, stallRes.Stages)
	}

	// 4. Pre-canceled context exits immediately without hanging
	cCtx, cancel := context.WithCancel(context.Background())
	cancel()
	t0 := time.Now()
	cRes := RunTSPUCheck(cCtx, TSPUCheckRequest{
		Target:           "127.0.0.1:443",
		Mode:             TSPUModeHTTPS,
		UseExternalCheck: true,
	}, nil)
	if !cRes.Done || time.Since(t0) > time.Second {
		t.Fatalf("canceled RunTSPUCheck took %v (done=%v), want instant exit", time.Since(t0), cRes.Done)
	}
}
