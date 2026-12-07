package netcore

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hopglass/internal/i18n"
)

func TestResolveHTTPTargetIP_LiteralsAndGuards(t *testing.T) {
	// IPv4 literal bypasses DNS completely
	ip, err := resolveHTTPTargetIP(context.Background(), "203.0.113.42", SourceBinding{})
	if err != nil || ip != "203.0.113.42" {
		t.Fatalf("IPv4 literal = (%q, %v), want (203.0.113.42, nil)", ip, err)
	}

	// IPv6 literal works in Auto mode
	ip6, err := resolveHTTPTargetIP(context.Background(), "::1", SourceBinding{})
	if err != nil || ip6 != "::1" {
		t.Fatalf("IPv6 literal (Auto) = (%q, %v), want (::1, nil)", ip6, err)
	}

	// IPv6 literal must fail cleanly when bound to an IPv4 interface
	ipv4Bind := SourceBinding{
		InterfaceName: "Wi-Fi",
		LocalIP:       net.ParseIP("192.168.1.10").To4(),
		IfIndex:       12,
	}
	if got, err := resolveHTTPTargetIP(context.Background(), "::1", ipv4Bind); err == nil {
		t.Fatalf("IPv6 literal with IPv4 bind unexpectedly succeeded with %q", got)
	}
}

func TestResolveHTTPTargetIP_CapsDNSTimeoutAndHandlesErrors(t *testing.T) {
	orig := httpResolveIPv4Fn
	t.Cleanup(func() { httpResolveIPv4Fn = orig })

	ipv4Bind := SourceBinding{
		InterfaceName: "Wi-Fi",
		LocalIP:       net.ParseIP("192.168.1.10").To4(),
		IfIndex:       12,
	}

	// 1. Verify parent 20s context is capped to <= httpDNSTimeout inside DNS resolver.
	var observedRemaining time.Duration
	httpResolveIPv4Fn = func(ctx context.Context, host string, bind SourceBinding) (net.IP, error) {
		dl, ok := ctx.Deadline()
		if !ok {
			t.Error("DNS context has no deadline")
		} else {
			observedRemaining = time.Until(dl)
		}
		if host != "example.test" {
			t.Errorf("unexpected host %q", host)
		}
		return net.ParseIP("203.0.113.42").To4(), nil
	}

	parentCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	got, err := resolveHTTPTargetIP(parentCtx, "example.test", ipv4Bind)
	if err != nil || got != "203.0.113.42" {
		t.Fatalf("resolveHTTPTargetIP = (%q, %v), want (203.0.113.42, nil)", got, err)
	}
	if observedRemaining <= 0 || observedRemaining > httpDNSTimeout+250*time.Millisecond {
		t.Fatalf("DNS deadline remaining = %v, want <= %v (must not inherit full 20s client timeout)", observedRemaining, httpDNSTimeout)
	}

	// 2. Verify (nil, nil) from resolver never produces a nil-wrapped or silent success.
	httpResolveIPv4Fn = func(ctx context.Context, host string, bind SourceBinding) (net.IP, error) {
		return nil, nil
	}
	if ip, err := resolveHTTPTargetIP(parentCtx, "empty.test", ipv4Bind); err == nil || ip != "" {
		t.Fatalf("expected error on (nil, nil) resolve, got (%q, %v)", ip, err)
	}

	// 3. Verify explicit DNS error propagates cleanly.
	httpResolveIPv4Fn = func(ctx context.Context, host string, bind SourceBinding) (net.IP, error) {
		return nil, errors.New("dns timeout")
	}
	if ip, err := resolveHTTPTargetIP(parentCtx, "fail.test", ipv4Bind); err == nil || ip != "" || !strings.Contains(err.Error(), "dns timeout") {
		t.Fatalf("expected wrapped dns error, got (%q, %v)", ip, err)
	}
}

func TestInspectHTTP_LocalTLSRedirectsAndBoundaries(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/start", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "/final")
		w.WriteHeader(http.StatusFound)
	})
	mux.HandleFunc("/final", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Method-Seen", r.Method)
		w.Header().Set("Alt-Svc", `h3=":443"; ma=86400`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok","count":2}`))
	})
	mux.HandleFunc("/loop", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "/loop")
		w.WriteHeader(http.StatusFound)
	})

	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	// Empty and invalid URLs
	if res := InspectHTTP(context.Background(), HTTPInspectRequest{RawURL: "   "}); res.Error == "" {
		t.Fatal("expected error for empty URL")
	}
	if res := InspectHTTP(context.Background(), HTTPInspectRequest{RawURL: "://bad"}); res.Error == "" {
		t.Fatal("expected error for malformed URL")
	}

	// Redirect chain 302 -> 200 (also tests POST -> GET conversion per RFC)
	req := HTTPInspectRequest{
		RawURL:             srv.URL + "/start",
		Method:             http.MethodPost,
		PostBody:           `{"a":1}`,
		FollowRedirects:    true,
		InsecureSkipVerify: true,
	}
	for run := 1; run <= 2; run++ {
		res := InspectHTTP(context.Background(), req)
		if res.Error != "" {
			t.Fatalf("run %d: unexpected error: %s", run, res.Error)
		}
		if res.StatusCode != 200 {
			t.Fatalf("run %d: StatusCode = %d, want 200", run, res.StatusCode)
		}
		if len(res.Redirects) != 2 {
			t.Fatalf("run %d: len(Redirects) = %d, want 2", run, len(res.Redirects))
		}
		if res.Redirects[0].StatusCode != 302 || res.Redirects[1].StatusCode != 200 {
			t.Fatalf("run %d: redirect codes = [%d, %d], want [302, 200]", run, res.Redirects[0].StatusCode, res.Redirects[1].StatusCode)
		}
		if res.Method != http.MethodGet {
			t.Fatalf("run %d: final Method = %q, want GET after 302", run, res.Method)
		}
		if res.ServerIP != "127.0.0.1" {
			t.Fatalf("run %d: ServerIP = %q, want 127.0.0.1", run, res.ServerIP)
		}
		if !res.HTTP3Advertised {
			t.Fatalf("run %d: expected HTTP3Advertised=true", run)
		}
		if !res.TLS.Enabled || res.TLS.Verified {
			t.Fatalf("run %d: TLS.Enabled=%v Verified=%v, want Enabled=true Verified=false (self-signed)", run, res.TLS.Enabled, res.TLS.Verified)
		}
		if !strings.Contains(res.BodyJSON, "\"count\": 2") {
			t.Fatalf("run %d: BodyJSON = %q, want formatted JSON with count=2", run, res.BodyJSON)
		}
	}

	// FollowRedirects = false stops at first 302 hop
	noFollow := InspectHTTP(context.Background(), HTTPInspectRequest{
		RawURL:             srv.URL + "/start",
		Method:             http.MethodGet,
		FollowRedirects:    false,
		InsecureSkipVerify: true,
	})
	if noFollow.Error != "" || noFollow.StatusCode != 302 || len(noFollow.Redirects) != 1 {
		t.Fatalf("noFollow = (status=%d hops=%d err=%q), want (302, 1, \"\")", noFollow.StatusCode, len(noFollow.Redirects), noFollow.Error)
	}

	// Redirect limit boundary (>15) in both RU and EN
	origLang := i18n.Mode()
	t.Cleanup(func() { i18n.SetMode(origLang) })

	i18n.SetMode(i18n.ModeRU)
	loopRes := InspectHTTP(context.Background(), HTTPInspectRequest{
		RawURL:             srv.URL + "/loop",
		Method:             http.MethodGet,
		FollowRedirects:    true,
		InsecureSkipVerify: true,
	})
	if !strings.Contains(loopRes.Error, "Превышен лимит редиректов (15)") {
		t.Fatalf("[RU] redirect loop error = %q, want limit error", loopRes.Error)
	}

	i18n.SetMode(i18n.ModeEN)
	loopResEN := InspectHTTP(context.Background(), HTTPInspectRequest{
		RawURL:             srv.URL + "/loop",
		Method:             http.MethodGet,
		FollowRedirects:    true,
		InsecureSkipVerify: true,
	})
	if !strings.Contains(loopResEN.Error, "Redirect limit exceeded (15)") {
		t.Fatalf("[EN] redirect loop error = %q, want limit error", loopResEN.Error)
	}

	// Pre-canceled context returns error immediately
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	cRes := InspectHTTP(canceledCtx, HTTPInspectRequest{
		RawURL:             srv.URL + "/final",
		Method:             http.MethodGet,
		InsecureSkipVerify: true,
	})
	if cRes.Error == "" {
		t.Fatal("expected error for canceled context")
	}
}
