package netcore

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestResolveIPv4OfflineLiteralsAndMockDNS(t *testing.T) {
	// Direct IPv4 literal & URL stripping
	ip, err := ResolveIPv4(context.Background(), "https://1.1.1.1:443/path", SourceBinding{})
	if err != nil || ip.String() != "1.1.1.1" {
		t.Fatalf("literal IPv4 URL = (%v, %v), want 1.1.1.1", ip, err)
	}
	if _, err := ResolveIPv4(context.Background(), "   ", SourceBinding{}); err == nil {
		t.Fatalf("empty host must return error")
	}

	// Start a local offline UDP DNS server to verify lookupIPv4ViaDNS without internet
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer pc.Close()

	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		if len(r.Question) > 0 && r.Question[0].Name == "example.test." && r.Question[0].Qtype == dns.TypeA {
			m.Answer = append(m.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: "example.test.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.IPv4(93, 184, 216, 34),
			})
		} else {
			m.Rcode = dns.RcodeNameError
		}
		_ = w.WriteMsg(m)
	})
	srv := &dns.Server{PacketConn: pc, Handler: mux}
	ready := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(ready) }
	go func() { _ = srv.ActivateAndServe() }()
	defer func() { _ = srv.Shutdown() }()
	<-ready

	addr := pc.LocalAddr().String()
	got, err := lookupIPv4ViaDNS(context.Background(), "example.test", addr, SourceBinding{}, 2*time.Second)
	if err != nil || got.String() != "93.184.216.34" {
		t.Fatalf("lookupIPv4ViaDNS(example.test) = (%v, %v), want 93.184.216.34", got, err)
	}
	if _, err := lookupIPv4ViaDNS(context.Background(), "missing.test", addr, SourceBinding{}, 2*time.Second); err == nil {
		t.Fatalf("expected error for NXDOMAIN")
	}
}

func TestResolveIPv4LiveAllActiveInterfaces(t *testing.T) {
	ifaces, err := ActiveBindableInterfaces()
	if err != nil {
		t.Fatalf("ActiveBindableInterfaces: %v", err)
	}
	bindings := []SourceBinding{{InterfaceName: "Auto"}}
	for _, inf := range ifaces {
		bindings = append(bindings, BindFromInterface(inf))
	}

	for _, b := range bindings {
		for _, host := range []string{"github.com", "yandex.ru", "яндекс.рф"} {
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			t0 := time.Now()
			ip, err := ResolveIPv4(ctx, host, b)
			dt := time.Since(t0)
			cancel()
			t.Logf("bind=%-20s host=%-12s -> ip=%-15v err=%v (%s)", b.InterfaceName, host, ip, err, dt.Round(time.Millisecond))
			if err != nil {
				t.Errorf("bind=%s host=%s failed: %v", b.InterfaceName, host, err)
			}
		}
	}
}
