package netcore

import (
	"context"
	"testing"
	"time"
)

func TestListInterfacesAndRoutes(t *testing.T) {
	ifaces, err := ListInterfaces()
	if err != nil {
		t.Fatalf("ListInterfaces failed: %v", err)
	}
	if len(ifaces) == 0 {
		t.Fatalf("expected at least one Windows network interface")
	}
	t.Logf("Found %d interfaces; first=%s (%s)", len(ifaces), ifaces[0].DisplayLabel(), ifaces[0].Type)

	routes, err := ListRoutes()
	if err != nil {
		t.Fatalf("ListRoutes failed: %v", err)
	}
	if len(routes) == 0 {
		t.Fatalf("expected non-empty Windows routing table")
	}
	t.Logf("Found %d routes; first=%s via %s (%s metric=%d)",
		len(routes), routes[0].Destination, routes[0].Gateway, routes[0].Interface, routes[0].Metric)
}

func TestParsePorts(t *testing.T) {
	ports, err := ParsePorts("443, 80, 22, 8000-8002, 80")
	if err != nil {
		t.Fatalf("ParsePorts failed: %v", err)
	}
	want := []int{22, 80, 443, 8000, 8001, 8002}
	if len(ports) != len(want) {
		t.Fatalf("got %v, want %v", ports, want)
	}
	for i := range want {
		if ports[i] != want[i] {
			t.Fatalf("idx %d: got %d, want %d", i, ports[i], want[i])
		}
	}
}

func TestLiveNetworkModules(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Pick first active bindable interface to verify real interface binding works
	active, _ := ActiveBindableInterfaces()
	var bind SourceBinding
	if len(active) > 0 {
		bind = BindFromInterface(active[0])
		t.Logf("Testing bound to interface: %s (%s)", bind.InterfaceName, bind.LocalIP.String())
	}

	// 1. ICMP Echo to 1.1.1.1
	dst, err := ResolveIPv4(ctx, "1.1.1.1", bind)
	if err != nil {
		t.Fatalf("ResolveIPv4 failed: %v", err)
	}
	icmpRes := SendICMPEcho(bind.LocalIPv4(), dst, 64, 32, false, 2*time.Second)
	t.Logf("ICMP 1.1.1.1: reached=%v rtt=%v reply=%v err=%v", icmpRes.Reached, icmpRes.RTT, icmpRes.ReplyIP, icmpRes.Err)

	// 2. DNS Lookup via 1.1.1.1
	dnsRes := LookupDNS(ctx, "cloudflare.com", "A", "1.1.1.1", bind)
	if dnsRes.Error != "" {
		t.Logf("DNS lookup note: %s", dnsRes.Error)
	} else {
		t.Logf("DNS cloudflare.com A via %s: %d records in %.2f ms", dnsRes.Server, len(dnsRes.Records), dnsRes.LatencyMs)
	}

	// 3. HTTP & TLS Inspector
	httpRes := InspectHTTP(ctx, HTTPInspectRequest{
		RawURL:          "http://cloudflare.com",
		Method:          "HEAD",
		FollowRedirects: true,
		Binding:         bind,
	})
	if httpRes.Error != "" {
		t.Logf("HTTP inspect note: %s", httpRes.Error)
	} else {
		t.Logf("HTTP %s -> %s (%s) IP=%s hops=%d total=%.1fms TLS=%v (%s, days=%d)",
			"http://cloudflare.com", httpRes.FinalURL, httpRes.Status, httpRes.ServerIP,
			len(httpRes.Redirects), httpRes.Timing.TotalMs, httpRes.TLS.Enabled, httpRes.TLS.Version, httpRes.TLS.DaysRemaining)
	}

	// 4. Port Checker (443 on 1.1.1.1)
	pRes, _, pErr := ScanTCPPorts(ctx, "1.1.1.1", []int{443}, bind, 2*time.Second, nil)
	if pErr != nil {
		t.Fatalf("ScanTCPPorts failed: %v", pErr)
	}
	t.Logf("Port 1.1.1.1:443 -> %s (%.2f ms)", pRes[0].State, pRes[0].LatencyMs)

	// 5. MTR short 1-round smoke test
	mtr := NewMTRSession(nil)
	mtr.Start(MTRConfig{
		Target:     "1.1.1.1",
		Mode:       MTRModeICMP,
		Interval:   500 * time.Millisecond,
		PacketSize: 64,
		MaxHops:    15,
		Binding:    bind,
	})
	time.Sleep(1800 * time.Millisecond)
	mtr.Stop()
	snap := mtr.Snapshot()
	t.Logf("MTR rounds=%d hops=%d err=%q", snap.Rounds, len(snap.Hops), snap.Error)
	if snap.Error != "" {
		t.Fatalf("MTR error: %s", snap.Error)
	}
}

func TestTrafficConnectionsWifiAndLANUtils(t *testing.T) {
	// 1. Live Adapter Traffic (GetIfTable2)
	tr, err := ListAdapterTraffic()
	if err != nil {
		t.Fatalf("ListAdapterTraffic failed: %v", err)
	}
	if len(tr) == 0 {
		t.Fatalf("expected non-empty adapter traffic stats")
	}
	t.Logf("Traffic adapters: %d (first=%s up=%v in=%s out=%s)",
		len(tr), tr[0].Alias, tr[0].IsUp, FormatBytes(tr[0].InOctets), FormatBytes(tr[0].OutOctets))

	// 2. Active Connections & Listeners
	conns, err := ListConnections()
	if err != nil {
		t.Fatalf("ListConnections failed: %v", err)
	}
	if len(conns) == 0 {
		t.Fatalf("expected active TCP/UDP connections")
	}
	t.Logf("Connections: %d (first=%s %s -> %s [%s] %s)",
		len(conns), conns[0].Proto, conns[0].LocalAddr, conns[0].RemoteAddr, conns[0].State, conns[0].ProcessName)

	// 3. Wi-Fi Analyzer (graceful even if LocationBlocked on non-elevated Win11)
	wifi := ScanWiFi(false)
	t.Logf("WiFi: avail=%v locBlocked=%v conn=%v ssid=%q ch=%d aps=%d advice=%q err=%q",
		wifi.Available, wifi.LocationBlocked, wifi.Connected, wifi.CurrentSSID, wifi.CurrentChannel, len(wifi.APs), wifi.AdviceTitle, wifi.Error)

	// 4. ARP Table
	arp, err := ListARPTable()
	if err != nil {
		t.Fatalf("ListARPTable failed: %v", err)
	}
	t.Logf("ARP entries: %d", len(arp))

	// 5. Subnet Calculator
	sub := CalculateSubnet("192.168.10.42/24")
	if sub.Error != "" || sub.NetworkAddress != "192.168.10.0/24" || sub.UsableHosts != 254 {
		t.Fatalf("CalculateSubnet unexpected: %+v", sub)
	}
	t.Logf("Subnet: net=%s bcast=%s usable=%d (%s..%s)", sub.NetworkAddress, sub.BroadcastAddr, sub.UsableHosts, sub.FirstUsable, sub.LastUsable)
}

func TestUniversalWHOISAllZones(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	queries := []string{
		"google.pro",
		"cloudflare.com",
		"yandex.ru",
		"президент.рф",
		"1.1.1.1",
	}
	for _, q := range queries {
		txt, srv, err := LookupWHOIS(ctx, q, SourceBinding{})
		if err != nil {
			t.Errorf("LookupWHOIS(%q) failed (srv=%s): %v", q, srv, err)
			continue
		}
		if len(txt) < 20 {
			t.Errorf("LookupWHOIS(%q) returned unexpectedly short response from %s: %q", q, srv, txt)
			continue
		}
		t.Logf("WHOIS %q -> server=%s (%d bytes)", q, srv, len(txt))
	}
}
