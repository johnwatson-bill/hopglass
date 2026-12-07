package netcore

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestPublicIPInfoLive(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	info := FetchPublicIPInfo(ctx, SourceBinding{InterfaceName: "Auto"})
	if info.Error != "" || info.IP == "" {
		t.Fatalf("FetchPublicIPInfo failed: err=%q ip=%q", info.Error, info.IP)
	}
	t.Logf("Public IP: %s (%s) via %s | Loc=%s | Prov=%s | PTR=%s | Local=%s",
		info.IP, info.IPType, info.Source, info.LocationSummary(), info.ProviderSummary(), info.PTR, info.LocalSummary())
}

func TestSSLCheckerLive(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	res := CheckSSL(ctx, "yandex.ru", 443, "", SourceBinding{InterfaceName: "Auto"})
	if res.Error != "" {
		t.Fatalf("CheckSSL yandex.ru failed: %s", res.Error)
	}
	if !res.Valid || !res.HostnameOK || len(res.Chain) == 0 {
		t.Fatalf("expected valid cert chain for yandex.ru: valid=%v hostOK=%v chain=%d err=%q",
			res.Valid, res.HostnameOK, len(res.Chain), res.VerifyError)
	}
	rep := res.FormatReport()
	if !strings.Contains(rep, "HopGlass SSL Certificate Report") || !strings.Contains(rep, "SHA-256:") {
		t.Fatalf("unexpected report format: %q", rep)
	}
	t.Logf("SSL yandex.ru: %s | %s | %s | days=%d | chain=%d | SANs=%d | protocols=%d",
		res.Verdict, res.TLSVersion, res.CipherSuite, res.DaysLeft, len(res.Chain), len(res.Chain[0].SANs), len(res.Protocols))
}

func TestYandexSpeedtestDiscoveryAndPingLive(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	client := newSpeedHTTPClient(SourceBinding{InterfaceName: "Auto"})
	defer client.CloseIdleConnections()

	plan, err := discoverYandexPlan(ctx, client)
	if err != nil {
		t.Fatalf("discoverYandexPlan failed: %v", err)
	}
	pingMs, jitterMs, err := measureSpeedPing(ctx, client, plan)
	if err != nil {
		t.Fatalf("measureSpeedPing failed: %v", err)
	}
	if pingMs <= 0 {
		t.Fatalf("expected positive ping, got %.2f", pingMs)
	}
	t.Logf("Yandex Speedtest Node: %s | Ping=%.1f ms | Jitter=%.1f ms | dlProbes=%d | ulProbes=%d",
		plan.serverHost, pingMs, jitterMs, len(plan.downURLs), len(plan.upURLs))
}

func TestRouterDiscoverySplitVPNWifiProfilesAndTCPStack(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 1. Router discovery (gateway IP, ping, MAC/OUI, UPnP/HTTP, open ports)
	r := DiscoverRouter(ctx, SourceBinding{InterfaceName: "Auto"})
	if r.GatewayIP == "" {
		t.Fatalf("DiscoverRouter found no gateway: err=%q", r.Error)
	}
	t.Logf("Router: %s | gw=%s | mac=%s | vendor=%s | ping=%.1fms | src=%s | ports=%v | admin=%s",
		r.DisplayTitle(), r.GatewayIP, r.MAC, r.Vendor, r.PingMs, r.Source, r.OpenPorts, r.AdminURL)

	// 2. Yandex vs Cloudflare observed IPs (Split-VPN check!)
	yaIP := FetchYandexObservedIP(ctx, SourceBinding{InterfaceName: "Auto"})
	cfIP, cfCity := FetchCloudflareObservedIP(ctx, SourceBinding{InterfaceName: "Auto"})
	if yaIP == "" {
		t.Fatalf("FetchYandexObservedIP returned empty")
	}
	if cfIP == "" {
		t.Fatalf("FetchCloudflareObservedIP returned empty")
	}
	t.Logf("Observed IPs: Yandex=%s | Cloudflare=%s (%s) | SplitVPN=%v", yaIP, cfIP, cfCity, yaIP != cfIP)

	// 3. Saved Wi-Fi profiles via native wlanapi.dll
	profs, err := ListSavedWifiProfiles()
	if err != nil {
		t.Logf("ListSavedWifiProfiles note: %v", err)
	} else {
		t.Logf("Saved Wi-Fi profiles: %d", len(profs))
	}

	// 4. Read Windows TCP/IP stack state & hosts file (read-only, zero mutations in test)
	tcpSt, err := ReadTCPStackState(ctx)
	if err != nil {
		t.Fatalf("ReadTCPStackState failed: %v", err)
	}
	if tcpSt.AutoTuning == "" || tcpSt.CongestionProvider == "" {
		t.Fatalf("unexpected empty TCP stack state: %+v", tcpSt)
	}
	hosts, _ := ReadActiveHostsEntries()
	t.Logf("TCP Stack: autoTuning=%s congestion=%s rss=%s rsc=%s ecn=%s heuristics=%s | hosts=%d",
		tcpSt.AutoTuning, tcpSt.CongestionProvider, tcpSt.RSS, tcpSt.RSC, tcpSt.ECN, tcpSt.Heuristics, len(hosts))
}
