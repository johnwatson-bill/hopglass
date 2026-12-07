package netcore

import (
	"strings"
	"testing"
	"time"

	"hopglass/internal/i18n"
)

func TestI18nNetcoreLanguageSwitching(t *testing.T) {
	origLang := i18n.Mode()
	t.Cleanup(func() { i18n.SetMode(origLang) })

	t.Run("WifiDistanceAndZones", func(t *testing.T) {
		i18n.SetMode(i18n.ModeRU)
		if got := FormatWifiDistance(3.4); got != "~3.4 м" {
			t.Fatalf("[RU] FormatWifiDistance(3.4) = %q", got)
		}
		if got := FormatWifiDistance(15.0); got != "~15 м" {
			t.Fatalf("[RU] FormatWifiDistance(15.0) = %q", got)
		}
		if got := FormatWifiDistance(62.0); got != ">50 м" {
			t.Fatalf("[RU] FormatWifiDistance(62.0) = %q", got)
		}
		if got := WifiDistanceZone(0); got != "Нет данных" {
			t.Fatalf("[RU] WifiDistanceZone(0) = %q", got)
		}
		if got := WifiDistanceZone(1.5); got != "Очень близко (вплотную)" {
			t.Fatalf("[RU] WifiDistanceZone(1.5) = %q", got)
		}
		if got := WifiDistanceZone(5.0); got != "Рядом (в комнате)" {
			t.Fatalf("[RU] WifiDistanceZone(5.0) = %q", got)
		}
		if got := WifiDistanceZone(12.0); got != "За стеной / в соседней комнате" {
			t.Fatalf("[RU] WifiDistanceZone(12.0) = %q", got)
		}
		if got := WifiDistanceZone(25.0); got != "Далеко / соседний этаж" {
			t.Fatalf("[RU] WifiDistanceZone(25.0) = %q", got)
		}

		i18n.SetMode(i18n.ModeEN)
		if got := FormatWifiDistance(3.4); got != "~3.4 m" {
			t.Fatalf("[EN] FormatWifiDistance(3.4) = %q", got)
		}
		if got := FormatWifiDistance(15.0); got != "~15 m" {
			t.Fatalf("[EN] FormatWifiDistance(15.0) = %q", got)
		}
		if got := FormatWifiDistance(62.0); got != ">50 m" {
			t.Fatalf("[EN] FormatWifiDistance(62.0) = %q", got)
		}
		if got := WifiDistanceZone(0); got != "No data" {
			t.Fatalf("[EN] WifiDistanceZone(0) = %q", got)
		}
		if got := WifiDistanceZone(1.5); got != "Very close (right next to you)" {
			t.Fatalf("[EN] WifiDistanceZone(1.5) = %q", got)
		}
		if got := WifiDistanceZone(5.0); got != "Nearby (same room)" {
			t.Fatalf("[EN] WifiDistanceZone(5.0) = %q", got)
		}
		if got := WifiDistanceZone(12.0); got != "Through a wall / next room" {
			t.Fatalf("[EN] WifiDistanceZone(12.0) = %q", got)
		}
		if got := WifiDistanceZone(25.0); got != "Far / another floor" {
			t.Fatalf("[EN] WifiDistanceZone(25.0) = %q", got)
		}
	})

	t.Run("DiagnoseMTRRouteAndFormatISPReport", func(t *testing.T) {
		snap := MTRSnapshot{
			Target:     "1.1.1.1",
			ResolvedIP: "1.1.1.1",
			Mode:       "ICMP",
			Rounds:     10,
			Home: HomeLocation{
				IP: "85.140.10.20", City: "Moscow", CountryCode: "RU",
				Latitude: 55.75, Longitude: 37.61, HasCoords: true, ASN: "AS12389", ISP: "Rostelecom",
			},
			Hops: []HopStats{
				{TTL: 1, IP: "192.168.1.1", Sent: 10, Recv: 10, LossPct: 0, AvgMs: 0.6, Geo: HopGeoInfo{Kind: GeoPrivate}},
				{TTL: 2, IP: "100.64.10.1", Sent: 10, Recv: 7, LossPct: 30.0, AvgMs: 7.5, Geo: HopGeoInfo{Kind: GeoCGNAT}},
				{TTL: 3, IP: "1.1.1.1", Sent: 10, Recv: 7, LossPct: 30.0, AvgMs: 18.0, Reached: true, Geo: HopGeoInfo{Kind: GeoPublic, City: "Frankfurt", CountryCode: "DE", ASN: "AS13335", ISP: "Cloudflare"}},
			},
		}

		i18n.SetMode(i18n.ModeRU)
		diagRU := DiagnoseMTRRoute(snap)
		if !strings.Contains(diagRU.Zone, "провайдера") || !strings.Contains(diagRU.Headline, "Потери пакетов") {
			t.Fatalf("[RU] DiagnoseMTRRoute = %+v", diagRU)
		}
		repRU := FormatISPReport(snap, true)
		if !strings.Contains(repRU, "Цель: 1.1.1.1") || !strings.Contains(repRU, "Диагноз:") || !strings.Contains(repRU, "[скрыто LAN]") {
			t.Fatalf("[RU] FormatISPReport missing RU sections:\n%s", repRU)
		}

		i18n.SetMode(i18n.ModeEN)
		diagEN := DiagnoseMTRRoute(snap)
		if !strings.Contains(diagEN.Zone, "ISP") || !strings.Contains(diagEN.Headline, "Packet loss") {
			t.Fatalf("[EN] DiagnoseMTRRoute = %+v", diagEN)
		}
		repEN := FormatISPReport(snap, true)
		if !strings.Contains(repEN, "Target: 1.1.1.1") || !strings.Contains(repEN, "Diagnosis:") || !strings.Contains(repEN, "[hidden LAN]") {
			t.Fatalf("[EN] FormatISPReport missing EN sections:\n%s", repEN)
		}
	})

	t.Run("EvaluateTSPUVerdict", func(t *testing.T) {
		sig := tspuSignals{
			Mode:           TSPUModeHTTPS,
			TCPOK:          true,
			TLSRealTimeout: true,
			TLSControlOK:   true,
		}

		i18n.SetMode(i18n.ModeRU)
		vRU := EvaluateTSPUVerdict(sig)
		if vRU.Code != VerdictTSPUBlocked || vRU.Confidence != "Высокая" || !strings.Contains(vRU.Title, "DPI") || !strings.Contains(vRU.Explanation, "SNI") {
			t.Fatalf("[RU] EvaluateTSPUVerdict = %+v", vRU)
		}

		i18n.SetMode(i18n.ModeEN)
		vEN := EvaluateTSPUVerdict(sig)
		if vEN.Code != VerdictTSPUBlocked || vEN.Confidence != "High" || !strings.Contains(vEN.Title, "DPI") || !strings.Contains(vEN.Explanation, "drops the target SNI") {
			t.Fatalf("[EN] EvaluateTSPUVerdict = %+v", vEN)
		}
		if vEN.Title == vRU.Title || vEN.Explanation == vRU.Explanation {
			t.Fatalf("expected distinct RU and EN verdicts, got RU=%+v EN=%+v", vRU, vEN)
		}
	})

	t.Run("SignalFinder", func(t *testing.T) {
		sf := NewSignalFinder()
		t0 := time.Date(2026, 12, 7, 15, 0, 0, 0, time.UTC)
		sf.Start("AA:BB:CC:DD:EE:FF", SignalSourceWiFi, "TestAP", t0)

		i18n.SetMode(i18n.ModeRU)
		snapRU := sf.Ingest(t0, &WifiStatus{Available: false}, nil)
		if snapRU.SourceError != "Wi-Fi адаптер недоступен." || snapRU.ZoneHint != "Wi-Fi адаптер недоступен." {
			t.Fatalf("[RU] SignalFinder unavailable snap = %+v", snapRU)
		}
		foundRU := sf.Ingest(t0.Add(time.Second), &WifiStatus{
			Available: true,
			APs:       []WifiAP{{BSSID: "AA:BB:CC:DD:EE:FF", SSID: "TestAP", RSSI: -45, FrequencyMHz: 2437}},
		}, nil)
		if !foundRU.Present || !strings.Contains(foundRU.ZoneHint, "ОЧЕНЬ БЛИЗКО") {
			t.Fatalf("[RU] SignalFinder near snap = %+v", foundRU)
		}

		i18n.SetMode(i18n.ModeEN)
		snapEN := sf.Ingest(t0.Add(2*time.Second), &WifiStatus{Available: false}, nil)
		if snapEN.SourceError != "Wi-Fi adapter is unavailable." || snapEN.ZoneHint != "Wi-Fi adapter is unavailable." {
			t.Fatalf("[EN] SignalFinder unavailable snap = %+v", snapEN)
		}
		foundEN := sf.Ingest(t0.Add(3*time.Second), &WifiStatus{
			Available: true,
			APs:       []WifiAP{{BSSID: "AA:BB:CC:DD:EE:FF", SSID: "TestAP", RSSI: -45, FrequencyMHz: 2437}},
		}, nil)
		if !foundEN.Present || !strings.Contains(foundEN.ZoneHint, "VERY CLOSE") {
			t.Fatalf("[EN] SignalFinder near snap = %+v", foundEN)
		}
	})

	t.Run("AuxiliaryLabelsPresetsAgentsSSL", func(t *testing.T) {
		i18n.SetMode(i18n.ModeRU)
		if got := WifiClassRouter.Label(); got != "Роутер" {
			t.Fatalf("[RU] WifiClassRouter.Label() = %q", got)
		}
		if got := HiddenSSIDLabel(); got != "<Скрытая сеть>" {
			t.Fatalf("[RU] HiddenSSIDLabel() = %q", got)
		}
		if got := BLEClassTracker.Label(); got != "Трекер / Метка" {
			t.Fatalf("[RU] BLEClassTracker.Label() = %q", got)
		}
		presetsRU := GetBuiltinDNSPresets()
		if len(presetsRU) == 0 || presetsRU[0].Name != "Авто (DHCP роутера)" {
			t.Fatalf("[RU] GetBuiltinDNSPresets()[0] = %+v", presetsRU)
		}
		if got := (SSHAgentSummary{OpenSSHRunning: true, OpenSSHKeys: 2}).SummaryText(); got != "OpenSSH: 2 ключа (авто)" {
			t.Fatalf("[RU] SSHAgentSummary.SummaryText() = %q", got)
		}

		i18n.SetMode(i18n.ModeEN)
		if got := WifiClassRouter.Label(); got != "Router" {
			t.Fatalf("[EN] WifiClassRouter.Label() = %q", got)
		}
		if got := HiddenSSIDLabel(); got != "<Hidden network>" {
			t.Fatalf("[EN] HiddenSSIDLabel() = %q", got)
		}
		if got := BLEClassTracker.Label(); got != "Tracker / Tag" {
			t.Fatalf("[EN] BLEClassTracker.Label() = %q", got)
		}
		presetsEN := GetBuiltinDNSPresets()
		if len(presetsEN) == 0 || presetsEN[0].Name != "Auto (Router DHCP)" {
			t.Fatalf("[EN] GetBuiltinDNSPresets()[0] = %+v", presetsEN)
		}
		if got := (SSHAgentSummary{OpenSSHRunning: true, OpenSSHKeys: 2}).SummaryText(); got != "OpenSSH: 2 keys (auto)" {
			t.Fatalf("[EN] SSHAgentSummary.SummaryText() = %q", got)
		}
		if got := (SSHAgentSummary{OpenSSHRunning: true, OpenSSHKeys: 1}).SummaryText(); got != "OpenSSH: 1 key (auto)" {
			t.Fatalf("[EN] singular SSHAgentSummary.SummaryText() = %q", got)
		}
		if got := (SSHAgentSummary{}).SummaryText(); got != "SSH agent not running" {
			t.Fatalf("[EN] empty SSHAgentSummary.SummaryText() = %q", got)
		}
		if got := WifiDeviceClass("CustomClass").Label(); got != "CustomClass" {
			t.Fatalf("[EN] unknown WifiDeviceClass.Label() = %q, want CustomClass", got)
		}
		if got := BLEDeviceClass("CustomBLE").Label(); got != "CustomBLE" {
			t.Fatalf("[EN] unknown BLEDeviceClass.Label() = %q, want CustomBLE", got)
		}
		customDNS := DNSPreset{ID: "custom", Name: "Corp DNS", Desc: "Internal"}
		if got := customDNS.LocalizedName(); got != "Corp DNS" {
			t.Fatalf("[EN] custom DNSPreset.LocalizedName() = %q, want Corp DNS", got)
		}
		if got := customDNS.LocalizedDesc(); got != "Internal" {
			t.Fatalf("[EN] custom DNSPreset.LocalizedDesc() = %q, want Internal", got)
		}

		// Positional format check for TSPU TCP compare & macOS DNS apply templates
		i18n.SetMode(i18n.ModeRU)
		if got := i18n.Tf("Через «%[1]s» порт %[2]d открыт!", "Port %[2]d open via %[1]q!", "WireGuard", 443); got != "Через «WireGuard» порт 443 открыт!" {
			t.Fatalf("[RU] positional TSPU format = %q", got)
		}
		if got := i18n.Tf("Для «%[1]s» установлен %[2]s (%[3]s, %[4]s) и кэш DNS очищен", "Set %[2]s (%[3]s, %[4]s) for %[1]q and flushed DNS cache", "Wi-Fi", "Cloudflare DNS", "1.1.1.1", "1.0.0.1"); got != "Для «Wi-Fi» установлен Cloudflare DNS (1.1.1.1, 1.0.0.1) и кэш DNS очищен" {
			t.Fatalf("[RU] positional DNS apply format = %q", got)
		}
		i18n.SetMode(i18n.ModeEN)
		if got := i18n.Tf("Через «%[1]s» порт %[2]d открыт!", "Port %[2]d open via %[1]q!", "WireGuard", 443); got != `Port 443 open via "WireGuard"!` {
			t.Fatalf("[EN] positional TSPU format = %q", got)
		}
		if got := i18n.Tf("Для «%[1]s» установлен %[2]s (%[3]s, %[4]s) и кэш DNS очищен", "Set %[2]s (%[3]s, %[4]s) for %[1]q and flushed DNS cache", "Wi-Fi", "Cloudflare DNS", "1.1.1.1", "1.0.0.1"); got != `Set Cloudflare DNS (1.1.1.1, 1.0.0.1) for "Wi-Fi" and flushed DNS cache` {
			t.Fatalf("[EN] positional DNS apply format = %q", got)
		}

		repSample := SSLCheckResult{
			Host:    "example.com",
			Port:    443,
			SNI:     "example.com",
			Verdict: "Valid",
			Protocols: []TLSProtocolSupport{
				{Name: "TLS 1.3", Supported: true},
				{Name: "TLS 1.1", Supported: false, Deprecated: true},
			},
			Chain: []CertChainItem{{
				Index:     0,
				Role:      "Leaf",
				SubjectCN: "example.com",
				IssuerCN:  "CA",
				NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
				NotAfter:  time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
				DaysLeft:  365,
			}},
		}
		i18n.SetMode(i18n.ModeRU)
		sslRU := repSample.FormatReport()
		if !strings.Contains(sslRU, "Статус:") || !strings.Contains(sslRU, "TLS 1.3=Да") || !strings.Contains(sslRU, "Цепочка сертификатов:") {
			t.Fatalf("[RU] SSL FormatReport mismatch:\n%s", sslRU)
		}
		i18n.SetMode(i18n.ModeEN)
		sslEN := repSample.FormatReport()
		if !strings.Contains(sslEN, "Status:") || !strings.Contains(sslEN, "TLS 1.3=Yes") || !strings.Contains(sslEN, "Certificate chain:") {
			t.Fatalf("[EN] SSL FormatReport mismatch:\n%s", sslEN)
		}
	})
}
