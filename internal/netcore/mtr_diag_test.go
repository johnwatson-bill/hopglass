package netcore

import (
	"strings"
	"testing"
)

func TestComputePercentile95(t *testing.T) {
	if p := ComputePercentile95(nil); p != 0 {
		t.Fatalf("empty P95 = %f, want 0", p)
	}
	if p := ComputePercentile95([]float64{-1, -1, -1}); p != 0 {
		t.Fatalf("all-loss P95 = %f, want 0", p)
	}
	if p := ComputePercentile95([]float64{12.5}); p != 12.5 {
		t.Fatalf("single P95 = %f, want 12.5", p)
	}
	// 20 valid samples 1..20 plus two -1 losses -> ceil(0.95*20)=19 -> value 19.0
	samples := []float64{-1, 20, 1, 19, 2, 18, 3, 17, 4, 16, 5, 15, 6, 14, 7, 13, 8, 12, 9, 11, 10, -1}
	if p := ComputePercentile95(samples); p != 19.0 {
		t.Fatalf("20-sample P95 = %f, want 19.0", p)
	}
}

func TestHopRouteChangeDetection(t *testing.T) {
	h := &hopInternal{ttl: 4}
	h.recordSuccess("80.81.192.1", 30.0, false)
	h.recordSuccess("80.81.192.2", 31.0, false)
	h.recordSuccess("80.81.192.1", 29.0, false)
	st := h.toStats()
	if st.RouteChanges != 2 {
		t.Fatalf("RouteChanges = %d, want 2", st.RouteChanges)
	}
	if len(st.AltIPs) != 2 {
		t.Fatalf("AltIPs = %v, want 2 unique IPs", st.AltIPs)
	}
	if st.P95Ms != 31.0 {
		t.Fatalf("P95Ms = %f, want 31.0", st.P95Ms)
	}
}

func TestDiagnoseMTRRouteAllScenarios(t *testing.T) {
	// 1. Empty snapshot
	dEmpty := DiagnoseMTRRoute(MTRSnapshot{})
	if dEmpty.Severity != "info" {
		t.Fatalf("empty severity = %q, want info", dEmpty.Severity)
	}

	// 2. All silent hops
	dDead := DiagnoseMTRRoute(MTRSnapshot{
		Rounds: 5,
		Hops:   []HopStats{{TTL: 1, IP: "*", Sent: 5, Recv: 0, LossPct: 100}},
	})
	if dDead.Severity != "crit" {
		t.Fatalf("all-dead severity = %q, want crit", dDead.Severity)
	}

	// 3. Intermediate ICMP rate-limit (hop 2 has 40% loss, target hop 3 has 0% loss!)
	dRateLimit := DiagnoseMTRRoute(MTRSnapshot{
		Rounds: 10,
		Hops: []HopStats{
			{TTL: 1, IP: "192.168.1.1", Sent: 10, Recv: 10, LossPct: 0, AvgMs: 0.6, Geo: HopGeoInfo{Kind: GeoPrivate}},
			{TTL: 2, IP: "85.140.1.1", Sent: 10, Recv: 6, LossPct: 40.0, AvgMs: 8.0, Geo: HopGeoInfo{Kind: GeoPublic}},
			{TTL: 3, IP: "1.1.1.1", Sent: 10, Recv: 10, LossPct: 0, AvgMs: 18.0, P95Ms: 21.0, Reached: true, Geo: HopGeoInfo{Kind: GeoPublic}},
		},
	})
	if dRateLimit.Severity != "info" || len(dRateLimit.RateLimitedTTLs) != 1 || dRateLimit.RateLimitedTTLs[0] != 2 {
		t.Fatalf("expected ICMP rate-limit on hop #2, got %+v", dRateLimit)
	}
	if !strings.Contains(dRateLimit.Headline, "ICMP rate-limit") {
		t.Fatalf("headline should mention ICMP rate-limit, got %q", dRateLimit.Headline)
	}

	// 4. Real sustained loss starting at hop #2 (ISP network) and continuing to target hop #4
	dLoss := DiagnoseMTRRoute(MTRSnapshot{
		Rounds: 10,
		Hops: []HopStats{
			{TTL: 1, IP: "192.168.1.1", Sent: 10, Recv: 10, LossPct: 0, AvgMs: 0.5, Geo: HopGeoInfo{Kind: GeoPrivate}},
			{TTL: 2, IP: "100.64.10.1", Sent: 10, Recv: 8, LossPct: 20.0, AvgMs: 6.0, Geo: HopGeoInfo{Kind: GeoCGNAT}},
			{TTL: 3, IP: "80.81.192.1", Sent: 10, Recv: 8, LossPct: 20.0, AvgMs: 32.0, Geo: HopGeoInfo{Kind: GeoPublic}},
			{TTL: 4, IP: "1.1.1.1", Sent: 10, Recv: 8, LossPct: 20.0, AvgMs: 35.0, Reached: true, Geo: HopGeoInfo{Kind: GeoPublic}},
		},
	})
	if dLoss.Severity != "crit" || dLoss.ProblemTTL != 2 || !strings.Contains(dLoss.Zone, "провайдера") {
		t.Fatalf("expected sustained loss starting at hop #2 (ISP), got %+v", dLoss)
	}

	// 5. High jitter on healthy target
	dJitter := DiagnoseMTRRoute(MTRSnapshot{
		Rounds: 10,
		Hops: []HopStats{
			{TTL: 1, IP: "1.1.1.1", Sent: 10, Recv: 10, LossPct: 0, AvgMs: 40.0, P95Ms: 110.0, JitterMs: 32.0, Reached: true},
		},
	})
	if dJitter.Severity != "warn" || !strings.Contains(dJitter.Headline, "джиттер") {
		t.Fatalf("expected jitter warning, got %+v", dJitter)
	}

	// 6. Clean healthy route
	dOK := DiagnoseMTRRoute(MTRSnapshot{
		Rounds: 12,
		Hops: []HopStats{
			{TTL: 1, IP: "192.168.1.1", Sent: 12, Recv: 12, LossPct: 0, AvgMs: 0.6, Geo: HopGeoInfo{Kind: GeoPrivate}},
			{TTL: 2, IP: "1.1.1.1", Sent: 12, Recv: 12, LossPct: 0, AvgMs: 15.0, P95Ms: 17.5, JitterMs: 1.2, Reached: true},
		},
	})
	if dOK.Severity != "ok" {
		t.Fatalf("expected healthy route severity ok, got %+v", dOK)
	}
}

func TestFormatISPReportPrivacyAndContent(t *testing.T) {
	snap := MTRSnapshot{
		Target:     "github.com",
		ResolvedIP: "140.82.121.3",
		Mode:       "ICMP",
		Rounds:     10,
		Home: HomeLocation{
			IP: "85.140.10.20", City: "Москва", CountryCode: "RU",
			Latitude: 55.75, Longitude: 37.61, HasCoords: true, ASN: "AS12389", ISP: "Rostelecom",
		},
		Hops: []HopStats{
			{TTL: 1, IP: "192.168.1.1", Sent: 10, Recv: 10, AvgMs: 0.5, P95Ms: 0.7, Geo: HopGeoInfo{Kind: GeoPrivate}},
			{TTL: 2, IP: "85.140.10.1", Sent: 10, Recv: 10, AvgMs: 5.0, P95Ms: 6.2, Geo: HopGeoInfo{Kind: GeoPublic, City: "Москва", CountryCode: "RU", ASN: "AS12389", ISP: "Rostelecom"}},
			{TTL: 3, IP: "140.82.121.3", Sent: 10, Recv: 10, AvgMs: 42.0, P95Ms: 45.1, Reached: true, Geo: HopGeoInfo{Kind: GeoPublic, City: "Frankfurt", CountryCode: "DE", ASN: "AS36459", ISP: "GitHub"}},
		},
	}

	privRep := FormatISPReport(snap, true)
	for _, secret := range []string{"85.140.10.20", "85.140.10.1", "192.168.1.1", "Москва", "Rostelecom"} {
		if strings.Contains(privRep, secret) {
			t.Fatalf("ISP report in privacy mode leaked %q:\n%s", secret, privRep)
		}
	}
	if !strings.Contains(privRep, "140.82.121.3") || !strings.Contains(privRep, "AS36459") || !strings.Contains(privRep, "Диагноз:") {
		t.Fatalf("ISP report missing destination or diagnosis:\n%s", privRep)
	}
}
