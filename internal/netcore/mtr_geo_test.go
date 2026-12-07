package netcore

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"hopglass/internal/i18n"
)

func TestClassifyIPScope(t *testing.T) {
	cases := []struct {
		ip   string
		want HopGeoKind
	}{
		{"", GeoUnknown},
		{"*", GeoUnknown},
		{"not-an-ip", GeoUnknown},
		{"127.0.0.1", GeoPrivate},
		{"10.0.0.1", GeoPrivate},
		{"172.16.5.10", GeoPrivate},
		{"172.31.255.254", GeoPrivate},
		{"192.168.1.1", GeoPrivate},
		{"169.254.10.20", GeoPrivate},
		{"0.0.0.0", GeoPrivate},
		{"100.64.0.1", GeoCGNAT},
		{"100.127.255.254", GeoCGNAT},
		{"100.63.255.254", GeoPublic},
		{"100.128.0.1", GeoPublic},
		{"1.1.1.1", GeoPublic},
		{"8.8.8.8", GeoPublic},
		{"77.88.55.242", GeoPublic},
	}
	for _, tc := range cases {
		if got := ClassifyIPScope(tc.ip); got != tc.want {
			t.Errorf("ClassifyIPScope(%q) = %q, want %q", tc.ip, got, tc.want)
		}
	}
}

func TestHaversineKmAndSpeedOfLight(t *testing.T) {
	// Moscow (55.7558, 37.6173) to Frankfurt (50.1109, 8.6821): ~2022 km
	dist := HaversineKm(55.7558, 37.6173, 50.1109, 8.6821)
	if math.Abs(dist-2022.0) > 15.0 {
		t.Fatalf("HaversineKm Moscow->Frankfurt = %.2f km, expected ~2022 km", dist)
	}
	if zero := HaversineKm(55.75, 37.61, 55.75, 37.61); zero != 0 {
		t.Fatalf("HaversineKm identical points = %f, want 0", zero)
	}

	// Distance = 3000 km:
	//   vacuumMinMs = 2 * 3000 / 299.792458 = 20.0138 ms
	//   fiberMinMs  = 2 * 3000 / 199.861639 = 30.0208 ms
	// With 1.0 ms tolerance:
	//   bestMs = 35.0 -> ok
	//   bestMs = 29.5 -> 29.5 + 1.0 = 30.5 >= 30.02 -> ok (within tolerance!)
	//   bestMs = 25.0 -> 25.0 + 1.0 = 26.0 (< fiberMin 30.02, >= vacuumMin 20.01) -> doubtful
	//   bestMs = 15.0 -> 15.0 + 1.0 = 16.0 (< vacuumMin 20.01) -> impossible
	v, fiberMs, vacMs := EvaluateSpeedOfLight(3000, 35.0, 5)
	if v != SoLOK {
		t.Fatalf("3000km @ 35ms = %q, want %q", v, SoLOK)
	}
	if math.Abs(vacMs-20.0138) > 0.05 || math.Abs(fiberMs-30.0208) > 0.05 {
		t.Fatalf("unexpected physical limits: fiber=%.4f, vacuum=%.4f", fiberMs, vacMs)
	}

	v, _, _ = EvaluateSpeedOfLight(3000, 29.5, 5)
	if v != SoLOK {
		t.Fatalf("3000km @ 29.5ms (within 1ms tolerance) = %q, want %q", v, SoLOK)
	}

	v, _, _ = EvaluateSpeedOfLight(3000, 25.0, 5)
	if v != SoLDoubtful {
		t.Fatalf("3000km @ 25ms = %q, want %q", v, SoLDoubtful)
	}

	v, _, _ = EvaluateSpeedOfLight(3000, 15.0, 5)
	if v != SoLImpossible {
		t.Fatalf("3000km @ 15ms = %q, want %q", v, SoLImpossible)
	}

	// Boundary/invalid inputs must return SoLNone
	if v, _, _ := EvaluateSpeedOfLight(3000, 10.0, 0); v != SoLNone {
		t.Fatalf("recv=0 must yield SoLNone, got %q", v)
	}
	if v, _, _ := EvaluateSpeedOfLight(0, 10.0, 5); v != SoLNone {
		t.Fatalf("dist=0 must yield SoLNone, got %q", v)
	}
	if v, _, _ := EvaluateSpeedOfLight(3000, -1.0, 5); v != SoLNone {
		t.Fatalf("negative bestMs must yield SoLNone, got %q", v)
	}
}

func TestGreatCircleSegmentsAndAntimeridianSplit(t *testing.T) {
	// Short European arc: Moscow -> Frankfurt (no antimeridian crossing)
	segs := GreatCircleSegments(55.75, 37.62, 50.11, 8.68, 16)
	if len(segs) != 1 {
		t.Fatalf("Moscow->Frankfurt expected 1 segment, got %d", len(segs))
	}
	if len(segs[0]) != 17 {
		t.Fatalf("expected 17 points for 16 steps, got %d", len(segs[0]))
	}

	// Trans-Pacific arc: Tokyo (35.68, 139.69) -> Los Angeles (34.05, -118.24) crosses ±180°
	pacific := GreatCircleSegments(35.68, 139.69, 34.05, -118.24, 32)
	if len(pacific) != 2 {
		t.Fatalf("Tokyo->LA expected 2 segments across antimeridian, got %d", len(pacific))
	}
	for sIdx, seg := range pacific {
		for i := 1; i < len(seg); i++ {
			if math.Abs(seg[i][1]-seg[i-1][1]) > 180.0 {
				t.Fatalf("segment %d still jumps >180 deg longitude between %.2f and %.2f", sIdx, seg[i-1][1], seg[i][1])
			}
		}
	}

	// Identical points
	same := GreatCircleSegments(55.75, 37.62, 55.75, 37.62, 10)
	if len(same) != 1 || len(same[0]) != 2 {
		t.Fatalf("identical points expected 1 segment of 2 points, got %+v", same)
	}
}

func TestFindLongJumpIndexAndPrivacyMask(t *testing.T) {
	// Empty and single-point boundary inputs
	if idx, d := FindLongJumpIndex(nil); idx != -1 || d != 0 {
		t.Fatalf("empty input = (%d, %f), want (-1, 0)", idx, d)
	}
	if idx, d := FindLongJumpIndex([][2]float64{{55.75, 37.62}}); idx != -1 || d != 0 {
		t.Fatalf("single point = (%d, %f), want (-1, 0)", idx, d)
	}

	pts := [][2]float64{
		{55.75, 37.62},  // Moscow
		{50.11, 8.68},   // Frankfurt (~2022 km)
		{39.04, -77.49}, // Ashburn, US (~6540 km from Frankfurt!)
	}
	idx, dist := FindLongJumpIndex(pts)
	if idx != 1 || dist < 6000 || dist > 7000 {
		t.Fatalf("FindLongJumpIndex = (%d, %.1f), want (1, ~6540)", idx, dist)
	}

	shortPts := [][2]float64{{55.75, 37.62}, {50.11, 8.68}}
	if idx, _ := FindLongJumpIndex(shortPts); idx != -1 {
		t.Fatalf("expected no long jump for Moscow->Frankfurt, got idx=%d", idx)
	}

	origLang := i18n.Mode()
	t.Cleanup(func() { i18n.SetMode(origLang) })

	i18n.SetMode(i18n.ModeRU)
	if got := MaskIPForPrivacy("192.168.1.1", GeoPrivate, 1, false); got != "[скрыто LAN]" {
		t.Fatalf("RU private mask = %q", got)
	}
	if got := MaskIPForPrivacy("100.64.10.2", GeoCGNAT, 2, false); got != "[скрыто CGNAT]" {
		t.Fatalf("RU cgnat mask = %q", got)
	}

	i18n.SetMode(i18n.ModeEN)
	if got := MaskIPForPrivacy("192.168.1.1", GeoPrivate, 1, false); got != "[hidden LAN]" {
		t.Fatalf("EN private mask = %q", got)
	}
	if got := MaskIPForPrivacy("100.64.10.2", GeoCGNAT, 2, false); got != "[hidden CGNAT]" {
		t.Fatalf("EN cgnat mask = %q", got)
	}
	if got := MaskIPForPrivacy("85.140.10.5", GeoPublic, 0, true); got != "xxx.xxx.x.x" {
		t.Fatalf("home mask = %q", got)
	}
	if got := MaskIPForPrivacy("85.140.10.1", GeoPublic, 2, false); got != "xxx.xxx.x.x" {
		t.Fatalf("first ISP hop mask = %q", got)
	}
	if got := MaskIPForPrivacy("1.1.1.1", GeoPublic, 6, false); got != "1.1.1.1" {
		t.Fatalf("distant public hop should remain visible, got %q", got)
	}
}

func TestHopGeoResolverBatchCacheFallbackAndFailures(t *testing.T) {
	var batchHits atomic.Int32
	var whoisHits atomic.Int32
	var infoHits atomic.Int32

	batchSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		batchHits.Add(1)
		var reqIPs []string
		if err := json.NewDecoder(r.Body).Decode(&reqIPs); err != nil {
			http.Error(w, "bad json", 400)
			return
		}
		// Ensure private/CGNAT IPs were NEVER sent to external server
		for _, ip := range reqIPs {
			if ClassifyIPScope(ip) != GeoPublic {
				t.Errorf("non-public IP %q leaked to external GeoIP server!", ip)
			}
		}
		// Return success only for 1.1.1.1; omit 8.8.8.8 and 9.9.9.9 to test fallbacks
		resp := []map[string]any{
			{
				"status":      "success",
				"query":       "1.1.1.1",
				"country":     "Germany",
				"countryCode": "DE",
				"city":        "Frankfurt",
				"lat":         50.1109,
				"lon":         8.6821,
				"isp":         "Cloudflare",
				"as":          "AS13335 Cloudflare, Inc.",
			},
			{
				"status":  "fail",
				"message": "reserved range",
				"query":   "8.8.8.8",
			},
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer batchSrv.Close()

	whoisSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		whoisHits.Add(1)
		if strings.Contains(r.URL.Path, "8.8.8.8") {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ip":           "8.8.8.8",
				"success":      true,
				"country":      "United States",
				"country_code": "US",
				"city":         "Mountain View",
				"latitude":     37.386,
				"longitude":    -122.0838,
				"connection":   map[string]any{"asn": 15169, "isp": "Google LLC"},
			})
			return
		}
		http.Error(w, "upstream down", http.StatusServiceUnavailable)
	}))
	defer whoisSrv.Close()

	infoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		infoHits.Add(1)
		if strings.Contains(r.URL.Path, "9.9.9.9") {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ip":      "9.9.9.9",
				"city":    "Berkeley",
				"country": "US",
				"loc":     "37.8715,-122.2730",
				"org":     "AS19281 Quad9",
			})
			return
		}
		http.Error(w, "not found", http.StatusNotFound)
	}))
	defer infoSrv.Close()

	res := NewHopGeoResolver()
	res.ipAPIBatchURL = batchSrv.URL
	res.ipWhoisBaseURL = whoisSrv.URL
	res.ipInfoBaseURL = infoSrv.URL
	res.clientFactory = func(SourceBinding) *http.Client { return batchSrv.Client() }

	ips := []string{"192.168.1.1", "100.64.1.1", "*", "1.1.1.1", "8.8.8.8", "9.9.9.9", "203.0.113.55"}
	got := res.ResolveBatch(context.Background(), SourceBinding{}, ips)

	if got["192.168.1.1"].Kind != GeoPrivate || got["192.168.1.1"].HasCoords {
		t.Fatalf("192.168.1.1 = %+v, want GeoPrivate without coords", got["192.168.1.1"])
	}
	if got["100.64.1.1"].Kind != GeoCGNAT {
		t.Fatalf("100.64.1.1 = %+v, want GeoCGNAT", got["100.64.1.1"])
	}
	if got["1.1.1.1"].City != "Frankfurt" || got["1.1.1.1"].ASN != "AS13335" || got["1.1.1.1"].Source != "ip-api.com" {
		t.Fatalf("1.1.1.1 = %+v, want Frankfurt AS13335 via ip-api.com", got["1.1.1.1"])
	}
	if got["8.8.8.8"].City != "Mountain View" || got["8.8.8.8"].ASN != "AS15169" || got["8.8.8.8"].Source != "ipwho.is" {
		t.Fatalf("8.8.8.8 = %+v, want Mountain View AS15169 via ipwho.is", got["8.8.8.8"])
	}
	if got["9.9.9.9"].City != "Berkeley" || got["9.9.9.9"].ASN != "AS19281" || got["9.9.9.9"].Source != "ipinfo.io" {
		t.Fatalf("9.9.9.9 = %+v, want Berkeley AS19281 via ipinfo.io", got["9.9.9.9"])
	}
	// Class B: failed lookup for 203.0.113.55 must explicitly record GeoLookupFailed with non-empty Error and HasCoords=false
	failed := got["203.0.113.55"]
	if failed.Kind != GeoLookupFailed || failed.HasCoords || failed.Error == "" {
		t.Fatalf("203.0.113.55 = %+v, want explicit GeoLookupFailed with error and HasCoords=false", failed)
	}

	// Second call for same IPs must hit cache ONLY (zero additional HTTP requests!)
	prevBatch, prevWhois, prevInfo := batchHits.Load(), whoisHits.Load(), infoHits.Load()
	got2 := res.ResolveBatch(context.Background(), SourceBinding{}, ips)
	if batchHits.Load() != prevBatch || whoisHits.Load() != prevWhois || infoHits.Load() != prevInfo {
		t.Fatalf("cache miss on repeated ResolveBatch: hits changed")
	}
	if got2["1.1.1.1"].City != "Frankfurt" {
		t.Fatalf("cached entry mismatch: %+v", got2["1.1.1.1"])
	}
}

func TestHopGeoResolverCacheBoundedEviction(t *testing.T) {
	res := NewHopGeoResolver()
	res.maxCache = 2
	res.mu.Lock()
	res.putCacheLocked("1.1.1.1", HopGeoInfo{IP: "1.1.1.1", Kind: GeoPublic, City: "A"})
	res.putCacheLocked("8.8.8.8", HopGeoInfo{IP: "8.8.8.8", Kind: GeoPublic, City: "B"})
	res.putCacheLocked("9.9.9.9", HopGeoInfo{IP: "9.9.9.9", Kind: GeoPublic, City: "C"})
	res.mu.Unlock()

	if _, ok := res.GetCached("1.1.1.1"); ok {
		t.Fatalf("oldest cache entry 1.1.1.1 should have been evicted")
	}
	if g, ok := res.GetCached("8.8.8.8"); !ok || g.City != "B" {
		t.Fatalf("expected 8.8.8.8 in cache, got %+v ok=%v", g, ok)
	}
	if g, ok := res.GetCached("9.9.9.9"); !ok || g.City != "C" {
		t.Fatalf("expected 9.9.9.9 in cache, got %+v ok=%v", g, ok)
	}
}

func TestMTRSnapshotGeoPhysicsAndExports(t *testing.T) {
	sess := NewMTRSession(nil)
	res := NewHopGeoResolver()
	res.mu.Lock()
	res.putCacheLocked("80.81.192.1", HopGeoInfo{
		IP: "80.81.192.1", Kind: GeoPublic, City: "Франкфурт", Country: "Германия",
		CountryCode: "DE", Latitude: 50.1109, Longitude: 8.6821, HasCoords: true, ASN: "AS6695", ISP: "DE-CIX",
	})
	res.putCacheLocked("1.1.1.1", HopGeoInfo{
		IP: "1.1.1.1", Kind: GeoPublic, City: "Sydney", Country: "Australia",
		CountryCode: "AU", Latitude: -33.8688, Longitude: 151.2093, HasCoords: true, ASN: "AS13335", ISP: "Cloudflare",
	})
	res.mu.Unlock()
	sess.SetGeoResolver(res)
	sess.SetHomeLocation(HomeLocation{
		IP: "85.140.1.1", City: "Москва", Country: "Россия", CountryCode: "RU",
		Latitude: 55.7558, Longitude: 37.6173, HasCoords: true,
	})

	sess.mu.Lock()
	sess.cfg = MTRConfig{Target: "1.1.1.1", Mode: MTRModeICMP, MaxHops: 3}
	sess.rounds = 3
	sess.reachedTTL = 3
	sess.hops = []*hopInternal{
		{ttl: 1},
		{ttl: 2},
		{ttl: 3},
	}
	sess.hops[0].recordSuccess("192.168.1.1", 0.6, false)
	sess.hops[1].recordSuccess("80.81.192.1", 35.0, false) // Moscow->Frankfurt ~2022km, fiber min ~20.2ms -> OK
	sess.hops[2].recordSuccess("1.1.1.1", 5.0, true)       // Moscow->Sydney ~14490km @ 5ms -> IMPOSSIBLE (Anycast!)
	sess.mu.Unlock()

	snap := sess.Snapshot()
	if len(snap.Hops) != 3 {
		t.Fatalf("expected 3 hops, got %d", len(snap.Hops))
	}
	if snap.Hops[0].Geo.Kind != GeoPrivate || snap.Hops[0].SpeedOfLight != SoLNone {
		t.Fatalf("hop 1 expected private/SoLNone, got %+v", snap.Hops[0])
	}
	if snap.Hops[1].SpeedOfLight != SoLOK || snap.Hops[1].DistanceKm < 1900 {
		t.Fatalf("hop 2 Moscow->Frankfurt @ 35ms expected SoLOK & ~2022km, got %+v", snap.Hops[1])
	}
	if snap.Hops[2].SpeedOfLight != SoLImpossible || snap.Hops[2].DistanceKm < 14000 {
		t.Fatalf("hop 3 Moscow->Sydney @ 5ms expected SoLImpossible & ~14500km, got %+v", snap.Hops[2])
	}

	// TXT export must remain valid UTF-8 even with Cyrillic city names and include LightChk verdicts
	txt := snap.ExportTXT()
	if !utf8.ValidString(txt) {
		t.Fatalf("ExportTXT produced invalid UTF-8!")
	}
	if !strings.Contains(txt, "impossible") || !strings.Contains(txt, "AS13335") {
		t.Fatalf("ExportTXT missing speed-of-light verdict or ASN:\n%s", txt)
	}

	// CSV export must parse cleanly and include coordinates and speed_of_light
	csvData := snap.ExportCSV()
	rows, err := csv.NewReader(strings.NewReader(csvData)).ReadAll()
	if err != nil {
		t.Fatalf("ExportCSV parse error: %v", err)
	}
	if len(rows) != 4 { // header + 3 hops
		t.Fatalf("ExportCSV expected 4 rows, got %d", len(rows))
	}
	if rows[3][9] != "impossible" || rows[3][4] != "AS13335" {
		t.Fatalf("ExportCSV hop 3 mismatch: %v", rows[3])
	}

	// JSON export must unmarshal cleanly and preserve Home, Geo, DistanceKm, and SpeedOfLight
	jsonData := snap.ExportJSON()
	var decoded MTRSnapshot
	if err := json.Unmarshal([]byte(jsonData), &decoded); err != nil {
		t.Fatalf("ExportJSON parse error: %v", err)
	}
	if !decoded.Home.HasCoords || decoded.Home.City != "Москва" {
		t.Fatalf("ExportJSON home mismatch: %+v", decoded.Home)
	}
	if len(decoded.Hops) != 3 || decoded.Hops[2].Geo.ASN != "AS13335" || decoded.Hops[2].SpeedOfLight != SoLImpossible || decoded.Hops[2].DistanceKm < 14000 {
		t.Fatalf("ExportJSON hop 3 mismatch: %+v", decoded.Hops[2])
	}
}

func TestHomeLocationFromPublicIPAndCoordValidation(t *testing.T) {
	cases := []struct {
		name      string
		lat, lon  float64
		wantValid bool
	}{
		{"null island (0,0)", 0, 0, false},
		{"NaN lat", math.NaN(), 37.6, false},
		{"NaN lon", 55.7, math.NaN(), false},
		{"Inf lat", math.Inf(1), 37.6, false},
		{"lat > 90", 90.01, 10.0, false},
		{"lat < -90", -90.01, 10.0, false},
		{"lon > 180", 10.0, 180.01, false},
		{"lon < -180", 10.0, -180.01, false},
		{"boundary (-90,-180)", -90.0, -180.0, true},
		{"boundary (90,180)", 90.0, 180.0, true},
		{"Moscow", 55.7558, 37.6173, true},
	}
	for _, tc := range cases {
		loc := HomeLocationFromPublicIP(PublicIPInfo{
			IP: "85.140.1.1", City: "TestCity", CountryCode: "RU",
			Latitude: tc.lat, Longitude: tc.lon, ASN: "AS123", ISP: "ISP",
		})
		if loc.HasCoords != tc.wantValid {
			t.Errorf("%s: HomeLocationFromPublicIP.HasCoords = %v, want %v", tc.name, loc.HasCoords, tc.wantValid)
		}
	}
}

func TestHopGeoResolverHTTPTimeoutDoesNotCacheFailure(t *testing.T) {
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(300 * time.Millisecond):
		}
	}))
	defer slowSrv.Close()

	res := NewHopGeoResolver()
	res.ipAPIBatchURL = slowSrv.URL
	res.ipWhoisBaseURL = slowSrv.URL
	res.ipInfoBaseURL = slowSrv.URL
	res.clientFactory = func(SourceBinding) *http.Client { return slowSrv.Client() }

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	got := res.ResolveBatch(ctx, SourceBinding{}, []string{"1.1.1.1"})
	if len(got) != 0 {
		t.Fatalf("timed-out batch should not return fake results, got %+v", got)
	}
	if _, cached := res.GetCached("1.1.1.1"); cached {
		t.Fatalf("timed-out lookup must not be cached as permanent failure")
	}
}

func TestHopGeoResolverCancelledAndFallbackHome(t *testing.T) {
	// Cancelled context must not poison cache with GeoLookupFailed
	res := NewHopGeoResolver()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_ = res.ResolveBatch(ctx, SourceBinding{}, []string{"1.1.1.1"})
	if _, ok := res.GetCached("1.1.1.1"); ok {
		t.Fatalf("cancelled lookup must not be cached")
	}

	// Fallback Home anchor when SetHomeLocation was not called yet
	res.mu.Lock()
	res.putCacheLocked("85.140.1.1", HopGeoInfo{
		IP: "85.140.1.1", Kind: GeoPublic, City: "Moscow", CountryCode: "RU",
		Latitude: 55.7558, Longitude: 37.6173, HasCoords: true,
	})
	res.putCacheLocked("80.81.192.1", HopGeoInfo{
		IP: "80.81.192.1", Kind: GeoPublic, City: "Frankfurt", CountryCode: "DE",
		Latitude: 50.1109, Longitude: 8.6821, HasCoords: true,
	})
	res.mu.Unlock()

	sess := NewMTRSession(nil)
	sess.SetGeoResolver(res)
	sess.mu.Lock()
	sess.cfg = MTRConfig{Target: "80.81.192.1", Mode: MTRModeICMP, MaxHops: 2}
	sess.reachedTTL = 2
	sess.hops = []*hopInternal{{ttl: 1}, {ttl: 2}}
	sess.hops[0].recordSuccess("85.140.1.1", 4.0, false)
	sess.hops[1].recordSuccess("80.81.192.1", 32.0, true)
	sess.mu.Unlock()

	snap := sess.Snapshot()
	if !snap.Home.HasCoords || !snap.Home.IsFallback || snap.Home.City != "Moscow" {
		t.Fatalf("expected fallback Home=Moscow, got %+v", snap.Home)
	}
	if snap.Hops[1].SpeedOfLight != SoLOK || snap.Hops[1].DistanceKm < 1900 {
		t.Fatalf("expected hop 2 SoLOK from fallback Home, got %+v", snap.Hops[1])
	}
}

func TestLocalNonRFC1918SubnetAndTopologyClassification(t *testing.T) {
	// Case 1: Adapter uses non-RFC1918 local subnet 198.51.100.0/24 with gateway 198.51.100.1
	matcher := NewLocalNetworkMatcher([]InterfaceInfo{
		{
			Name:     "Ethernet",
			IPv4:     []string{"198.51.100.15/24"},
			IPv4Addr: "198.51.100.15",
			Gateways: []string{"198.51.100.1"},
		},
	})
	if !matcher.Contains("198.51.100.1") {
		t.Fatalf("expected gateway 198.51.100.1 to be recognized as local")
	}
	if !matcher.Contains("198.51.100.99") {
		t.Fatalf("expected subnet peer 198.51.100.99 to be recognized as local")
	}
	if matcher.Contains("1.1.1.1") {
		t.Fatalf("1.1.1.1 must not match local network")
	}

	// Case 2: Topology override catches 198.51.100.1 before 192.168.1.1 & 192.168.2.1
	// even if LocalNetworkMatcher is nil (e.g. second upstream router with non-RFC1918 IP).
	// Also verifies a distant public hop before a remote private VPN destination is NOT touched!
	hops := []HopStats{
		{
			TTL: 1, IP: "198.51.100.1", Recv: 5, BestMs: 0.7,
			Geo: HopGeoInfo{IP: "198.51.100.1", Kind: GeoPublic, City: "Торонто", CountryCode: "CA", Latitude: 43.65, Longitude: -79.38, HasCoords: true},
		},
		{
			TTL: 2, IP: "192.168.1.1", Recv: 5, BestMs: 1.2,
			Geo: HopGeoInfo{IP: "192.168.1.1", Kind: GeoPrivate, Source: "local"},
		},
		{
			TTL: 3, IP: "192.168.2.1", Recv: 5, BestMs: 1.8,
			Geo: HopGeoInfo{IP: "192.168.2.1", Kind: GeoPrivate, Source: "local"},
		},
		{
			TTL: 4, IP: "203.0.113.1", Recv: 5, BestMs: 35.0,
			Geo: HopGeoInfo{IP: "203.0.113.1", Kind: GeoPublic, City: "Frankfurt", CountryCode: "DE", Latitude: 50.11, Longitude: 8.68, HasCoords: true},
		},
		{
			TTL: 5, IP: "10.20.30.40", Recv: 5, BestMs: 48.0, Reached: true,
			Geo: HopGeoInfo{IP: "10.20.30.40", Kind: GeoPrivate, Source: "local"},
		},
	}

	ApplyLocalTopologyClassification(hops, nil)

	if hops[0].Geo.Kind != GeoPrivate || hops[0].Geo.HasCoords {
		t.Fatalf("hop 1 (198.51.100.1 before LAN hops) must be reclassified as GeoPrivate without coords, got %+v", hops[0].Geo)
	}
	if hops[3].Geo.Kind != GeoPublic || !hops[3].Geo.HasCoords || hops[3].Geo.City != "Frankfurt" {
		t.Fatalf("public transit hop 4 (Frankfurt) must NOT be reclassified as LAN by distant VPN target, got %+v", hops[3].Geo)
	}
}
