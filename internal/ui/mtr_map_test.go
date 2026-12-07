package ui

import (
	"image"
	"math"
	"strings"
	"testing"

	"gioui.org/f32"
	"gioui.org/io/input"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/unit"

	"hopglass/internal/i18n"
	"hopglass/internal/netcore"
	"hopglass/internal/settings"
)

func TestWorldMapBinaryIntegrityAndErrorHandling(t *testing.T) {
	geom := loadWorldMapGeometry()
	if geom.Err != nil {
		t.Fatalf("embedded world map failed to load: %v", geom.Err)
	}
	if len(geom.Land) < 100 {
		t.Fatalf("expected >=100 Natural Earth 110m land polygons, got %d", len(geom.Land))
	}
	if len(geom.Borders) < 200 {
		t.Fatalf("expected >=200 Natural Earth 110m border lines, got %d", len(geom.Borders))
	}

	// Verify all four geographic quadrants are covered (Americas, Eurasia, Africa, Australia)
	var hasNW, hasNE, hasSW, hasSE bool
	for _, poly := range geom.Land {
		for _, pt := range poly.Points {
			if pt.X < 0 || pt.X > 1 || pt.Y < 0 || pt.Y > 1 {
				t.Fatalf("vertex out of normalized Mercator bounds: %+v", pt)
			}
			if pt.X < 0.5 && pt.Y < 0.5 {
				hasNW = true
			} else if pt.X >= 0.5 && pt.Y < 0.5 {
				hasNE = true
			} else if pt.X < 0.5 && pt.Y >= 0.5 {
				hasSW = true
			} else {
				hasSE = true
			}
		}
	}
	if !hasNW || !hasNE || !hasSW || !hasSE {
		t.Fatalf("world map missing hemisphere coverage: NW=%v NE=%v SW=%v SE=%v", hasNW, hasNE, hasSW, hasSE)
	}

	// Verify corrupted / wrong-magic binaries fail loudly instead of silently returning empty map
	if _, err := decodeWorldBinary([]byte("BAD!"), "HGWM", 3); err == nil {
		t.Fatalf("expected error for truncated/bad magic binary")
	}
	if _, err := decodeWorldBinary([]byte("XXXX\x01\x00\x00"), "HGWM", 3); err == nil {
		t.Fatalf("expected error for wrong magic")
	}
}

func TestMercatorProjectionAndCameraZoomAnchor(t *testing.T) {
	pts := [][2]float64{
		{55.7558, 37.6173},  // Moscow
		{50.1109, 8.6821},   // Frankfurt
		{37.7749, -122.419}, // San Francisco
		{-33.8688, 151.209}, // Sydney
		{0, 0},
	}
	for _, tc := range pts {
		nx, ny := ProjectMercator(tc[0], tc[1])
		lat, lon := UnprojectMercator(float64(nx), float64(ny))
		if math.Abs(lat-tc[0]) > 0.01 || math.Abs(lon-tc[1]) > 0.01 {
			t.Fatalf("Mercator round-trip mismatch for (%.4f, %.4f): got (%.4f, %.4f)", tc[0], tc[1], lat, lon)
		}
	}

	// Zoom around a cursor anchor must keep the same world point under that screen pixel
	size := image.Pt(1000, 400)
	cam := mapCamera{CenterX: 0.55, CenterY: 0.35, Zoom: 2.0}
	anchor := f32.Pt(680, 140)
	wxBefore, wyBefore := cam.screenToWorld(anchor, size)
	cam.zoomAt(1.5, anchor, size)
	wxAfter, wyAfter := cam.screenToWorld(anchor, size)
	if math.Abs(float64(wxAfter-wxBefore)) > 1e-4 || math.Abs(float64(wyAfter-wyBefore)) > 1e-4 {
		t.Fatalf("zoomAt shifted anchor world coords: before=(%.5f,%.5f) after=(%.5f,%.5f)", wxBefore, wyBefore, wxAfter, wyAfter)
	}
}

func sampleVisualMTRSnapshot() netcore.MTRSnapshot {
	return netcore.MTRSnapshot{
		Running:    true,
		Target:     "1.1.1.1",
		ResolvedIP: "1.1.1.1",
		Mode:       "ICMP",
		Rounds:     12,
		Home: netcore.HomeLocation{
			IP: "85.140.10.20", City: "Москва", Country: "Россия", CountryCode: "RU",
			Latitude: 55.7558, Longitude: 37.6173, HasCoords: true, ASN: "AS12389", ISP: "Rostelecom",
		},
		Hops: []netcore.HopStats{
			{
				TTL: 1, IP: "192.168.1.1", Sent: 12, Recv: 12, BestMs: 0.5, AvgMs: 0.7, LastMs: 0.6,
				History: []float64{0.5, 0.7, 0.6},
				Geo:     netcore.HopGeoInfo{IP: "192.168.1.1", Kind: netcore.GeoPrivate},
			},
			{
				TTL: 2, IP: "80.81.192.1", Hostname: "decix1.fra.net", Sent: 12, Recv: 12,
				BestMs: 34.0, AvgMs: 36.2, WorstMs: 41.0, LastMs: 35.1, JitterMs: 1.8,
				History:      []float64{34, 36, 35.1},
				Geo:          netcore.HopGeoInfo{IP: "80.81.192.1", Kind: netcore.GeoPublic, City: "Frankfurt", CountryCode: "DE", Latitude: 50.1109, Longitude: 8.6821, HasCoords: true, ASN: "AS6695", ISP: "DE-CIX"},
				DistanceKm:   2022,
				FiberMinMs:   20.2,
				VacuumMinMs:  13.5,
				SpeedOfLight: netcore.SoLOK,
			},
			{
				TTL: 3, IP: "80.81.192.55", Hostname: "core2.fra.net", Sent: 12, Recv: 11, LossPct: 8.3,
				BestMs: 35.0, AvgMs: 38.0, WorstMs: 49.0, LastMs: 37.5, JitterMs: 2.5,
				History:      []float64{35, -1, 37.5},
				Geo:          netcore.HopGeoInfo{IP: "80.81.192.55", Kind: netcore.GeoPublic, City: "Frankfurt", CountryCode: "DE", Latitude: 50.1200, Longitude: 8.6900, HasCoords: true, ASN: "AS6695", ISP: "DE-CIX"},
				DistanceKm:   2021,
				FiberMinMs:   20.2,
				VacuumMinMs:  13.5,
				SpeedOfLight: netcore.SoLOK,
			},
			{
				TTL: 4, IP: "1.1.1.1", Hostname: "one.one.one.one", Sent: 12, Recv: 12,
				BestMs: 12.0, AvgMs: 14.0, WorstMs: 18.0, LastMs: 13.0, JitterMs: 1.1,
				Reached:      true,
				History:      []float64{12, 14, 13},
				Geo:          netcore.HopGeoInfo{IP: "1.1.1.1", Kind: netcore.GeoPublic, City: "Ashburn", CountryCode: "US", Latitude: 39.0438, Longitude: -77.4874, HasCoords: true, ASN: "AS13335", ISP: "Cloudflare"},
				DistanceKm:   7820,
				FiberMinMs:   78.2,
				VacuumMinMs:  52.1,
				SpeedOfLight: netcore.SoLImpossible,
			},
		},
	}
}

func TestBuildMapRouteClusteringLongJumpAndHitTest(t *testing.T) {
	snap := sampleVisualMTRSnapshot()
	route := buildMapRoute(snap, false)

	// Nodes: Home (Moscow) + Hop 2 (Frankfurt) + Hop 3 (Frankfurt) + Hop 4 (Ashburn) = 4 nodes
	if len(route.Nodes) != 4 {
		t.Fatalf("expected 4 geolocated nodes, got %d", len(route.Nodes))
	}
	// Clusters: Moscow (Home), Frankfurt (#2-3 merged!), Ashburn (#4) = 3 clusters
	if len(route.Clusters) != 3 {
		t.Fatalf("expected 3 clusters (Frankfurt #2-3 merged), got %d", len(route.Clusters))
	}
	if len(route.Clusters[1].Hops) != 2 || route.Clusters[1].Label != "#2-3 Frankfurt, DE" {
		t.Fatalf("expected merged Frankfurt cluster '#2-3 Frankfurt, DE', got %+v", route.Clusters[1])
	}
	if route.LongJumpArcIdx < 0 {
		t.Fatalf("expected transoceanic >4500km jump between Frankfurt and Ashburn")
	}
	if route.SoLAnomalies != 1 {
		t.Fatalf("expected 1 speed-of-light anomaly, got %d", route.SoLAnomalies)
	}

	// Local focus camera must zoom closer than full-route camera
	size := image.Pt(1000, 400)
	camFull := fitCameraToRoute(route, size, false)
	routeLocal := buildMapRoute(snap, true)
	camLocal := fitCameraToRoute(routeLocal, size, true)
	if camLocal.Zoom <= camFull.Zoom {
		t.Fatalf("localFocus zoom (%.2f) should be closer than full route zoom (%.2f)", camLocal.Zoom, camFull.Zoom)
	}

	// Hit-testing & multi-hop cluster selection cycling
	w := newMTRMapWidget()
	for i := range route.Clusters {
		route.Clusters[i].ScreenPos = camFull.worldToScreen(route.Clusters[i].NX, route.Clusters[i].NY, size)
	}
	fraPos := route.Clusters[1].ScreenPos
	hit := hitTestCluster(route.Clusters, f32.Pt(fraPos.X+4, fraPos.Y-3), 16)
	if hit != 1 {
		t.Fatalf("hitTestCluster expected cluster 1, got %d", hit)
	}
	w.selectCluster(route.Clusters[1])
	if w.selectedTTL != 2 {
		t.Fatalf("first click on #2-3 cluster should select TTL 2, got %d", w.selectedTTL)
	}
	w.selectCluster(route.Clusters[1])
	if w.selectedTTL != 3 {
		t.Fatalf("second click on #2-3 cluster should cycle to TTL 3, got %d", w.selectedTTL)
	}
	// Miss outside radius must return -1
	if miss := hitTestCluster(route.Clusters, f32.Pt(-500, -500), 16); miss != -1 {
		t.Fatalf("hitTestCluster outside map expected -1, got %d", miss)
	}
}

func TestBuildMapRouteEdgeCasesAndPrivacyMasking(t *testing.T) {
	// Empty route -> default camera, zero nodes/clusters
	emptyRoute := buildMapRoute(netcore.MTRSnapshot{}, false)
	if len(emptyRoute.Nodes) != 0 || len(emptyRoute.Clusters) != 0 || emptyRoute.LongJumpArcIdx != -1 {
		t.Fatalf("empty snapshot produced unexpected route: %+v", emptyRoute)
	}
	defCam := fitCameraToRoute(emptyRoute, image.Pt(1000, 400), false)
	if defCam != defaultMapCamera() {
		t.Fatalf("empty route camera = %+v, want default %+v", defCam, defaultMapCamera())
	}

	// Single-node route (Home only) -> valid clamped camera, 1 cluster, 0 arcs
	singleSnap := netcore.MTRSnapshot{
		Home: netcore.HomeLocation{
			IP: "85.140.10.20", City: "Москва", CountryCode: "RU",
			Latitude: 55.7558, Longitude: 37.6173, HasCoords: true, ASN: "AS12389", ISP: "Rostelecom",
		},
	}
	singleRoute := buildMapRoute(singleSnap, false)
	if len(singleRoute.Nodes) != 1 || len(singleRoute.Clusters) != 1 || len(singleRoute.Arcs) != 0 {
		t.Fatalf("single-node route mismatch: %+v", singleRoute)
	}
	singleCam := fitCameraToRoute(singleRoute, image.Pt(1000, 400), false)
	if singleCam.Zoom < mapMinZoom || singleCam.Zoom > mapMaxZoom {
		t.Fatalf("single-node camera zoom out of bounds: %+v", singleCam)
	}

	// Privacy mode MUST mask Home city even when merged into a cluster with Hop #1 in the same city!
	origLang := i18n.Mode()
	t.Cleanup(func() { i18n.SetMode(origLang) })

	mergedCluster := mapCluster{
		IsHome: true,
		Home:   singleSnap.Home,
		Hops: []netcore.HopStats{
			{TTL: 1, IP: "85.140.10.1", Geo: netcore.HopGeoInfo{City: "Москва", CountryCode: "RU"}},
		},
		Label: "Дом/#1 Москва, RU",
	}
	i18n.SetMode(i18n.ModeRU)
	privLblRU := formatDisplayClusterLabel(mergedCluster, true)
	if strings.Contains(privLblRU, "Москва") || strings.Contains(privLblRU, "RU") {
		t.Fatalf("privacy mode leaked Home city in merged cluster label (RU): %q", privLblRU)
	}
	if privLblRU != "Дом/#1 (скрыто)" {
		t.Fatalf("unexpected masked merged cluster label (RU): %q", privLblRU)
	}
	i18n.SetMode(i18n.ModeEN)
	privLblEN := formatDisplayClusterLabel(mergedCluster, true)
	if strings.Contains(privLblEN, "Москва") || strings.Contains(privLblEN, "RU") {
		t.Fatalf("privacy mode leaked Home city in merged cluster label (EN): %q", privLblEN)
	}
	if privLblEN != "Home/#1 (hidden)" {
		t.Fatalf("unexpected masked merged cluster label (EN): %q", privLblEN)
	}

	// Privacy mode in Home inspector MUST hide IP, city, ASN/ISP, and exact coordinates!
	snap := sampleVisualMTRSnapshot()
	homeInsp := buildInspectorFields(0, snap, true)
	combined := homeInsp.IPLine + " " + homeInsp.LocLine + " " + homeInsp.ASNLine + " " + homeInsp.StatsLine
	for _, secret := range []string{"85.140", "Москва", "AS12389", "Rostelecom", "55.76", "37.62"} {
		if strings.Contains(combined, secret) {
			t.Fatalf("privacy mode leaked %q in Home inspector: %q", secret, combined)
		}
	}
	// Hop #4 (distant public hop) remains visible in privacy mode
	hop4Insp := buildInspectorFields(4, snap, true)
	if !strings.Contains(hop4Insp.IPLine, "1.1.1.1") || !strings.Contains(hop4Insp.LocLine, "Ashburn") {
		t.Fatalf("distant hop 4 should remain visible in privacy mode: %+v", hop4Insp)
	}
}

func TestMapRasterCacheReusesBufferAndDrawsLand(t *testing.T) {
	var cache mapRasterCache
	sz := image.Pt(640, 320)
	cam := defaultMapCamera()
	mc := getMapThemeColors(DarkPalette())

	_ = cache.getImageOp(sz, cam, true, 12, mc)
	if !cache.valid || len(cache.pix) != sz.X*sz.Y*4 {
		t.Fatalf("cache did not allocate exact RGBA buffer: valid=%v len=%d", cache.valid, len(cache.pix))
	}
	firstPtr := &cache.pix[0]

	// Verify both Ocean and LandFill pixels were actually rasterized into the bitmap
	var oceanCount, landCount int
	for i := 0; i < len(cache.pix); i += 4 {
		r, g, b := cache.pix[i], cache.pix[i+1], cache.pix[i+2]
		if r == mc.Ocean.R && g == mc.Ocean.G && b == mc.Ocean.B {
			oceanCount++
		} else if r == mc.LandFill.R && g == mc.LandFill.G && b == mc.LandFill.B {
			landCount++
		}
	}
	if oceanCount < 1000 || landCount < 1000 {
		t.Fatalf("expected substantial ocean (%d) and land (%d) pixels in rasterized world map", oceanCount, landCount)
	}

	// Panning the camera must reuse the exact same backing pixel slice (zero heap churn!)
	cam.CenterX += 0.05
	_ = cache.getImageOp(sz, cam, true, 12, mc)
	if &cache.pix[0] != firstPtr {
		t.Fatalf("mapRasterCache reallocated pixel buffer on same-size pan")
	}
}

func TestVisualMTRMapAllModesDarkLightNoPanic(t *testing.T) {
	cfg := settings.Default()
	a := &App{
		theme:           NewTheme(true),
		cfg:             cfg,
		selectedIfIndex: -1,
	}
	a.mtr = newMTRTab(nil, "1.1.1.1")
	snap := sampleVisualMTRSnapshot()

	var ops op.Ops
	router := new(input.Router)
	sizes := []image.Point{{X: 1320, Y: 840}, {X: 1040, Y: 680}}

	for _, dark := range []bool{true, false} {
		a.theme.SetDark(dark)
		for _, sz := range sizes {
			for _, mode := range []int{mtrViewSplit, mtrViewMap, mtrViewTable} {
				for _, privacy := range []bool{false, true} {
					a.mtr.viewMode = mode
					a.mtr.privacyMode.Value = privacy
					a.mtr.mapView.localFocus = mode == mtrViewMap && privacy
					a.mtr.mapView.selectedTTL = 4

					ops.Reset()
					gtx := layout.Context{
						Ops:         &ops,
						Constraints: layout.Exact(sz),
						Metric:      unit.Metric{PxPerDp: 1, PxPerSp: 1},
						Source:      router.Source(),
					}
					d := a.mtr.mapView.layout(gtx, a.theme, snap, privacy)
					if d.Size != sz {
						t.Fatalf("map layout mismatch dark=%v size=%v mode=%d: got %v", dark, sz, mode, d.Size)
					}

					// Exercise full tab layout with populated multi-hop snapshot (exercises layoutHopRow, Location/ASN, privacy, selection!)
					ops.Reset()
					gtx.Ops = &ops
					dTabPop := a.mtr.layoutWithSnapshot(gtx, a, snap)
					if dTabPop.Size.X <= 0 || dTabPop.Size.Y <= 0 {
						t.Fatalf("mtrTab populated layout returned zero size for mode=%d dark=%v", mode, dark)
					}

					// Also exercise full tab layout with empty session
					ops.Reset()
					gtx.Ops = &ops
					dTab := a.mtr.layout(gtx, a)
					if dTab.Size.X <= 0 || dTab.Size.Y <= 0 {
						t.Fatalf("mtrTab layout returned zero size for mode=%d dark=%v", mode, dark)
					}
				}
			}
		}
	}
}
