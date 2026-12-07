package ui

import (
	"image"
	"testing"
	"time"

	"gioui.org/f32"
	"gioui.org/io/input"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/unit"
	"gioui.org/widget"

	"hopglass/internal/netcore"
	"hopglass/internal/settings"
)

func TestWifiRadarNodesHitTestAndLayoutNoPanic(t *testing.T) {
	st := &netcore.WifiStatus{
		Available:      true,
		Connected:      true,
		CurrentSSID:    "Home_5G",
		CurrentBand:    "5 GHz",
		CurrentChannel: 36,
		CurrentFreqMHz: 5180,
		RSSI:           -48,
		SignalPct:      92,
		RxMbps:         866,
		Security:       "WPA2/WPA3",
		Channels24:     []netcore.ChannelLoad{{Channel: 1, Band: "2.4 GHz", LoadScore: 20}, {Channel: 6, Band: "2.4 GHz", LoadScore: 60}},
		Channels5:      []netcore.ChannelLoad{{Channel: 36, Band: "5 GHz", LoadScore: 15, IsCurrent: true, IsBest: true}},
		Channels6:      []netcore.ChannelLoad{{Channel: 37, Band: "6 GHz", LoadScore: 10, IsBest: true}},
		APs: []netcore.WifiAP{
			{
				SSID: "Home_5G", BSSID: "AA:BB:CC:11:22:33", Band: "5 GHz", Channel: 36, FrequencyMHz: 5180,
				ChannelWidthMHz: 80, RSSI: -48, SignalPct: 92, PhyType: "Wi-Fi 6 (ax)", Security: "WPA2/WPA3",
				WPSEnabled: true, DeviceModel: "Keenetic Giga KN-1011", HasQBSS: true, StationCount: 6, ChannelUtilPct: 18,
				DeviceClass: netcore.WifiClassRouter, Vendor: "Keenetic", IsCurrent: true,
			},
			{
				SSID: "Home_5G", BSSID: "24:0A:C4:AA:BB:CC", Band: "2.4 GHz", Channel: 6, FrequencyMHz: 2437,
				ChannelWidthMHz: 20, RSSI: -54, SignalPct: 80, PhyType: "Wi-Fi 4 (n)", Security: "Open",
				DeviceClass: netcore.WifiClassIoT, Vendor: "Espressif",
			},
			{
				SSID: "FarOffice", BSSID: "11:22:33:44:55:66", Band: "6 GHz", Channel: 37, FrequencyMHz: 6135,
				ChannelWidthMHz: 160, RSSI: -80, SignalPct: 40, PhyType: "Wi-Fi 6 (ax)", Security: "WPA3",
				DeviceClass: netcore.WifiClassRouter,
			},
		},
	}
	ble := netcore.BLEStatus{
		Available:  true,
		Running:    true,
		StatusText: "BLE активен (2.4 ГГц)",
		Devices: []netcore.BLEDevice{
			{
				Address: "66:AA:BB:CC:DD:01", Vendor: "Apple", DeviceHint: "Apple AirTag / FindMy",
				Class: netcore.BLEClassTracker, IsTracker: true, IsRandomAddr: true,
				RSSI: -60, TxPower: -59, HasTxPower: true, DistanceM: 1.1, Services: []string{"FD44"}, AdvCount: 5,
			},
			{
				Address: "50:11:22:33:44:55", Name: "MX Master 3S", Vendor: "Logitech",
				Class: netcore.BLEClassPeripheral, RSSI: -52, DistanceM: 0.6, Services: []string{"1812"}, AdvCount: 12,
			},
		},
	}

	mon := netcore.NewAirspaceMonitor()
	t0 := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	mon.Ingest(t0, &netcore.WifiStatus{Available: true, Connected: true, CurrentSSID: "Home_5G", APs: st.APs[:1]}, &netcore.BLEStatus{Available: true, Running: true, Devices: ble.Devices[1:]})
	rep := mon.Ingest(t0.Add(5*time.Second), st, &ble)

	sz := image.Pt(700, 460)
	allNodes := buildWifiRadarNodes(st.APs, ble.Devices, rep, 0, sz)
	if len(allNodes) != 5 {
		t.Fatalf("layerFilter=All expected 5 nodes (3 Wi-Fi + 2 BLE), got %d", len(allNodes))
	}
	nodes24 := buildWifiRadarNodes(st.APs, ble.Devices, rep, 1, sz)
	if len(nodes24) != 1 || nodes24[0].IsBLE {
		t.Fatalf("layerFilter=2.4 expected 1 Wi-Fi 2.4 node, got %+v", nodes24)
	}
	nodes56 := buildWifiRadarNodes(st.APs, ble.Devices, rep, 2, sz)
	if len(nodes56) != 2 {
		t.Fatalf("layerFilter=5/6 expected 2 Wi-Fi 5/6 GHz nodes, got %d", len(nodes56))
	}
	nodesBLE := buildWifiRadarNodes(st.APs, ble.Devices, rep, 3, sz)
	if len(nodesBLE) != 2 || !nodesBLE[0].IsBLE || !nodesBLE[0].HasThreat || !nodesBLE[0].IsNew {
		t.Fatalf("layerFilter=BLE expected 2 BLE nodes with threat+new AirTag, got %+v", nodesBLE)
	}

	// Hit-test hit & miss on both Wi-Fi and BLE nodes
	if hit := hitTestWifiRadarNode(allNodes, allNodes[0].ScreenPos, 18); hit != 0 {
		t.Fatalf("hitTestWifiRadarNode Wi-Fi expected 0, got %d", hit)
	}
	if hit := hitTestWifiRadarNode(allNodes, allNodes[3].ScreenPos, 18); hit != 3 {
		t.Fatalf("hitTestWifiRadarNode BLE expected 3, got %d", hit)
	}
	if miss := hitTestWifiRadarNode(allNodes, f32.Pt(-100, -100), 18); miss != -1 {
		t.Fatalf("hitTestWifiRadarNode miss expected -1, got %d", miss)
	}

	// Full headless layout of wifiTab (Spectrum 6GHz + Radar with Wi-Fi/BLE inspectors, threats & Event Log)
	a := &App{
		theme:           NewTheme(true),
		cfg:             settings.Default(),
		selectedIfIndex: -1,
	}
	wt := newWifiTab()
	wt.initialized = true
	wt.status = st
	wt.bleStatus = ble
	wt.airspace = rep

	var ops op.Ops
	router := new(input.Router)
	for _, dark := range []bool{true, false} {
		a.theme.SetDark(dark)
		for _, scale := range []float32{1.0, 1.5, 2.0} {
			for _, winSz := range []image.Point{{X: 1320, Y: 840}, {X: 1040, Y: 680}} {
				scaledSz := image.Pt(int(float32(winSz.X)*scale), int(float32(winSz.Y)*scale))
				// Exercise Spectrum 6 GHz + Radar (Wi-Fi inspector, BLE inspector, Event log, Signal Finder)
				configs := []struct {
					subIdx   int
					bandIdx  int
					sideIdx  int
					selID    string
					liveMode bool
					finderOn bool
				}{
					{0, 2, 0, "", false, false},
					{1, 0, 0, "AA:BB:CC:11:22:33", false, false},
					{1, 0, 0, "66:AA:BB:CC:DD:01", true, false},
					{1, 0, 1, "", true, false},
					{1, 0, 0, "66:AA:BB:CC:DD:01", true, true},
				}
				for _, cfg := range configs {
					wt.subIdx = cfg.subIdx
					wt.bandIdx = cfg.bandIdx
					wt.radarSideIdx = cfg.sideIdx
					wt.radar.selectedID = cfg.selID
					wt.liveRunning = cfg.liveMode
					if cfg.finderOn {
						wt.finder.Start("66:AA:BB:CC:DD:01", netcore.SignalSourceBLE, "Apple AirTag / FindMy", t0)
						for k := 1; k <= 6; k++ {
							wt.finder.Ingest(t0.Add(time.Duration(k)*time.Second), st, &ble)
						}
					} else {
						wt.finder.Stop()
					}
					ops.Reset()
					gtx := layout.Context{
						Ops:         &ops,
						Constraints: layout.Exact(scaledSz),
						Metric:      unit.Metric{PxPerDp: scale, PxPerSp: scale},
						Source:      router.Source(),
					}
					d := wt.layout(gtx, a)
					if d.Size.X <= 0 || d.Size.Y <= 0 {
						t.Fatalf("wifiTab layout zero size dark=%v scale=%.2f sz=%v cfg=%+v", dark, scale, scaledSz, cfg)
					}
				}
			}
		}
	}
	wt.stop()
}

func TestWifiTabStartFinderKeepsActiveWhenAutoStartingLive(t *testing.T) {
	wt := newWifiTab()
	defer wt.stop()

	st := &netcore.WifiStatus{
		Available: true,
		APs:       []netcore.WifiAP{{SSID: "TargetAP", BSSID: "AA:BB:CC:11:22:33", FrequencyMHz: 2437, RSSI: -55}},
	}
	ble := &netcore.BLEStatus{Available: true}

	// Regression test: startFinder when liveRunning==false must keep finder active after auto-starting live monitor
	wt.startFinder("AA:BB:CC:11:22:33", netcore.SignalSourceWiFi, "TargetAP", st, ble, nil)
	snap := wt.finder.Snapshot(time.Now())
	if !snap.Active || snap.TargetID != "AA:BB:CC:11:22:33" || snap.Samples != 1 {
		t.Fatalf("startFinder must remain active after auto-starting Live monitor, got %+v", snap)
	}
	wt.stop()
	if wt.finder.Snapshot(time.Now()).Active {
		t.Fatalf("stop() must deactivate finder cleanly")
	}
}

func TestWifiRadarInspectorFindButtonClickTriggersFinder(t *testing.T) {
	th := NewTheme(true)
	w := newWifiRadarWidget()
	w.selectedID = "A0:92:08:71:AD:7D"

	st := &netcore.WifiStatus{Available: true}
	ble := netcore.BLEStatus{
		Available: true,
		Devices: []netcore.BLEDevice{
			{
				Address: "A0:92:08:71:AD:7D", Name: "TY", Vendor: "Tuya",
				Class: netcore.BLEClassSmartHome, RSSI: -54, DistanceM: 0.6,
				Services: []string{"A201"}, AdvCount: 105,
			},
		},
	}
	rep := netcore.AirspaceReport{}
	sz := image.Pt(720, 480)
	var ops op.Ops
	router := new(input.Router)

	frame := func() {
		ops.Reset()
		gtx := layout.Context{
			Ops:         &ops,
			Constraints: layout.Exact(sz),
			Metric:      unit.Metric{PxPerDp: 1, PxPerSp: 1},
			Source:      router.Source(),
		}
		w.layout(gtx, th, st, ble, rep, false)
		router.Frame(&ops)
	}

	// Frame 1: lays out inspector card and populates w.inspectorRect
	frame()
	if w.inspectorRect.Empty() {
		t.Fatalf("expected non-empty inspectorRect for selected BLE device")
	}

	// Click directly on the "Найти (Пеленгатор)" button at the bottom of the inspector card
	btnPos := f32.Pt(
		float32(w.inspectorRect.Min.X+w.inspectorRect.Dx()/2),
		float32(w.inspectorRect.Max.Y-22),
	)
	router.Queue(pointer.Event{
		Kind:     pointer.Press,
		Source:   pointer.Mouse,
		Buttons:  pointer.ButtonPrimary,
		Position: btnPos,
	})
	frame()
	if w.selectedID != "A0:92:08:71:AD:7D" {
		t.Fatalf("Press inside inspector button must NOT dismiss selectedID, got %q", w.selectedID)
	}

	router.Queue(pointer.Event{
		Kind:     pointer.Release,
		Source:   pointer.Mouse,
		Position: btnPos,
	})
	frame()
	if w.pendingFinder == nil || w.pendingFinder.ID != "A0:92:08:71:AD:7D" || w.pendingFinder.Source != netcore.SignalSourceBLE {
		t.Fatalf("Release on inspector Find button must emit pendingFinder for TY BLE device, got %+v", w.pendingFinder)
	}
}

func TestHiDPISegmentedControlAndChartsHeight(t *testing.T) {
	th := NewTheme(true)
	var ops op.Ops
	router := new(input.Router)

	// Measure SmallSegmentedControl at 100%, 150%, 200% DPI: confirms height exceeds old 36px bug on HiDPI
	var prevH int
	for _, scale := range []float32{1.0, 1.5, 2.0} {
		ops.Reset()
		var clicks [3]widget.Clickable
		sel := 0
		gtx := layout.Context{
			Ops:         &ops,
			Constraints: layout.Constraints{Max: image.Pt(int(600*scale), int(200*scale))},
			Metric:      unit.Metric{PxPerDp: scale, PxPerSp: scale},
			Source:      router.Source(),
		}
		d, _ := SmallSegmentedControl(gtx, th, []string{"Все", "2.4 GHz", "5 GHz"}, clicks[:], &sel)
		if d.Size.Y <= prevH {
			t.Fatalf("scale=%.2f: SmallSegmentedControl height %d did not grow over previous %d", scale, d.Size.Y, prevH)
		}
		if scale >= 1.5 && d.Size.Y <= 36 {
			t.Fatalf("scale=%.2f: expected natural height > 36px (proving 36px raw cap clipped text), got %d", scale, d.Size.Y)
		}
		prevH = d.Size.Y

		// Exercise charts at each HiDPI scale
		cgtx := layout.Context{
			Ops:         &ops,
			Constraints: layout.Constraints{Max: image.Pt(int(800*scale), int(300*scale))},
			Metric:      unit.Metric{PxPerDp: scale, PxPerSp: scale},
			Source:      router.Source(),
		}
		if cd := DrawThroughputChart(cgtx, th, []float64{10, 25, 40}, []float64{5, 12, 18}, unit.Dp(180)); cd.Size.Y != cgtx.Dp(unit.Dp(180)) {
			t.Fatalf("scale=%.2f: DrawThroughputChart height=%d want=%d", scale, cd.Size.Y, cgtx.Dp(unit.Dp(180)))
		}
		if cd := DrawChannelChart(cgtx, th, []netcore.ChannelLoad{{Channel: 1, LoadScore: 40}, {Channel: 161, LoadScore: 15, IsBest: true}}, unit.Dp(150)); cd.Size.Y != cgtx.Dp(unit.Dp(150)) {
			t.Fatalf("scale=%.2f: DrawChannelChart height=%d want=%d", scale, cd.Size.Y, cgtx.Dp(unit.Dp(150)))
		}
		if cd := DrawMultiPingChart(cgtx, th, []netcore.PingTargetStats{{Host: "1.1.1.1", History: []float64{12, 14, 13}}}, unit.Dp(180)); cd.Size.Y != cgtx.Dp(unit.Dp(180)) {
			t.Fatalf("scale=%.2f: DrawMultiPingChart height=%d want=%d", scale, cd.Size.Y, cgtx.Dp(unit.Dp(180)))
		}
		if cd := DrawMTRTimeline(cgtx, th, []float64{10, 25, -1, 12}, 22, unit.Dp(60)); cd.Size.Y != cgtx.Dp(unit.Dp(60)) {
			t.Fatalf("scale=%.2f: DrawMTRTimeline height=%d want=%d", scale, cd.Size.Y, cgtx.Dp(unit.Dp(60)))
		}
	}
}

func TestWifiTabLocationBlockedBannerVsFullCardNoPanic(t *testing.T) {
	a := &App{
		theme:           NewTheme(true),
		cfg:             settings.Default(),
		selectedIfIndex: -1,
	}
	wt := newWifiTab()
	defer wt.stop()

	var ops op.Ops
	router := new(input.Router)
	sz := image.Pt(1100, 720)

	// Case 1: LocationBlocked with 0 APs & disconnected -> renders full blocking card without panic
	wt.mu.Lock()
	wt.status = &netcore.WifiStatus{
		Available:       true,
		LocationBlocked: true,
		Error:           "Location blocked",
	}
	wt.mu.Unlock()

	ops.Reset()
	gtx := layout.Context{
		Ops:         &ops,
		Constraints: layout.Exact(sz),
		Metric:      unit.Metric{PxPerDp: 1, PxPerSp: 1},
		Source:      router.Source(),
	}
	if d := wt.layout(gtx, a); d.Size.X <= 0 || d.Size.Y <= 0 {
		t.Fatalf("full LocationBlocked card dims = %v, want non-zero", d.Size)
	}

	// Case 2: LocationBlocked with redacted APs (macOS before Location toggle) -> renders top banner + analyzer tabs
	wt.mu.Lock()
	wt.status = &netcore.WifiStatus{
		Available:       true,
		Connected:       true,
		LocationBlocked: true,
		RSSI:            -52,
		CurrentChannel:  36,
		CurrentBand:     "5 GHz",
		APs: []netcore.WifiAP{
			{SSID: "<Скрытая сеть>", BSSID: "CH36-1", Channel: 36, Band: "5 GHz", RSSI: -52, SignalPct: 90, ChannelWidthMHz: 80},
		},
		Error: "SSID/BSSID redacted",
	}
	wt.mu.Unlock()

	for _, sub := range []int{0, 1, 2} {
		wt.subIdx = sub
		ops.Reset()
		gtx = layout.Context{
			Ops:         &ops,
			Constraints: layout.Exact(sz),
			Metric:      unit.Metric{PxPerDp: 1, PxPerSp: 1},
			Source:      router.Source(),
		}
		if d := wt.layout(gtx, a); d.Size != sz {
			t.Fatalf("subIdx=%d LocationBlocked banner layout dims = %v, want %v", sub, d.Size, sz)
		}
	}
}
