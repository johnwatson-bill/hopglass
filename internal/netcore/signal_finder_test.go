package netcore

import (
	"math"
	"strings"
	"testing"
	"time"

	"hopglass/internal/i18n"
)

func TestSignalFinderHotnessAndZoneBoundaries(t *testing.T) {
	if got := rssiToHotnessPct(-95); got != 0 {
		t.Fatalf("-95 dBm got %d%%, want 0%%", got)
	}
	if got := rssiToHotnessPct(-110); got != 0 {
		t.Fatalf("-110 dBm got %d%%, want 0%%", got)
	}
	if got := rssiToHotnessPct(-65); got != 50 {
		t.Fatalf("-65 dBm got %d%%, want 50%%", got)
	}
	if got := rssiToHotnessPct(-35); got != 100 {
		t.Fatalf("-35 dBm got %d%%, want 100%%", got)
	}
	if got := rssiToHotnessPct(-20); got != 100 {
		t.Fatalf("-20 dBm got %d%%, want 100%%", got)
	}

	origLang := i18n.Mode()
	t.Cleanup(func() { i18n.SetMode(origLang) })

	// Verify all ZoneHint branches and exact distance/RSSI thresholds (RU and EN)
	if h := finderZoneHint("Bluetooth выключен", false, 3, -50, 1.0); h != "Bluetooth выключен" {
		t.Fatalf("sourceError hint got %q", h)
	}

	i18n.SetMode(i18n.ModeRU)
	if h := finderZoneHint("", false, 3, -50, 1.0); !strings.Contains(h, "Сигнал пропал") {
		t.Fatalf("[RU] lost hint got %q", h)
	}
	if h := finderZoneHint("", false, 0, 0, 0); !strings.Contains(h, "Ожидание радиопакетов") {
		t.Fatalf("[RU] calibrating hint got %q", h)
	}
	if h := finderZoneHint("", true, 1, -48, 5.0); !strings.Contains(h, "ОЧЕНЬ БЛИЗКО") {
		t.Fatalf("[RU] -48 dBm hint got %q", h)
	}
	if h := finderZoneHint("", true, 1, -70, 1.2); !strings.Contains(h, "ОЧЕНЬ БЛИЗКО") {
		t.Fatalf("[RU] 1.2m boundary hint got %q", h)
	}
	if h := finderZoneHint("", true, 1, -62, 5.0); !strings.Contains(h, "Рядом") {
		t.Fatalf("[RU] -62 dBm hint got %q", h)
	}
	if h := finderZoneHint("", true, 1, -76, 12.0); !strings.Contains(h, "Средний сигнал") {
		t.Fatalf("[RU] -76 dBm hint got %q", h)
	}
	if h := finderZoneHint("", true, 1, -85, 18.0); !strings.Contains(h, "Слабый сигнал") {
		t.Fatalf("[RU] -85 dBm hint got %q", h)
	}

	i18n.SetMode(i18n.ModeEN)
	if h := finderZoneHint("", false, 3, -50, 1.0); !strings.Contains(h, "Signal lost") {
		t.Fatalf("[EN] lost hint got %q", h)
	}
	if h := finderZoneHint("", false, 0, 0, 0); !strings.Contains(h, "Waiting for radio packets") {
		t.Fatalf("[EN] calibrating hint got %q", h)
	}
	if h := finderZoneHint("", true, 1, -48, 5.0); !strings.Contains(h, "VERY CLOSE") {
		t.Fatalf("[EN] -48 dBm hint got %q", h)
	}
	if h := finderZoneHint("", true, 1, -70, 1.2); !strings.Contains(h, "VERY CLOSE") {
		t.Fatalf("[EN] 1.2m boundary hint got %q", h)
	}
	if h := finderZoneHint("", true, 1, -62, 5.0); !strings.Contains(h, "Nearby") {
		t.Fatalf("[EN] -62 dBm hint got %q", h)
	}
	if h := finderZoneHint("", true, 1, -76, 12.0); !strings.Contains(h, "Medium signal") {
		t.Fatalf("[EN] -76 dBm hint got %q", h)
	}
	if h := finderZoneHint("", true, 1, -85, 18.0); !strings.Contains(h, "Weak signal") {
		t.Fatalf("[EN] -85 dBm hint got %q", h)
	}
}

func TestSignalFinderTrendExactThresholdsAndEMA(t *testing.T) {
	// 5 samples (< 6) => TrendCalibrating
	if tr, _ := computeSignalTrend(true, 5, []int{-70, -70, -70, -60, -60}); tr != TrendCalibrating {
		t.Fatalf("5 samples expected TrendCalibrating, got %q", tr)
	}
	// Exact +2.0 dB => TrendWarming; +1.67 dB (< 2.0) => TrendSteady
	if tr, d := computeSignalTrend(true, 6, []int{-70, -70, -70, -68, -68, -68}); tr != TrendWarming || math.Abs(d-2.0) > 0.001 {
		t.Fatalf("+2.0 dB expected TrendWarming, got %q (%.3f)", tr, d)
	}
	if tr, d := computeSignalTrend(true, 6, []int{-70, -70, -70, -69, -68, -68}); tr != TrendSteady || d >= 2.0 {
		t.Fatalf("+1.67 dB expected TrendSteady, got %q (%.3f)", tr, d)
	}
	// Exact -2.0 dB => TrendCooling; -1.67 dB (> -2.0) => TrendSteady
	if tr, d := computeSignalTrend(true, 6, []int{-70, -70, -70, -72, -72, -72}); tr != TrendCooling || math.Abs(d+2.0) > 0.001 {
		t.Fatalf("-2.0 dB expected TrendCooling, got %q (%.3f)", tr, d)
	}
	if tr, d := computeSignalTrend(true, 6, []int{-70, -70, -70, -71, -72, -72}); tr != TrendSteady || d <= -2.0 {
		t.Fatalf("-1.67 dB expected TrendSteady, got %q (%.3f)", tr, d)
	}

	// Verify exact EMA SmoothRSSI calculation: sample1=-80 -> -80; sample2=-60 -> 0.45*(-60)+0.55*(-80) = -71.0
	f := NewSignalFinder()
	t0 := time.Date(2026, 12, 7, 15, 0, 0, 0, time.UTC)
	f.Start("66:AA:BB:CC:DD:01", SignalSourceBLE, "Tag", t0)
	s1 := f.Ingest(t0.Add(1*time.Second), nil, &BLEStatus{Available: true, Devices: []BLEDevice{{Address: "66:AA:BB:CC:DD:01", RSSI: -80, DistanceM: 7.0}}})
	if math.Abs(s1.SmoothRSSI-(-80.0)) > 0.001 {
		t.Fatalf("sample 1 SmoothRSSI got %.3f, want -80.0", s1.SmoothRSSI)
	}
	s2 := f.Ingest(t0.Add(2*time.Second), nil, &BLEStatus{Available: true, Devices: []BLEDevice{{Address: "66:AA:BB:CC:DD:01", RSSI: -60, DistanceM: 1.1}}})
	if math.Abs(s2.SmoothRSSI-(-71.0)) > 0.001 {
		t.Fatalf("sample 2 EMA SmoothRSSI got %.3f, want -71.0", s2.SmoothRSSI)
	}
}

func TestSignalFinderWarmingCoolingSteadyLossAndAdapterError(t *testing.T) {
	f := NewSignalFinder()
	t0 := time.Date(2026, 12, 7, 15, 0, 0, 0, time.UTC)

	idle := f.Snapshot(t0)
	if idle.Active || idle.Samples != 0 {
		t.Fatalf("expected inactive idle snapshot, got %+v", idle)
	}

	f.Start("66:AA:BB:CC:DD:01", SignalSourceBLE, "Apple AirTag / FindMy", t0)

	feedBLE := func(sec int, rssi int, dist float64) SignalFinderSnapshot {
		return f.Ingest(t0.Add(time.Duration(sec)*time.Second), nil, &BLEStatus{
			Available: true,
			Running:   true,
			Devices:   []BLEDevice{{Address: "66:AA:BB:CC:DD:01", RSSI: rssi, DistanceM: dist}},
		})
	}

	// Invalid RSSI (0 and -116) must be ignored, while valid boundaries (-115 and -1) are accepted
	inv0 := feedBLE(0, 0, 0)
	inv116 := feedBLE(0, -116, 0)
	if inv0.Samples != 0 || inv116.Samples != 0 {
		t.Fatalf("invalid RSSI 0/-116 must be ignored, got samples=%d/%d", inv0.Samples, inv116.Samples)
	}

	s1 := feedBLE(1, -80, 7.5)
	if !s1.Active || !s1.Present || s1.Trend != TrendCalibrating || s1.BestRSSI != -80 {
		t.Fatalf("sample 1: got %+v", s1)
	}
	feedBLE(2, -80, 7.5)
	feedBLE(3, -80, 7.5)

	feedBLE(4, -72, 3.5)
	feedBLE(5, -66, 1.9)
	warm := feedBLE(6, -60, 1.1)
	if warm.Trend != TrendWarming || warm.TrendDeltaDB < 2.0 {
		t.Fatalf("approaching expected TrendWarming (delta>=2), got trend=%q delta=%.2f", warm.Trend, warm.TrendDeltaDB)
	}
	if warm.BestRSSI != -60 || math.Abs(warm.BestDistM-1.1) > 0.01 {
		t.Fatalf("expected BestRSSI=-60 BestDistM=1.1, got %d / %.2f", warm.BestRSSI, warm.BestDistM)
	}

	for s := 7; s <= 12; s++ {
		feedBLE(s, -60, 1.1)
	}
	steady := f.Snapshot(t0.Add(12 * time.Second))
	if steady.Trend != TrendSteady || math.Abs(steady.TrendDeltaDB) >= 2.0 {
		t.Fatalf("steady expected TrendSteady, got trend=%q delta=%.2f", steady.Trend, steady.TrendDeltaDB)
	}

	feedBLE(13, -72, 3.5)
	feedBLE(14, -76, 5.1)
	cool := feedBLE(15, -78, 6.2)
	if cool.Trend != TrendCooling || cool.TrendDeltaDB > -2.0 {
		t.Fatalf("walking away expected TrendCooling (delta<=-2), got trend=%q delta=%.2f", cool.Trend, cool.TrendDeltaDB)
	}
	if cool.BestRSSI != -60 || cool.WorstRSSI != -80 {
		t.Fatalf("expected Best=-60 Worst=-80, got Best=%d Worst=%d", cool.BestRSSI, cool.WorstRSSI)
	}

	// Signal loss boundary: missing at +5s still Present=true; at +5s+1ns => Present=false, TrendLost
	emptyBLE := &BLEStatus{Available: true, Running: true, Devices: nil}
	atGrace := f.Ingest(t0.Add(20*time.Second), nil, emptyBLE)
	if !atGrace.Present || atGrace.Trend == TrendLost {
		t.Fatalf("at exact 5s grace expected Present=true, got present=%v trend=%q", atGrace.Present, atGrace.Trend)
	}
	afterGrace := f.Ingest(t0.Add(20*time.Second+time.Nanosecond), nil, emptyBLE)
	if afterGrace.Present || afterGrace.Trend != TrendLost || afterGrace.LostSec != 5 {
		t.Fatalf("after 5s+1ns expected Present=false TrendLost LostSec=5, got present=%v trend=%q lost=%d",
			afterGrace.Present, afterGrace.Trend, afterGrace.LostSec)
	}

	// Adapter error (!Available) must surface honestly as SourceError and clear on recovery
	errSnap := f.Ingest(t0.Add(22*time.Second), nil, &BLEStatus{Available: false, Error: "Bluetooth выключен"})
	if errSnap.SourceError != "Bluetooth выключен" || errSnap.Present || errSnap.ZoneHint != "Bluetooth выключен" {
		t.Fatalf("adapter error must surface as SourceError, got %+v", errSnap)
	}
	recSnap := feedBLE(23, -58, 0.9)
	if recSnap.SourceError != "" || !recSnap.Present {
		t.Fatalf("adapter recovery must clear SourceError, got %+v", recSnap)
	}
}

func TestSignalFinderWifiHistoryCapAndRestart(t *testing.T) {
	f := NewSignalFinder()
	t0 := time.Date(2026, 12, 7, 15, 0, 0, 0, time.UTC)

	f.Start("aa:bb:cc:11:22:33", SignalSourceWiFi, "SuspiciousAP", t0)
	// Nil Wi-Fi snapshot does not panic or set error
	if nSnap := f.Ingest(t0, nil, nil); nSnap.SourceError != "" || nSnap.Samples != 0 {
		t.Fatalf("nil snapshot expected clean state, got %+v", nSnap)
	}
	for i := 1; i <= 55; i++ {
		f.Ingest(t0.Add(time.Duration(i)*time.Second), &WifiStatus{
			Available: true,
			APs:       []WifiAP{{SSID: "SuspiciousAP", BSSID: "AA:BB:CC:11:22:33", FrequencyMHz: 2437, RSSI: -45}},
		}, nil)
	}
	snap := f.Snapshot(t0.Add(56 * time.Second))
	if snap.Samples != 55 || len(snap.History) != signalFinderMaxHistory {
		t.Fatalf("expected 55 samples and history capped at %d, got samples=%d hist=%d",
			signalFinderMaxHistory, snap.Samples, len(snap.History))
	}
	if snap.CurrentDistM <= 0 || snap.HotnessPct != 83 {
		t.Fatalf("Wi-Fi -45 dBm expected dist>0 and HotnessPct=83, got dist=%.2f hot=%d", snap.CurrentDistM, snap.HotnessPct)
	}

	// Restarting with a new target clears previous history and stats cleanly
	f.Start("11:22:33:44:55:66", SignalSourceBLE, "OtherDevice", t0.Add(60*time.Second))
	restarted := f.Snapshot(t0.Add(60 * time.Second))
	if !restarted.Active || restarted.Samples != 0 || len(restarted.History) != 0 || restarted.TargetID != "11:22:33:44:55:66" {
		t.Fatalf("Start on new target must reset old state, got %+v", restarted)
	}

	// Double Stop is idempotent
	f.Stop()
	f.Stop()
	if f.Snapshot(t0.Add(61 * time.Second)).Active {
		t.Fatalf("expected Active=false after Stop")
	}
}
