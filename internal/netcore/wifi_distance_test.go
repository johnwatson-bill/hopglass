package netcore

import (
	"math"
	"testing"

	"hopglass/internal/i18n"
)

func TestEstimateWifiDistanceAndZones(t *testing.T) {
	// Invalid RSSI boundaries -> 0
	if d := EstimateWifiDistanceMeters(0, 2437); d != 0 {
		t.Fatalf("rssi=0 expected 0, got %f", d)
	}
	if d := EstimateWifiDistanceMeters(-120, 2437); d != 0 {
		t.Fatalf("rssi=-120 expected 0, got %f", d)
	}

	// Stronger signal must always yield strictly smaller distance than weaker signal at same frequency
	dClose := EstimateWifiDistanceMeters(-40, 2437)
	dMid := EstimateWifiDistanceMeters(-60, 2437)
	dFar := EstimateWifiDistanceMeters(-80, 2437)
	if !(dClose < dMid && dMid < dFar) {
		t.Fatalf("distance should increase as RSSI drops: -40=%.2fm -60=%.2fm -80=%.2fm", dClose, dMid, dFar)
	}
	if dClose < 0.5 || dClose > 2.5 {
		t.Fatalf("-40 dBm @ 2.4GHz expected ~1-2m, got %.2fm", dClose)
	}

	// At equal RSSI, 5 GHz attenuates faster than 2.4 GHz -> estimated distance at 5 GHz must be shorter
	d24 := EstimateWifiDistanceMeters(-60, 2437)
	d5 := EstimateWifiDistanceMeters(-60, 5180)
	if d5 >= d24 {
		t.Fatalf("at -60 dBm expected 5GHz dist (%.2fm) < 2.4GHz dist (%.2fm)", d5, d24)
	}

	origLang := i18n.Mode()
	t.Cleanup(func() { i18n.SetMode(origLang) })

	// Format & zones (RU and EN)
	i18n.SetMode(i18n.ModeRU)
	if got := FormatWifiDistance(0); got != "—" {
		t.Fatalf("FormatWifiDistance(0) = %q", got)
	}
	if got := FormatWifiDistance(3.4); got != "~3.4 м" {
		t.Fatalf("[RU] FormatWifiDistance(3.4) = %q", got)
	}
	if got := FormatWifiDistance(62.0); got != ">50 м" {
		t.Fatalf("[RU] FormatWifiDistance(62) = %q", got)
	}
	if z := WifiDistanceZone(1.5); z != "Очень близко (вплотную)" {
		t.Fatalf("[RU] zone(1.5m) = %q", z)
	}

	i18n.SetMode(i18n.ModeEN)
	if got := FormatWifiDistance(3.4); got != "~3.4 m" {
		t.Fatalf("[EN] FormatWifiDistance(3.4) = %q", got)
	}
	if got := FormatWifiDistance(62.0); got != ">50 m" {
		t.Fatalf("[EN] FormatWifiDistance(62) = %q", got)
	}
	if z := WifiDistanceZone(1.5); z != "Very close (right next to you)" {
		t.Fatalf("[EN] zone(1.5m) = %q", z)
	}

	// StableRadarAngleRad must be deterministic for the same BSSID (case-insensitive)
	a1 := StableRadarAngleRad("AA:BB:CC:DD:EE:FF", 6)
	a2 := StableRadarAngleRad("aa:bb:cc:dd:ee:ff", 6)
	if a1 != a2 || a1 < 0 || a1 >= 2*math.Pi {
		t.Fatalf("StableRadarAngleRad mismatch or out of range: a1=%f a2=%f", a1, a2)
	}
}
