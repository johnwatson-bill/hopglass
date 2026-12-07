package netcore

import (
	"fmt"
	"hash/fnv"
	"math"
	"strings"

	"hopglass/internal/i18n"
)

const (
	wifiMinDistMeters = 0.5
	wifiMaxDistMeters = 80.0
)

// EstimateWifiDistanceMeters estimates indoor distance (in meters) to a Wi-Fi access point
// using a Log-Distance Path Loss model adjusted for radio frequency (2.4 / 5 / 6 GHz).
// Note: Because walls, furniture, and router TX power vary, this is an engineering estimate
// intended for relative proximity & live walk-around diagnostics.
func EstimateWifiDistanceMeters(rssi int, freqMHz int) float64 {
	if rssi >= 0 || rssi < -115 {
		return 0
	}
	f := float64(freqMHz)
	if f < 2000 {
		f = 2437.0 // default 2.4 GHz channel 6
	}
	// Free-space path loss at 1 meter: FSPL(1m) = 20*log10(f_MHz) - 27.55
	fspl1m := 20.0*math.Log10(f) - 27.55

	// Effective TX power minus typical laptop antenna/chassis loss (~6 dBm, calibrated so
	// ~-35 dBm @ 2.4 GHz corresponds to ~1m) & indoor path-loss exponent (higher at 5/6 GHz).
	const txPowerDbm = 6.0
	pathLossExp := 2.7
	if f >= 4900 {
		pathLossExp = 2.9
	}

	exp := (txPowerDbm - float64(rssi) - fspl1m) / (10.0 * pathLossExp)
	dist := math.Pow(10.0, exp)
	if math.IsNaN(dist) || math.IsInf(dist, 0) {
		return 0
	}
	if dist < wifiMinDistMeters {
		return wifiMinDistMeters
	}
	if dist > wifiMaxDistMeters {
		return wifiMaxDistMeters
	}
	return dist
}

// FormatWifiDistance formats estimated meters cleanly for tables and radar labels.
func FormatWifiDistance(meters float64) string {
	if meters <= 0 {
		return "—"
	}
	if meters < 10.0 {
		return i18n.Tf("~%.1f м", "~%.1f m", meters)
	}
	if meters >= 50.0 {
		return i18n.T(">50 м", ">50 m")
	}
	return i18n.Tf("~%.0f м", "~%.0f m", math.Round(meters))
}

// WifiDistanceZone classifies indoor proximity in the active UI language.
func WifiDistanceZone(meters float64) string {
	switch {
	case meters <= 0:
		return i18n.T("Нет данных", "No data")
	case meters <= 2.5:
		return i18n.T("Очень близко (вплотную)", "Very close (right next to you)")
	case meters <= 7.0:
		return i18n.T("Рядом (в комнате)", "Nearby (same room)")
	case meters <= 18.0:
		return i18n.T("За стеной / в соседней комнате", "Through a wall / next room")
	default:
		return i18n.T("Далеко / соседний этаж", "Far / another floor")
	}
}

// StableRadarAngleRad derives a stable deterministic angle [0, 2*Pi) from an AP's BSSID
// so access points stay in consistent radar sectors between live scans instead of jumping around.
func StableRadarAngleRad(bssid string, channel int) float64 {
	h := fnv.New32a()
	key := strings.ToLower(strings.TrimSpace(bssid))
	if key == "" {
		key = fmt.Sprintf("ch-%d", channel)
	}
	_, _ = h.Write([]byte(key))
	v := h.Sum32()
	return (float64(v%3600) / 3600.0) * 2.0 * math.Pi
}
