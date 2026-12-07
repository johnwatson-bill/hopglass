package netcore

import (
	"fmt"
	"hash/fnv"
	"math"
	"strings"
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
		return fmt.Sprintf("~%.1f м", meters)
	}
	if meters >= 50.0 {
		return ">50 м"
	}
	return fmt.Sprintf("~%.0f м", math.Round(meters))
}

// WifiDistanceZone classifies indoor proximity in plain Russian.
func WifiDistanceZone(meters float64) string {
	switch {
	case meters <= 0:
		return "Нет данных"
	case meters <= 2.5:
		return "Очень близко (вплотную)"
	case meters <= 7.0:
		return "Рядом (в комнате)"
	case meters <= 18.0:
		return "За стеной / в соседней комнате"
	default:
		return "Далеко / соседний этаж"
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
