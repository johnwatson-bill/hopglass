package netcore

import (
	"math"
	"strings"
	"sync"
	"time"

	"hopglass/internal/i18n"
)

// SignalSource identifies which radio subsystem provides packets for SignalFinder.
type SignalSource string

const (
	SignalSourceWiFi SignalSource = "Wi-Fi"
	SignalSourceBLE  SignalSource = "BLE"
)

// SignalTrend describes whether the user is getting closer to or farther from the tracked emitter.
type SignalTrend string

const (
	TrendCalibrating SignalTrend = "calibrating"
	TrendWarming     SignalTrend = "warming"
	TrendCooling     SignalTrend = "cooling"
	TrendSteady      SignalTrend = "steady"
	TrendLost        SignalTrend = "lost"
)

const (
	signalFinderMaxHistory  = 40
	signalFinderLossGrace   = 5 * time.Second
	signalFinderTrendWindow = 3
	signalFinderTrendThresh = 2.0 // dB change between recent and previous 3-sample averages
	signalFinderEMAAlpha    = 0.45
)

// SignalFinderSnapshot is an immutable UI-ready state of the Hot/Cold signal locator.
type SignalFinderSnapshot struct {
	Active       bool
	TargetID     string
	TargetSource SignalSource
	TargetTitle  string
	SourceError  string // non-empty when the tracked radio adapter is unavailable/disabled
	Present      bool
	CurrentRSSI  int
	SmoothRSSI   float64
	BestRSSI     int
	WorstRSSI    int
	CurrentDistM float64
	BestDistM    float64
	HotnessPct   int // 0..100 (-95 dBm -> 0%, -35 dBm -> 100%)
	Trend        SignalTrend
	TrendDeltaDB float64
	ZoneHint     string
	History      []float64 // recent HotnessPct samples (0..100), capped at 40
	StartedAt    time.Time
	LastSeen     time.Time
	ElapsedSec   int
	LostSec      int
	Samples      int
}

// SignalFinder tracks one selected Wi-Fi BSSID or BLE MAC over time for Hot/Cold physical locating.
type SignalFinder struct {
	mu           sync.Mutex
	active       bool
	targetID     string
	targetSource SignalSource
	targetTitle  string
	sourceError  string
	startedAt    time.Time
	lastSeen     time.Time
	present      bool
	samples      int
	currentRSSI  int
	smoothRSSI   float64
	bestRSSI     int
	worstRSSI    int
	currentDistM float64
	bestDistM    float64
	rssiWindow   []int
	history      []float64
}

// NewSignalFinder creates an idle SignalFinder.
func NewSignalFinder() *SignalFinder {
	return &SignalFinder{}
}

// Start begins tracking a new Wi-Fi or BLE target, resetting any previous session data.
func (f *SignalFinder) Start(targetID string, source SignalSource, title string, now time.Time) {
	if now.IsZero() {
		now = time.Now()
	}
	f.mu.Lock()
	f.active = true
	f.targetID = strings.ToUpper(strings.TrimSpace(targetID))
	if source == SignalSourceWiFi || strings.EqualFold(string(source), string(SignalSourceWiFi)) {
		f.targetSource = SignalSourceWiFi
	} else {
		f.targetSource = SignalSourceBLE
	}
	f.targetTitle = strings.TrimSpace(title)
	if f.targetTitle == "" {
		f.targetTitle = f.targetID
	}
	f.sourceError = ""
	f.startedAt = now
	f.lastSeen = time.Time{}
	f.present = false
	f.samples = 0
	f.currentRSSI = 0
	f.smoothRSSI = 0
	f.bestRSSI = 0
	f.worstRSSI = 0
	f.currentDistM = 0
	f.bestDistM = 0
	f.rssiWindow = nil
	f.history = nil
	f.mu.Unlock()
}

// Stop ends the current locating session (safe to call repeatedly).
func (f *SignalFinder) Stop() {
	f.mu.Lock()
	f.active = false
	f.targetID = ""
	f.targetSource = ""
	f.targetTitle = ""
	f.sourceError = ""
	f.present = false
	f.samples = 0
	f.rssiWindow = nil
	f.history = nil
	f.mu.Unlock()
}

// Ingest inspects the latest Wi-Fi and BLE snapshots and updates tracking metrics if active.
func (f *SignalFinder) Ingest(now time.Time, wifi *WifiStatus, ble *BLEStatus) SignalFinderSnapshot {
	if now.IsZero() {
		now = time.Now()
	}
	f.mu.Lock()
	defer f.mu.Unlock()

	if !f.active {
		return SignalFinderSnapshot{}
	}

	found := false
	rssi := 0
	dist := 0.0
	sourceChecked := false

	switch f.targetSource {
	case SignalSourceWiFi:
		if wifi != nil {
			if !wifi.Available {
				f.sourceError = fallbackEmpty(wifi.Error, i18n.T("Wi-Fi адаптер недоступен.", "Wi-Fi adapter is unavailable."))
				f.present = false
			} else {
				f.sourceError = ""
				sourceChecked = true
				for _, ap := range wifi.APs {
					if strings.EqualFold(strings.TrimSpace(ap.BSSID), f.targetID) {
						found = true
						rssi = ap.RSSI
						dist = EstimateWifiDistanceMeters(ap.RSSI, ap.FrequencyMHz)
						if ap.SSID != "" {
							f.targetTitle = ap.SSID
						}
						break
					}
				}
			}
		}
	case SignalSourceBLE:
		if ble != nil {
			if !ble.Available {
				f.sourceError = fallbackEmpty(ble.Error, i18n.T("Bluetooth адаптер выключен или недоступен.", "Bluetooth adapter is off or unavailable."))
				f.present = false
			} else {
				f.sourceError = ""
				sourceChecked = true
				for _, dev := range ble.Devices {
					if strings.EqualFold(strings.TrimSpace(dev.Address), f.targetID) {
						found = true
						rssi = dev.RSSI
						dist = dev.DistanceM
						if dist <= 0 {
							dist = EstimateBLEDistanceMeters(dev.RSSI, dev.TxPower, dev.HasTxPower)
						}
						if title := dev.DisplayTitle(); title != "" {
							f.targetTitle = title
						}
						break
					}
				}
			}
		}
	}

	if found && rssi < 0 && rssi >= -115 {
		f.present = true
		f.lastSeen = now
		f.currentRSSI = rssi
		f.currentDistM = dist
		if f.samples == 0 {
			f.smoothRSSI = float64(rssi)
			f.bestRSSI = rssi
			f.worstRSSI = rssi
			f.bestDistM = dist
		} else {
			f.smoothRSSI = signalFinderEMAAlpha*float64(rssi) + (1.0-signalFinderEMAAlpha)*f.smoothRSSI
			if rssi > f.bestRSSI {
				f.bestRSSI = rssi
			}
			if rssi < f.worstRSSI {
				f.worstRSSI = rssi
			}
			if dist > 0 && (f.bestDistM == 0 || dist < f.bestDistM) {
				f.bestDistM = dist
			}
		}
		f.samples++
		f.rssiWindow = append(f.rssiWindow, rssi)
		if len(f.rssiWindow) > signalFinderTrendWindow*2 {
			f.rssiWindow = f.rssiWindow[len(f.rssiWindow)-signalFinderTrendWindow*2:]
		}
		hot := float64(rssiToHotnessPct(rssi))
		f.history = append(f.history, hot)
		if len(f.history) > signalFinderMaxHistory {
			f.history = f.history[len(f.history)-signalFinderMaxHistory:]
		}
	} else if sourceChecked {
		refTime := f.lastSeen
		if refTime.IsZero() {
			refTime = f.startedAt
		}
		if now.Sub(refTime) > signalFinderLossGrace {
			f.present = false
		}
	}

	return f.snapshotLocked(now)
}

// Snapshot returns the current locating state without ingesting new packets.
func (f *SignalFinder) Snapshot(now time.Time) SignalFinderSnapshot {
	if now.IsZero() {
		now = time.Now()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.snapshotLocked(now)
}

func (f *SignalFinder) snapshotLocked(now time.Time) SignalFinderSnapshot {
	if !f.active {
		return SignalFinderSnapshot{}
	}

	elapsed := int(now.Sub(f.startedAt).Seconds())
	if elapsed < 0 {
		elapsed = 0
	}

	lostSec := 0
	present := f.present
	if f.sourceError != "" {
		present = false
	} else if !f.lastSeen.IsZero() {
		gap := now.Sub(f.lastSeen)
		if gap > signalFinderLossGrace {
			present = false
			lostSec = int(gap.Seconds())
		}
	} else if now.Sub(f.startedAt) > signalFinderLossGrace {
		present = false
		lostSec = int(now.Sub(f.startedAt).Seconds())
	}

	trend, delta := computeSignalTrend(present, f.samples, f.rssiWindow)
	hotPct := 0
	if f.samples > 0 {
		hotPct = rssiToHotnessPct(int(math.Round(f.smoothRSSI)))
	}

	histCopy := make([]float64, len(f.history))
	copy(histCopy, f.history)

	return SignalFinderSnapshot{
		Active:       true,
		TargetID:     f.targetID,
		TargetSource: f.targetSource,
		TargetTitle:  f.targetTitle,
		SourceError:  f.sourceError,
		Present:      present,
		CurrentRSSI:  f.currentRSSI,
		SmoothRSSI:   f.smoothRSSI,
		BestRSSI:     f.bestRSSI,
		WorstRSSI:    f.worstRSSI,
		CurrentDistM: f.currentDistM,
		BestDistM:    f.bestDistM,
		HotnessPct:   hotPct,
		Trend:        trend,
		TrendDeltaDB: delta,
		ZoneHint:     finderZoneHint(f.sourceError, present, f.samples, f.currentRSSI, f.currentDistM),
		History:      histCopy,
		StartedAt:    f.startedAt,
		LastSeen:     f.lastSeen,
		ElapsedSec:   elapsed,
		LostSec:      lostSec,
		Samples:      f.samples,
	}
}

func computeSignalTrend(present bool, samples int, window []int) (SignalTrend, float64) {
	if !present && samples > 0 {
		return TrendLost, 0
	}
	if !present && samples == 0 {
		return TrendCalibrating, 0
	}
	if len(window) < signalFinderTrendWindow*2 {
		return TrendCalibrating, 0
	}
	var prevSum, recentSum float64
	for i := 0; i < signalFinderTrendWindow; i++ {
		prevSum += float64(window[i])
		recentSum += float64(window[signalFinderTrendWindow+i])
	}
	delta := (recentSum - prevSum) / float64(signalFinderTrendWindow)
	switch {
	case delta >= signalFinderTrendThresh:
		return TrendWarming, delta
	case delta <= -signalFinderTrendThresh:
		return TrendCooling, delta
	default:
		return TrendSteady, delta
	}
}

// rssiToHotnessPct maps [-95 dBm .. -35 dBm] linearly into [0 .. 100%].
func rssiToHotnessPct(rssi int) int {
	if rssi <= -95 {
		return 0
	}
	if rssi >= -35 {
		return 100
	}
	return int(math.Round(float64(rssi+95) * 100.0 / 60.0))
}

func finderZoneHint(sourceErr string, present bool, samples int, rssi int, distM float64) string {
	if sourceErr != "" {
		return sourceErr
	}
	if !present && samples > 0 {
		return i18n.T("Сигнал пропал — вернитесь на пару шагов назад, где сигнал был сильнее.", "Signal lost — take a few steps back toward where it was stronger.")
	}
	if samples == 0 {
		return i18n.T("Ожидание радиопакетов от цели... Пройдитесь медленно по комнате.", "Waiting for radio packets from target... Walk slowly around the room.")
	}
	switch {
	case rssi >= -48 || (distM > 0 && distM <= 1.2):
		return i18n.T("ОЧЕНЬ БЛИЗКО! Устройство буквально в радиусе ~1 метра от ноутбука.", "VERY CLOSE! The device is within ~1 meter of your computer.")
	case rssi >= -62 || (distM > 0 && distM <= 3.5):
		return i18n.T("Рядом (в этой комнате) — ведите ноутбуком вдоль полок, столов и стен.", "Nearby (in this room) — sweep your computer along shelves, desks, and walls.")
	case rssi >= -76 || (distM > 0 && distM <= 10.0):
		return i18n.T("Средний сигнал — за стеной, в соседней комнате или другом конце помещения.", "Medium signal — behind a wall, in the next room, or across the room.")
	default:
		return i18n.T("Слабый сигнал — скорее всего гаджет за стеной у соседей или на другом этаже.", "Weak signal — likely behind a neighbor's wall or on another floor.")
	}
}
