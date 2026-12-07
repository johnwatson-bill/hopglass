package netcore

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"hopglass/internal/i18n"
)

// AirspaceEventKind classifies radio airspace change events.
type AirspaceEventKind string

const (
	EventAppeared    AirspaceEventKind = "appeared"
	EventDisappeared AirspaceEventKind = "disappeared"
	EventThreat      AirspaceEventKind = "threat"
)

// AirspaceSeverity defines alert / log importance levels.
type AirspaceSeverity string

const (
	SeverityInfo  AirspaceSeverity = "info"
	SeverityWarn  AirspaceSeverity = "warn"
	SeverityAlert AirspaceSeverity = "alert"
)

// AirspaceEvent is one chronological entry in the airspace monitor log.
type AirspaceEvent struct {
	Time     time.Time
	Kind     AirspaceEventKind
	Severity AirspaceSeverity
	Source   string // "Wi-Fi" or "BLE"
	DeviceID string
	Title    string
	Detail   string
}

// AirspaceAlert describes an active airspace warning or security threat.
type AirspaceAlert struct {
	Kind     string // "evil_twin", "tracker", "drone"
	Severity AirspaceSeverity
	Source   string
	DeviceID string
	Title    string
	Detail   string
}

// AirspaceReport is an immutable snapshot produced by AirspaceMonitor.Ingest.
type AirspaceReport struct {
	NewIDs    map[string]bool
	ThreatIDs map[string]AirspaceAlert
	Alerts    []AirspaceAlert
	Events    []AirspaceEvent // newest first, capped at maxAirspaceEvents
}

const (
	maxAirspaceEvents      = 200
	newDeviceHighlightTTL  = 60 * time.Second
	disappearMissThreshold = 3
	closeProximityMeters   = 3.5
	nearbyTrackerMaxMeters = 10.0
)

type trackedAirspaceEntry struct {
	source    string
	id        string
	title     string
	firstSeen time.Time
	lastSeen  time.Time
	isNew     bool
	missCount int
}

// AirspaceMonitor tracks Wi-Fi and BLE devices across snapshots, maintains a bounded event log,
// and runs threat detectors (Evil Twin, nearby BLE trackers, Wi-Fi drones, close-proximity arrivals).
type AirspaceMonitor struct {
	mu              sync.Mutex
	wifiInitialized bool
	bleInitialized  bool
	wifiTracked     map[string]*trackedAirspaceEntry
	bleTracked      map[string]*trackedAirspaceEntry
	loggedThreats   map[string]bool
	events          []AirspaceEvent
}

// NewAirspaceMonitor creates an empty AirspaceMonitor ready for baseline ingestion.
func NewAirspaceMonitor() *AirspaceMonitor {
	return &AirspaceMonitor{
		wifiTracked:   make(map[string]*trackedAirspaceEntry),
		bleTracked:    make(map[string]*trackedAirspaceEntry),
		loggedThreats: make(map[string]bool),
	}
}

// Reset clears all tracked baselines, active threat memory, and event history.
func (m *AirspaceMonitor) Reset() {
	m.mu.Lock()
	m.wifiInitialized = false
	m.bleInitialized = false
	m.wifiTracked = make(map[string]*trackedAirspaceEntry)
	m.bleTracked = make(map[string]*trackedAirspaceEntry)
	m.loggedThreats = make(map[string]bool)
	m.events = nil
	m.mu.Unlock()
}

// Ingest processes the latest Wi-Fi and BLE snapshots and returns updated NEW highlights,
// active alerts, and the bounded event log (newest first).
func (m *AirspaceMonitor) Ingest(now time.Time, wifi *WifiStatus, ble *BLEStatus) AirspaceReport {
	if now.IsZero() {
		now = time.Now()
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	wifiActive := wifi != nil && wifi.Available
	bleActive := ble != nil && ble.Available

	if wifiActive {
		m.ingestWifiLocked(now, wifi)
	}
	if bleActive {
		m.ingestBLELocked(now, ble)
	}

	// Build active threats & alerts
	alerts := detectAirspaceAlerts(wifi, ble)
	threatIDs := make(map[string]AirspaceAlert, len(alerts))
	activeThreatKeys := make(map[string]bool, len(alerts))
	for _, al := range alerts {
		key := al.Source + ":" + al.Kind + ":" + strings.ToUpper(al.DeviceID)
		activeThreatKeys[key] = true
		if prev, exists := threatIDs[strings.ToUpper(al.DeviceID)]; !exists || severityRank(al.Severity) > severityRank(prev.Severity) {
			threatIDs[strings.ToUpper(al.DeviceID)] = al
		}
		if !m.loggedThreats[key] {
			m.loggedThreats[key] = true
			m.prependEventLocked(AirspaceEvent{
				Time:     now,
				Kind:     EventThreat,
				Severity: al.Severity,
				Source:   al.Source,
				DeviceID: al.DeviceID,
				Title:    al.Title,
				Detail:   al.Detail,
			})
		}
	}
	// Clear remembered threat keys only for sources that were actually supplied in this snapshot,
	// so a partial Wi-Fi-only Ingest does not forget active BLE threats and re-log duplicates.
	for k := range m.loggedThreats {
		if activeThreatKeys[k] {
			continue
		}
		if (strings.HasPrefix(k, "Wi-Fi:") && wifiActive) || (strings.HasPrefix(k, "BLE:") && bleActive) {
			delete(m.loggedThreats, k)
		}
	}

	// Collect active NEW IDs (within 60s of first discovery after baseline)
	newIDs := make(map[string]bool)
	collectNew := func(tbl map[string]*trackedAirspaceEntry) {
		for id, tr := range tbl {
			if tr.isNew {
				if now.Sub(tr.firstSeen) <= newDeviceHighlightTTL {
					newIDs[id] = true
				} else {
					tr.isNew = false
				}
			}
		}
	}
	collectNew(m.wifiTracked)
	collectNew(m.bleTracked)

	evCopy := make([]AirspaceEvent, len(m.events))
	copy(evCopy, m.events)

	return AirspaceReport{
		NewIDs:    newIDs,
		ThreatIDs: threatIDs,
		Alerts:    alerts,
		Events:    evCopy,
	}
}

func (m *AirspaceMonitor) ingestWifiLocked(now time.Time, wifi *WifiStatus) {
	seen := make(map[string]bool, len(wifi.APs))
	isBaseline := !m.wifiInitialized

	for _, ap := range wifi.APs {
		id := strings.ToUpper(strings.TrimSpace(ap.BSSID))
		if id == "" {
			continue
		}
		seen[id] = true
		title := ap.SSID
		if title == "" {
			title = HiddenSSIDLabel()
		}
		if tr, exists := m.wifiTracked[id]; exists {
			tr.lastSeen = now
			tr.missCount = 0
			tr.title = title
			continue
		}
		m.wifiTracked[id] = &trackedAirspaceEntry{
			source:    "Wi-Fi",
			id:        id,
			title:     title,
			firstSeen: now,
			lastSeen:  now,
			isNew:     !isBaseline,
		}
		if !isBaseline {
			dist := EstimateWifiDistanceMeters(ap.RSSI, ap.FrequencyMHz)
			sev := SeverityInfo
			evTitle := i18n.T("Новая Wi-Fi точка: ", "New Wi-Fi AP: ") + title
			if dist > 0 && dist < closeProximityMeters {
				sev = SeverityWarn
				evTitle = i18n.T("Новая Wi-Fi точка вплотную: ", "New Wi-Fi AP nearby: ") + title
			}
			m.prependEventLocked(AirspaceEvent{
				Time:     now,
				Kind:     EventAppeared,
				Severity: sev,
				Source:   "Wi-Fi",
				DeviceID: id,
				Title:    evTitle,
				Detail:   fmt.Sprintf("%s Ch %d · %d dBm (%s) · %s", ap.Band, ap.Channel, ap.RSSI, FormatWifiDistance(dist), fallbackEmpty(ap.Security, "Wi-Fi")),
			})
		}
	}
	m.wifiInitialized = true
	m.processMissesLocked(now, m.wifiTracked, seen)
}

func (m *AirspaceMonitor) ingestBLELocked(now time.Time, ble *BLEStatus) {
	seen := make(map[string]bool, len(ble.Devices))
	isBaseline := !m.bleInitialized

	for _, dev := range ble.Devices {
		id := strings.ToUpper(strings.TrimSpace(dev.Address))
		if id == "" {
			continue
		}
		seen[id] = true
		title := dev.DisplayTitle()
		if tr, exists := m.bleTracked[id]; exists {
			tr.lastSeen = now
			tr.missCount = 0
			tr.title = title
			continue
		}
		m.bleTracked[id] = &trackedAirspaceEntry{
			source:    "BLE",
			id:        id,
			title:     title,
			firstSeen: now,
			lastSeen:  now,
			isNew:     !isBaseline,
		}
		if !isBaseline {
			sev := SeverityInfo
			evTitle := i18n.T("Новый BLE гаджет: ", "New BLE gadget: ") + title
			if dev.DistanceM > 0 && dev.DistanceM < closeProximityMeters {
				sev = SeverityWarn
				evTitle = i18n.T("Новый BLE гаджет вплотную: ", "New BLE gadget nearby: ") + title
			}
			m.prependEventLocked(AirspaceEvent{
				Time:     now,
				Kind:     EventAppeared,
				Severity: sev,
				Source:   "BLE",
				DeviceID: id,
				Title:    evTitle,
				Detail:   fmt.Sprintf("%s · %d dBm (%s)", dev.Class.Label(), dev.RSSI, FormatWifiDistance(dev.DistanceM)),
			})
		}
	}
	m.bleInitialized = true
	m.processMissesLocked(now, m.bleTracked, seen)
}

func (m *AirspaceMonitor) processMissesLocked(now time.Time, tbl map[string]*trackedAirspaceEntry, seen map[string]bool) {
	var vanished []*trackedAirspaceEntry
	for id, tr := range tbl {
		if seen[id] {
			continue
		}
		tr.missCount++
		if tr.missCount >= disappearMissThreshold {
			vanished = append(vanished, tr)
			delete(tbl, id)
		}
	}
	sort.Slice(vanished, func(i, j int) bool { return vanished[i].id < vanished[j].id })
	for _, tr := range vanished {
		m.prependEventLocked(AirspaceEvent{
			Time:     now,
			Kind:     EventDisappeared,
			Severity: SeverityInfo,
			Source:   tr.source,
			DeviceID: tr.id,
			Title:    i18n.T("Исчезло из эфира: ", "Disappeared from air: ") + tr.title,
			Detail:   fmt.Sprintf("%s · %s", tr.source, tr.id),
		})
	}
}

func (m *AirspaceMonitor) prependEventLocked(ev AirspaceEvent) {
	m.events = append([]AirspaceEvent{ev}, m.events...)
	if len(m.events) > maxAirspaceEvents {
		m.events = m.events[:maxAirspaceEvents]
	}
}

func detectAirspaceAlerts(wifi *WifiStatus, ble *BLEStatus) []AirspaceAlert {
	var alerts []AirspaceAlert

	if wifi != nil && wifi.Available {
		// Identify current AP metadata for Evil Twin comparison
		var curVendor, curOUI, curSec string
		curProtected := false
		if wifi.Connected && wifi.CurrentSSID != "" {
			curSec = wifi.Security
			for _, ap := range wifi.APs {
				if ap.IsCurrent {
					curVendor = strings.TrimSpace(ap.Vendor)
					if len(ap.BSSID) >= 8 {
						curOUI = strings.ToUpper(ap.BSSID[:8])
					}
					if ap.Security != "" {
						curSec = ap.Security
					}
					break
				}
			}
			curProtected = !isWeakSecurity(curSec)
		}

		for _, ap := range wifi.APs {
			id := strings.ToUpper(strings.TrimSpace(ap.BSSID))
			// 1. Evil Twin detection (only when connected to a protected non-hidden SSID)
			if curProtected && !ap.IsCurrent && !isHiddenSSIDLabel(ap.SSID) &&
				strings.EqualFold(ap.SSID, wifi.CurrentSSID) {
				downgraded := isWeakSecurity(ap.Security)
				foreignVendor := curVendor != "" && strings.TrimSpace(ap.Vendor) != "" &&
					!strings.EqualFold(curVendor, strings.TrimSpace(ap.Vendor)) &&
					(curOUI == "" || len(ap.BSSID) < 8 || !strings.EqualFold(curOUI, ap.BSSID[:8]))
				if downgraded || foreignVendor {
					reason := i18n.Tf("пониженная защита (%s вместо %s)", "downgraded security (%s instead of %s)", fallbackEmpty(ap.Security, "Open"), curSec)
					if !downgraded && foreignVendor {
						reason = i18n.Tf("чужой производитель (%s вместо %s)", "foreign vendor (%s instead of %s)", ap.Vendor, curVendor)
					}
					alerts = append(alerts, AirspaceAlert{
						Kind:     "evil_twin",
						Severity: SeverityAlert,
						Source:   "Wi-Fi",
						DeviceID: id,
						Title:    i18n.T("Возможный «злой двойник» (Evil Twin): ", "Possible Evil Twin AP: ") + ap.SSID,
						Detail:   fmt.Sprintf("BSSID %s · %s · %s Ch %d (%d dBm)", id, reason, ap.Band, ap.Channel, ap.RSSI),
					})
				}
			}

			// 2. Wi-Fi Drone detection
			if ap.DeviceClass == WifiClassDrone {
				dist := EstimateWifiDistanceMeters(ap.RSSI, ap.FrequencyMHz)
				det := fmt.Sprintf("%s · %s Ch %d (%s)", id, ap.Band, ap.Channel, FormatWifiDistance(dist))
				if ap.DroneID != "" {
					det = "Remote ID " + ap.DroneID + " · " + det
				}
				alerts = append(alerts, AirspaceAlert{
					Kind:     "drone",
					Severity: SeverityWarn,
					Source:   "Wi-Fi",
					DeviceID: id,
					Title:    i18n.T("Обнаружен дрон по Wi-Fi: ", "Wi-Fi drone detected: ") + ap.SSID,
					Detail:   det,
				})
			}
		}
	}

	if ble != nil && ble.Available {
		for _, dev := range ble.Devices {
			if dev.IsTracker && dev.DistanceM > 0 && dev.DistanceM <= nearbyTrackerMaxMeters {
				id := strings.ToUpper(strings.TrimSpace(dev.Address))
				alerts = append(alerts, AirspaceAlert{
					Kind:     "tracker",
					Severity: SeverityWarn,
					Source:   "BLE",
					DeviceID: id,
					Title:    i18n.T("Трекер рядом: ", "Tracker nearby: ") + dev.DisplayTitle(),
					Detail:   fmt.Sprintf("%s · %d dBm (%s)", id, dev.RSSI, FormatWifiDistance(dev.DistanceM)),
				})
			}
		}
	}

	// Sort alerts: critical Alert first, then Warn, then Info
	sort.SliceStable(alerts, func(i, j int) bool {
		return severityRank(alerts[i].Severity) > severityRank(alerts[j].Severity)
	})
	return alerts
}

func isWeakSecurity(sec string) bool {
	s := strings.ToLower(strings.TrimSpace(sec))
	return s == "" || s == "open" || s == "wep" || s == "shared wep"
}

func severityRank(s AirspaceSeverity) int {
	switch s {
	case SeverityAlert:
		return 3
	case SeverityWarn:
		return 2
	default:
		return 1
	}
}

func fallbackEmpty(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}
