package netcore

import (
	"fmt"
	"testing"
	"time"
)

func TestAirspaceMonitorBaselineNewAndDisappear(t *testing.T) {
	m := NewAirspaceMonitor()
	t0 := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	wifi1 := &WifiStatus{
		Available:   true,
		Connected:   true,
		CurrentSSID: "HomeNet",
		APs: []WifiAP{
			{SSID: "HomeNet", BSSID: "50:FF:20:00:00:01", Band: "5 GHz", Channel: 36, FrequencyMHz: 5180, RSSI: -48, Security: "WPA2", Vendor: "Keenetic", DeviceClass: WifiClassRouter, IsCurrent: true},
		},
	}
	ble1 := &BLEStatus{
		Available: true,
		Running:   true,
		Devices: []BLEDevice{
			{Address: "AA:BB:CC:00:00:01", Name: "MX Master 3S", Class: BLEClassPeripheral, RSSI: -52, DistanceM: 0.6},
		},
	}

	// 1. Baseline snapshot: existing devices must NOT be flagged as NEW or generate Appeared events
	rep := m.Ingest(t0, wifi1, ble1)
	if len(rep.NewIDs) != 0 {
		t.Fatalf("baseline must have 0 NewIDs, got %v", rep.NewIDs)
	}
	if len(rep.Events) != 0 {
		t.Fatalf("baseline must have 0 events, got %d", len(rep.Events))
	}

	// 2. New close BLE device appears (< 3.5m) => NEW highlight + SeverityWarn event
	ble2 := &BLEStatus{
		Available: true,
		Running:   true,
		Devices: []BLEDevice{
			{Address: "AA:BB:CC:00:00:01", Name: "MX Master 3S", Class: BLEClassPeripheral, RSSI: -52, DistanceM: 0.6},
			{Address: "AA:BB:CC:00:00:02", Name: "Unknown Phone", Class: BLEClassPhone, RSSI: -56, DistanceM: 1.5},
		},
	}
	rep = m.Ingest(t0.Add(5*time.Second), wifi1, ble2)
	if !rep.NewIDs["AA:BB:CC:00:00:02"] {
		t.Fatalf("expected new BLE device in NewIDs")
	}
	if len(rep.Events) != 1 || rep.Events[0].Kind != EventAppeared || rep.Events[0].Severity != SeverityWarn {
		t.Fatalf("expected 1 close-proximity warn appeared event, got %+v", rep.Events)
	}

	// 3. After 61 seconds, NEW highlight expires (exact boundary: 60s kept, 60s+1ns cleared)
	repAt60 := m.Ingest(t0.Add(65*time.Second), wifi1, ble2)
	if !repAt60.NewIDs["AA:BB:CC:00:00:02"] {
		t.Fatalf("at exact 60s boundary device must still be marked NEW")
	}
	repAfter60 := m.Ingest(t0.Add(65*time.Second+time.Nanosecond), wifi1, ble2)
	if repAfter60.NewIDs["AA:BB:CC:00:00:02"] {
		t.Fatalf("after 60s+1ns device must no longer be marked NEW")
	}

	// 4. Anti-flap disappear: 1 or 2 missed scans must NOT emit Disappeared; 3rd miss MUST emit Disappeared
	bleMissing := &BLEStatus{Available: true, Running: true, Devices: ble1.Devices}
	rep = m.Ingest(t0.Add(70*time.Second), wifi1, bleMissing)
	if len(rep.Events) != 1 {
		t.Fatalf("1 miss must not emit Disappeared, got %d events", len(rep.Events))
	}
	rep = m.Ingest(t0.Add(72*time.Second), wifi1, bleMissing)
	if len(rep.Events) != 1 {
		t.Fatalf("2 misses must not emit Disappeared, got %d events", len(rep.Events))
	}
	rep = m.Ingest(t0.Add(74*time.Second), wifi1, bleMissing)
	if len(rep.Events) != 2 || rep.Events[0].Kind != EventDisappeared || rep.Events[0].DeviceID != "AA:BB:CC:00:00:02" {
		t.Fatalf("3rd miss must emit Disappeared as newest event, got %+v", rep.Events)
	}

	// 5. Reset clears baseline and history cleanly
	m.Reset()
	repReset := m.Ingest(t0.Add(80*time.Second), wifi1, ble1)
	if len(repReset.Events) != 0 || len(repReset.NewIDs) != 0 {
		t.Fatalf("Reset must clear history and re-baseline cleanly, got events=%d new=%d", len(repReset.Events), len(repReset.NewIDs))
	}
}

func TestAirspaceMonitorEvilTwinMeshNoFalsePositiveAndThreats(t *testing.T) {
	m := NewAirspaceMonitor()
	t0 := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	// Case A: Dual-band / Mesh node with SAME SSID, SAME Vendor (Keenetic), SAME WPA2 security => NO Evil Twin!
	meshWifi := &WifiStatus{
		Available:   true,
		Connected:   true,
		CurrentSSID: "HomeNet",
		APs: []WifiAP{
			{SSID: "HomeNet", BSSID: "50:FF:20:11:22:01", Band: "5 GHz", Channel: 36, FrequencyMHz: 5180, RSSI: -48, Security: "WPA2", Vendor: "Keenetic", DeviceClass: WifiClassRouter, IsCurrent: true},
			{SSID: "HomeNet", BSSID: "50:FF:20:11:22:02", Band: "2.4 GHz", Channel: 6, FrequencyMHz: 2437, RSSI: -46, Security: "WPA2/WPA3", Vendor: "Keenetic", DeviceClass: WifiClassRouter},
		},
	}
	rep := m.Ingest(t0, meshWifi, nil)
	if len(rep.Alerts) != 0 {
		t.Fatalf("legitimate dual-band/mesh node must NOT trigger Evil Twin, got %+v", rep.Alerts)
	}

	// Case B: Two INDEPENDENT Evil Twin triggers (Open with same brand AND WPA2 with foreign vendor)
	// + Drone + Exact tracker distance boundary (10.0m alert vs 10.01m no alert)
	threatWifi := &WifiStatus{
		Available:   true,
		Connected:   true,
		CurrentSSID: "HomeNet",
		APs: []WifiAP{
			{SSID: "HomeNet", BSSID: "50:FF:20:11:22:01", Band: "5 GHz", Channel: 36, FrequencyMHz: 5180, RSSI: -48, Security: "WPA2", Vendor: "Keenetic", DeviceClass: WifiClassRouter, IsCurrent: true},
			// Evil Twin #1: downgraded Open security, SAME vendor (tests downgraded branch alone)
			{SSID: "HomeNet", BSSID: "50:FF:20:99:99:99", Band: "2.4 GHz", Channel: 1, FrequencyMHz: 2412, RSSI: -50, Security: "Open", Vendor: "Keenetic", DeviceClass: WifiClassRouter},
			// Evil Twin #2: valid WPA2 security, FOREIGN vendor (tests foreignVendor branch alone)
			{SSID: "HomeNet", BSSID: "24:0A:C4:AA:BB:CC", Band: "2.4 GHz", Channel: 6, FrequencyMHz: 2437, RSSI: -44, Security: "WPA2", Vendor: "Espressif", DeviceClass: WifiClassIoT},
			{SSID: "DJI-Mavic3-99", BSSID: "60:60:1F:01:02:03", Band: "5 GHz", Channel: 149, FrequencyMHz: 5745, RSSI: -62, Security: "WPA2", Vendor: "DJI", DeviceClass: WifiClassDrone},
		},
	}
	threatBLE := &BLEStatus{
		Available: true,
		Running:   true,
		Devices: []BLEDevice{
			{Address: "66:AA:BB:CC:DD:01", Vendor: "Apple", DeviceHint: "Apple AirTag / FindMy", Class: BLEClassTracker, IsTracker: true, RSSI: -76, DistanceM: 10.0},
			{Address: "66:AA:BB:CC:DD:02", Vendor: "Tile", DeviceHint: "Tile Tracker", Class: BLEClassTracker, IsTracker: true, RSSI: -77, DistanceM: 10.01},
		},
	}

	rep = m.Ingest(t0.Add(5*time.Second), threatWifi, threatBLE)
	if len(rep.Alerts) != 4 {
		t.Fatalf("expected 4 alerts (Evil Twin Open, Evil Twin Foreign Vendor, Drone, Tracker<=10.0m), got %d: %+v", len(rep.Alerts), rep.Alerts)
	}
	if rep.ThreatIDs["50:FF:20:99:99:99"].Kind != "evil_twin" || rep.ThreatIDs["50:FF:20:99:99:99"].Severity != SeverityAlert {
		t.Fatalf("expected evil_twin (Open) alert on 50:FF:20:99:99:99, got %+v", rep.ThreatIDs["50:FF:20:99:99:99"])
	}
	if rep.ThreatIDs["24:0A:C4:AA:BB:CC"].Kind != "evil_twin" || rep.ThreatIDs["24:0A:C4:AA:BB:CC"].Severity != SeverityAlert {
		t.Fatalf("expected evil_twin (foreign vendor) alert on 24:0A:C4:AA:BB:CC, got %+v", rep.ThreatIDs["24:0A:C4:AA:BB:CC"])
	}
	if rep.ThreatIDs["60:60:1F:01:02:03"].Kind != "drone" {
		t.Fatalf("expected drone alert on 60:60:1F:01:02:03, got %+v", rep.ThreatIDs["60:60:1F:01:02:03"])
	}
	if rep.ThreatIDs["66:AA:BB:CC:DD:01"].Kind != "tracker" {
		t.Fatalf("expected tracker alert on boundary 10.0m AirTag, got %+v", rep.ThreatIDs["66:AA:BB:CC:DD:01"])
	}
	if _, farAlert := rep.ThreatIDs["66:AA:BB:CC:DD:02"]; farAlert {
		t.Fatalf("tracker at 10.01m (>10.0m) must NOT raise nearby tracker alert")
	}

	// Partial Wi-Fi-only Ingest followed by full Ingest must NOT duplicate the BLE tracker threat event
	countThreats := func(evs []AirspaceEvent) int {
		n := 0
		for _, e := range evs {
			if e.Kind == EventThreat {
				n++
			}
		}
		return n
	}
	threatsBefore := countThreats(rep.Events)
	if threatsBefore != 4 {
		t.Fatalf("expected 4 EventThreat entries initially, got %d", threatsBefore)
	}
	m.Ingest(t0.Add(6*time.Second), threatWifi, nil)
	repAfterPartial := m.Ingest(t0.Add(7*time.Second), threatWifi, threatBLE)
	if got := countThreats(repAfterPartial.Events); got != threatsBefore {
		t.Fatalf("partial Ingest(wifi,nil)->Ingest(wifi,ble) must not duplicate threat events: had %d, now %d", threatsBefore, got)
	}
}

func TestAirspaceMonitorEventCapBoundariesAndEmptySnapshots(t *testing.T) {
	m := NewAirspaceMonitor()
	t0 := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	// Nil and Unavailable adapter inputs never panic and emit nothing
	empty := m.Ingest(t0, &WifiStatus{Available: false}, &BLEStatus{Available: false})
	if len(empty.Events) != 0 || len(empty.Alerts) != 0 {
		t.Fatalf("unavailable adapters must produce empty report")
	}

	// Empty one-shot BLE snapshot (Running:false, Available:true, Devices:nil) after baseline must trigger disappearance after 3 misses
	m.Ingest(t0, nil, &BLEStatus{Available: true, Running: false, Devices: []BLEDevice{{Address: "11:22:33:44:55:01", RSSI: -65, DistanceM: 4.0}}})
	emptyBLE := &BLEStatus{Available: true, Running: false, Devices: nil}
	m.Ingest(t0.Add(2*time.Second), nil, emptyBLE)
	m.Ingest(t0.Add(4*time.Second), nil, emptyBLE)
	repVanish := m.Ingest(t0.Add(6*time.Second), nil, emptyBLE)
	if len(repVanish.Events) != 1 || repVanish.Events[0].Kind != EventDisappeared {
		t.Fatalf("3 empty one-shot BLE scans must emit Disappeared, got %+v", repVanish.Events)
	}

	// Close-proximity boundary: 3.49m => SeverityWarn, 3.50m => SeverityInfo
	repProx := m.Ingest(t0.Add(8*time.Second), nil, &BLEStatus{
		Available: true,
		Running:   false,
		Devices: []BLEDevice{
			{Address: "11:22:33:44:55:02", RSSI: -62, DistanceM: 3.49},
			{Address: "11:22:33:44:55:03", RSSI: -63, DistanceM: 3.50},
		},
	})
	var sev349, sev350 AirspaceSeverity
	for _, ev := range repProx.Events {
		if ev.DeviceID == "11:22:33:44:55:02" {
			sev349 = ev.Severity
		}
		if ev.DeviceID == "11:22:33:44:55:03" {
			sev350 = ev.Severity
		}
	}
	if sev349 != SeverityWarn || sev350 != SeverityInfo {
		t.Fatalf("closeProximity boundary: 3.49m=%q (want warn), 3.50m=%q (want info)", sev349, sev350)
	}

	// Event cap: add 250 distinct devices => capped at maxAirspaceEvents (200)
	m.Reset()
	base := &BLEStatus{Available: true, Running: true, Devices: []BLEDevice{{Address: "00:00:00:00:00:01", RSSI: -70, DistanceM: 5}}}
	m.Ingest(t0, nil, base)

	devs := append([]BLEDevice(nil), base.Devices...)
	for i := 2; i <= 251; i++ {
		devs = append(devs, BLEDevice{
			Address:   fmt.Sprintf("00:00:00:00:%02X:%02X", (i>>8)&0xFF, i&0xFF),
			RSSI:      -75,
			DistanceM: 8,
		})
	}
	rep := m.Ingest(t0.Add(2*time.Second), nil, &BLEStatus{Available: true, Running: true, Devices: devs})
	if len(rep.Events) != maxAirspaceEvents {
		t.Fatalf("expected events capped at %d, got %d", maxAirspaceEvents, len(rep.Events))
	}
}
