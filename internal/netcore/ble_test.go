package netcore

import (
	"context"
	"math"
	"testing"
	"time"

	"hopglass/internal/i18n"
)

func TestLookupBLECompanyAndRandomAddr(t *testing.T) {
	if got := LookupBLECompany(0x004C); got != "Apple" {
		t.Fatalf("0x004C got %q, want Apple", got)
	}
	if got := LookupBLECompany(0x0075); got != "Samsung" {
		t.Fatalf("0x0075 got %q, want Samsung", got)
	}
	if got := LookupBLECompany(0x038F); got != "Xiaomi" {
		t.Fatalf("0x038F got %q, want Xiaomi", got)
	}
	if got := LookupBLECompany(0xFFFF); got != "" {
		t.Fatalf("0xFFFF got %q, want empty", got)
	}

	// Local/Random address bit (bit 1 of MSB): 0x62 = 0110_0010 (bit1=1 => random), 0x50 = 0101_0000 (bit1=0 => public)
	if !IsRandomBLEAddress(0x621122334455) {
		t.Fatalf("expected 0x621122334455 to be detected as random/local")
	}
	if IsRandomBLEAddress(0x501122334455) {
		t.Fatalf("expected 0x501122334455 to be public (not random)")
	}
	if got := FormatBLEAddress(0x621122334455); got != "62:11:22:33:44:55" {
		t.Fatalf("FormatBLEAddress got %q, want 62:11:22:33:44:55", got)
	}
}

func TestParseBLEAdvertisementAllDeviceTypes(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	// 1. Apple AirTag / FindMy (Company 0x004C, Continuity type 0x12, len 0x19)
	airtag := ParseBLEAdvertisement(RawBLEAdv{
		Address: 0x66AABBCCDDEE,
		RSSI:    -58,
		ManufacturerData: []BLEManufacturerData{
			{CompanyID: 0x004C, Data: []byte{0x12, 0x19, 0x10, 0x01, 0x02, 0x03}},
		},
		ReceivedAt: now,
	})
	if airtag.Vendor != "Apple" || airtag.Class != BLEClassTracker || !airtag.IsTracker {
		t.Fatalf("AirTag: got vendor=%q class=%q tracker=%v", airtag.Vendor, airtag.Class, airtag.IsTracker)
	}
	if airtag.DeviceHint != "Apple AirTag / FindMy" {
		t.Fatalf("AirTag hint got %q, want %q", airtag.DeviceHint, "Apple AirTag / FindMy")
	}
	if !airtag.IsRandomAddr {
		t.Fatalf("AirTag address 0x64... must set IsRandomAddr=true")
	}

	// 1b. Apple FindMy short nearby heartbeat (type 0x12, len 0x02) must NOT trigger tracker alarm
	findMyNearby := ParseBLEAdvertisement(RawBLEAdv{
		Address:          0x661122334499,
		RSSI:             -60,
		ManufacturerData: []BLEManufacturerData{{CompanyID: 0x004C, Data: []byte{0x12, 0x02, 0x00, 0x01}}},
		ReceivedAt:       now,
	})
	if findMyNearby.IsTracker || findMyNearby.Class != BLEClassPhone {
		t.Fatalf("Apple FindMy short heartbeat: got tracker=%v class=%q, want false/%q", findMyNearby.IsTracker, findMyNearby.Class, BLEClassPhone)
	}

	// 2. Apple AirPods Pro (Company 0x004C, Continuity type 0x07, len 0x19, byte[2]=0x01, model=0x0E20)
	airpods := ParseBLEAdvertisement(RawBLEAdv{
		Address: 0x661122334455,
		RSSI:    -52,
		ManufacturerData: []BLEManufacturerData{
			{CompanyID: 0x004C, Data: []byte{0x07, 0x19, 0x01, 0x0E, 0x20, 0x55, 0xAA}},
		},
		ReceivedAt: now,
	})
	if airpods.Class != BLEClassAudio || airpods.IsTracker || airpods.DeviceHint != "AirPods Pro" {
		t.Fatalf("AirPods Pro: got class=%q tracker=%v hint=%q", airpods.Class, airpods.IsTracker, airpods.DeviceHint)
	}

	// 3. Apple iBeacon (Company 0x004C, type 0x02, len 0x15, 16-byte UUID + major + minor + txPower=-59)
	ibeaconData := make([]byte, 23)
	ibeaconData[0] = 0x02
	ibeaconData[1] = 0x15
	tx59 := int8(-59)
	ibeaconData[22] = byte(tx59)
	ibeacon := ParseBLEAdvertisement(RawBLEAdv{
		Address:          0x50AABBCCDDEE,
		RSSI:             -65,
		ManufacturerData: []BLEManufacturerData{{CompanyID: 0x004C, Data: ibeaconData}},
		ReceivedAt:       now,
	})
	if ibeacon.Class != BLEClassBeacon || !ibeacon.HasTxPower || ibeacon.TxPower != -59 {
		t.Fatalf("iBeacon: got class=%q hasTx=%v tx=%d", ibeacon.Class, ibeacon.HasTxPower, ibeacon.TxPower)
	}

	// 4. Apple Nearby Info (type 0x10 => iPhone / iPad / Mac)
	iphone := ParseBLEAdvertisement(RawBLEAdv{
		Address:          0x62AABBCCDDEE,
		RSSI:             -60,
		ManufacturerData: []BLEManufacturerData{{CompanyID: 0x004C, Data: []byte{0x10, 0x05, 0x0B, 0x1C, 0x00, 0x00, 0x00}}},
		ReceivedAt:       now,
	})
	if iphone.Class != BLEClassPhone || iphone.IsTracker {
		t.Fatalf("iPhone Nearby: got class=%q tracker=%v", iphone.Class, iphone.IsTracker)
	}

	// 5. Samsung SmartTag (Service UUID FD5A)
	smarttag := ParseBLEAdvertisement(RawBLEAdv{
		Address:      0x521122334455,
		RSSI:         -62,
		ServiceUUIDs: []string{"FD5A"},
		ReceivedAt:   now,
	})
	if smarttag.Class != BLEClassTracker || !smarttag.IsTracker || smarttag.Vendor != "Samsung" {
		t.Fatalf("SmartTag: got vendor=%q class=%q tracker=%v", smarttag.Vendor, smarttag.Class, smarttag.IsTracker)
	}

	// 6. Tile Tracker (Service UUID FEED)
	tile := ParseBLEAdvertisement(RawBLEAdv{
		Address:      0x541122334455,
		RSSI:         -70,
		ServiceUUIDs: []string{"FEED"},
		ReceivedAt:   now,
	})
	if tile.Class != BLEClassTracker || !tile.IsTracker || tile.Vendor != "Tile" {
		t.Fatalf("Tile: got vendor=%q class=%q tracker=%v", tile.Vendor, tile.Class, tile.IsTracker)
	}

	// 7. Xiaomi MiBeacon Smart Home (Service UUID FE95) + TxPower data section (0x0A)
	tx60 := int8(-60)
	xiaomi := ParseBLEAdvertisement(RawBLEAdv{
		Address:      0xA4C138112233,
		LocalName:    "LYWSD03MMC",
		RSSI:         -72,
		ServiceUUIDs: []string{"FE95"},
		DataSections: []BLEDataSection{{DataType: 0x0A, Data: []byte{byte(tx60)}}},
		ReceivedAt:   now,
	})
	if xiaomi.Class != BLEClassSmartHome || !xiaomi.HasTxPower || xiaomi.TxPower != -60 {
		t.Fatalf("Xiaomi MiBeacon: got class=%q hasTx=%v tx=%d", xiaomi.Class, xiaomi.HasTxPower, xiaomi.TxPower)
	}

	// 8. HID Peripheral (Service UUID 1812 + name MX Master 3S)
	mouse := ParseBLEAdvertisement(RawBLEAdv{
		Address:      0xC41122334455,
		LocalName:    "MX Master 3S",
		RSSI:         -48,
		ServiceUUIDs: []string{"1812"},
		ReceivedAt:   now,
	})
	if mouse.Class != BLEClassPeripheral || mouse.Name != "MX Master 3S" {
		t.Fatalf("HID Mouse: got class=%q name=%q", mouse.Class, mouse.Name)
	}

	// 9. Heart Rate Wearable (Service UUID 180D)
	watch := ParseBLEAdvertisement(RawBLEAdv{
		Address:      0x501122334466,
		RSSI:         -64,
		ServiceUUIDs: []string{"180D"},
		ReceivedAt:   now,
	})
	if watch.Class != BLEClassWearable {
		t.Fatalf("Wearable: got class=%q, want %q", watch.Class, BLEClassWearable)
	}

	// 10. Eddystone beacon via 128-bit Base UUID + truncated DataSections (0x0A len 0, 0x16 len 1)
	eddystone := ParseBLEAdvertisement(RawBLEAdv{
		Address:      0x501122334477,
		RSSI:         -68,
		ServiceUUIDs: []string{"{0000FEAA-0000-1000-8000-00805F9B34FB}"},
		DataSections: []BLEDataSection{
			{DataType: 0x0A, Data: nil},
			{DataType: 0x16, Data: []byte{0xAA}},
		},
		ReceivedAt: now,
	})
	if eddystone.Class != BLEClassBeacon || eddystone.HasTxPower || len(eddystone.Services) != 1 || eddystone.Services[0] != "FEAA" {
		t.Fatalf("Eddystone: got class=%q hasTx=%v svc=%v", eddystone.Class, eddystone.HasTxPower, eddystone.Services)
	}

	// 11. Google Fast Pair (FE9F), Google Nearby (FCF1), BTHome (FCD2 via 0x16 Service Data), Apple Handoff (0x0C), Tile by CompanyID (0x067C)
	fastPair := ParseBLEAdvertisement(RawBLEAdv{Address: 0x501122334478, RSSI: -65, ServiceUUIDs: []string{"FE9F"}, ReceivedAt: now})
	if fastPair.Vendor != "Google" || fastPair.Class != BLEClassAudio {
		t.Fatalf("FastPair: got vendor=%q class=%q", fastPair.Vendor, fastPair.Class)
	}
	nearby := ParseBLEAdvertisement(RawBLEAdv{Address: 0x501122334479, RSSI: -65, ServiceUUIDs: []string{"FCF1"}, ReceivedAt: now})
	if nearby.Vendor != "Google" || nearby.Class != BLEClassPhone {
		t.Fatalf("Google Nearby: got vendor=%q class=%q", nearby.Vendor, nearby.Class)
	}
	bthome := ParseBLEAdvertisement(RawBLEAdv{
		Address:      0x50112233447A,
		RSSI:         -70,
		DataSections: []BLEDataSection{{DataType: 0x16, Data: []byte{0xD2, 0xFC, 0x40, 0x02}}}, // LE 0xFCD2
		ReceivedAt:   now,
	})
	if bthome.Class != BLEClassSmartHome || len(bthome.Services) != 1 || bthome.Services[0] != "FCD2" {
		t.Fatalf("BTHome via 0x16: got class=%q svc=%v", bthome.Class, bthome.Services)
	}
	handoff := ParseBLEAdvertisement(RawBLEAdv{
		Address:          0x50112233447B,
		RSSI:             -60,
		ManufacturerData: []BLEManufacturerData{{CompanyID: 0x004C, Data: []byte{0x0C, 0x0E, 0x01}}},
		ReceivedAt:       now,
	})
	if handoff.Vendor != "Apple" || handoff.Class != BLEClassPhone {
		t.Fatalf("Handoff: got vendor=%q class=%q", handoff.Vendor, handoff.Class)
	}
	tileByCompany := ParseBLEAdvertisement(RawBLEAdv{
		Address:          0x50112233447C,
		RSSI:             -66,
		ManufacturerData: []BLEManufacturerData{{CompanyID: 0x067C, Data: []byte{0x01, 0x02}}},
		ReceivedAt:       now,
	})
	if !tileByCompany.IsTracker || tileByCompany.Vendor != "Tile" || tileByCompany.Class != BLEClassTracker {
		t.Fatalf("Tile by company ID: got tracker=%v vendor=%q class=%q", tileByCompany.IsTracker, tileByCompany.Vendor, tileByCompany.Class)
	}

	// 12. Pure LocalName heuristic (no UUIDs/company ID) + explicit WinRT BluetoothAddressType override
	jbl := ParseBLEAdvertisement(RawBLEAdv{
		Address:         0xC1125FC43A92, // bit 0x02 is 0, but WinRT explicitly says Random
		HasAddressType:  true,
		AddressIsRandom: true,
		LocalName:       "JBL Charge 5",
		RSSI:            -55,
		ReceivedAt:      now,
	})
	if jbl.Class != BLEClassAudio || !jbl.IsRandomAddr {
		t.Fatalf("JBL name heuristic + WinRT random flag: got class=%q rand=%v", jbl.Class, jbl.IsRandomAddr)
	}

	origLang := i18n.Mode()
	t.Cleanup(func() { i18n.SetMode(origLang) })

	// 13. DisplayTitle priority branches
	if got := jbl.DisplayTitle(); got != "JBL Charge 5" {
		t.Fatalf("DisplayTitle(name) got %q", got)
	}
	if got := airtag.DisplayTitle(); got != "Apple AirTag / FindMy" {
		t.Fatalf("DisplayTitle(hint) got %q", got)
	}
	vendorOnly := BLEDevice{Address: "00:11:22:33:44:55", Vendor: "Samsung", Class: BLEClassUnknown}
	i18n.SetMode(i18n.ModeRU)
	if got := vendorOnly.DisplayTitle(); got != "Samsung (BLE устройство)" {
		t.Fatalf("[RU] DisplayTitle(vendor) got %q", got)
	}
	i18n.SetMode(i18n.ModeEN)
	if got := vendorOnly.DisplayTitle(); got != "Samsung (BLE device)" {
		t.Fatalf("[EN] DisplayTitle(vendor) got %q", got)
	}

	// 14. Empty/minimal packet does not panic
	empty := ParseBLEAdvertisement(RawBLEAdv{Address: 0x001122334455, RSSI: -80, ReceivedAt: now})
	if empty.Class != BLEClassUnknown || empty.Address != "00:11:22:33:44:55" || empty.DisplayTitle() != "BLE 00:11:22:33:44:55" {
		t.Fatalf("Empty adv: got class=%q addr=%q title=%q", empty.Class, empty.Address, empty.DisplayTitle())
	}
}

func TestEstimateBLEDistanceMetersBoundaries(t *testing.T) {
	// Invalid RSSI boundaries: 0 and -116 return 0, while -115 is valid
	if d := EstimateBLEDistanceMeters(0, 0, false); d != 0 {
		t.Fatalf("RSSI=0 got %v, want 0", d)
	}
	if d := EstimateBLEDistanceMeters(-116, 0, false); d != 0 {
		t.Fatalf("RSSI=-116 got %v, want 0", d)
	}
	if d := EstimateBLEDistanceMeters(-115, 0, false); d != 45.0 {
		t.Fatalf("RSSI=-115 got %v, want 45.0", d)
	}
	// Exact 1 meter when RSSI == calibrated iBeacon TxPower (-59 dBm)
	d1 := EstimateBLEDistanceMeters(-59, -59, true)
	if math.Abs(d1-1.0) > 0.01 {
		t.Fatalf("RSSI==TxPower expected ~1.0 m, got %.3f", d1)
	}
	// Antenna GAP TxPower > -35 (+4 dBm => ref = +4 - 59 = -55 dBm, so RSSI -55 => 1.0 m)
	dGap := EstimateBLEDistanceMeters(-55, 4, true)
	if math.Abs(dGap-1.0) > 0.01 {
		t.Fatalf("GAP TxPower=+4 with RSSI=-55 expected ~1.0 m, got %.3f", dGap)
	}
	// Very strong signal clamped at min 0.3m
	dMin := EstimateBLEDistanceMeters(-20, -59, true)
	if dMin != 0.3 {
		t.Fatalf("Strong signal expected clamped 0.3m, got %.3f", dMin)
	}
	// Very weak signal clamped at max 45m
	dMax := EstimateBLEDistanceMeters(-110, -59, true)
	if dMax != 45.0 {
		t.Fatalf("Weak signal expected clamped 45.0m, got %.3f", dMax)
	}
	// Monotonicity: weaker RSSI => larger distance
	dNear := EstimateBLEDistanceMeters(-55, 0, false)
	dFar := EstimateBLEDistanceMeters(-82, 0, false)
	if dFar <= dNear {
		t.Fatalf("expected weaker RSSI distance %.2f > stronger %.2f", dFar, dNear)
	}
}

func TestBLEDeviceStoreMergeAndExpiry(t *testing.T) {
	store := newBLEDeviceStore()
	t0 := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	// Packet 1: Adv with manufacturer data (no name yet)
	store.ingest(RawBLEAdv{
		Address:          0x661122334455,
		RSSI:             -60,
		ManufacturerData: []BLEManufacturerData{{CompanyID: 0x004C, Data: []byte{0x07, 0x19, 0x01, 0x0E, 0x20}}},
		ReceivedAt:       t0,
	})
	// Packet 2: ScanResponse 1s later with LocalName and stronger RSSI (no manufacturer data)
	store.ingest(RawBLEAdv{
		Address:    0x661122334455,
		LocalName:  "AirPods (Надежда)",
		RSSI:       -54,
		ReceivedAt: t0.Add(1 * time.Second),
	})

	devs := store.snapshot(t0.Add(2 * time.Second))
	if len(devs) != 1 {
		t.Fatalf("expected 1 merged device, got %d", len(devs))
	}
	if devs[0].Name != "AirPods (Надежда)" || devs[0].Vendor != "Apple" || devs[0].Class != BLEClassAudio || devs[0].AdvCount != 2 {
		t.Fatalf("merged device lost fields: %+v", devs[0])
	}

	// Exact TTL boundary: at 35s after LastSeen (t0+1s => t0+36s) device is still present; at 35s+1ns it is evicted
	atBoundary := store.snapshot(t0.Add(1*time.Second + bleDeviceTTL))
	if len(atBoundary) != 1 {
		t.Fatalf("at exact TTL (35s) expected device kept, got %d", len(atBoundary))
	}
	expired := store.snapshot(t0.Add(1*time.Second + bleDeviceTTL + time.Nanosecond))
	if len(expired) != 0 {
		t.Fatalf("at TTL+1ns expected stale device evicted, got %d", len(expired))
	}
}

func TestBLEScannerLiveAndIdempotentStop(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	st := ScanBLEOnce(ctx, 2500*time.Millisecond)
	t.Logf("BLE live scan: available=%v running=%v status=%q err=%q devices=%d",
		st.Available, st.Running, st.StatusText, st.Error, len(st.Devices))
	if st.Running {
		t.Fatalf("ScanBLEOnce must return Running=false after stop, got true (status=%q)", st.StatusText)
	}
	if st.StatusText == "" {
		t.Fatalf("ScanBLEOnce must populate non-empty StatusText")
	}
	if !st.Available && st.Error == "" {
		t.Fatalf("when Bluetooth is unavailable, Error must explain why")
	}
	for i, d := range st.Devices {
		if i < 12 {
			t.Logf("  BLE[%d]: %s | addr=%s (rand=%v) | rssi=%d dBm (~%.1fm) | vendor=%q | class=%q | hint=%q | svc=%v | adv=%d",
				i, d.DisplayTitle(), d.Address, d.IsRandomAddr, d.RSSI, d.DistanceM, d.Vendor, d.Class, d.DeviceHint, d.Services, d.AdvCount)
		}
	}

	// Verify active Start -> double Stop leaves Running=false cleanly
	sc := NewBLEScanner(nil)
	if err := sc.Start(); err == nil {
		if !sc.Snapshot().Running {
			t.Fatalf("expected Running=true right after Start()")
		}
		sc.Stop()
		sc.Stop()
		if sc.Snapshot().Running {
			t.Fatalf("expected Running=false after double Stop()")
		}
	} else {
		sc.Stop()
		sc.Stop()
	}
}
