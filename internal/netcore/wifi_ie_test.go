package netcore

import (
	"encoding/binary"
	"testing"

	"hopglass/internal/i18n"
)

func buildTLV(id byte, payload []byte) []byte {
	out := make([]byte, 2+len(payload))
	out[0] = id
	out[1] = byte(len(payload))
	copy(out[2:], payload)
	return out
}

func buildWPSTLV(attr uint16, val string) []byte {
	b := make([]byte, 4+len(val))
	binary.BigEndian.PutUint16(b[0:2], attr)
	binary.BigEndian.PutUint16(b[2:4], uint16(len(val)))
	copy(b[4:], val)
	return b
}

func buildRSNIE(akmTypes ...byte) []byte {
	// Version(2) + GroupCipher(4) + PairwiseCount(2) + Pairwise(4) + AKMCount(2) + AKMs(4*N)
	p := make([]byte, 0, 14+4*len(akmTypes))
	p = append(p, 0x01, 0x00)             // version 1
	p = append(p, 0x00, 0x0F, 0xAC, 0x04) // CCMP group
	p = append(p, 0x01, 0x00)             // 1 pairwise
	p = append(p, 0x00, 0x0F, 0xAC, 0x04) // CCMP pairwise
	p = append(p, byte(len(akmTypes)), 0x00)
	for _, t := range akmTypes {
		p = append(p, 0x00, 0x0F, 0xAC, t)
	}
	return buildTLV(48, p)
}

func TestParseWifiIEsSecurityVariants(t *testing.T) {
	// 1. Open network (Privacy bit 0x0010 = 0)
	open := ParseWifiIEs(0x0001, nil)
	if open.Security != "Open" {
		t.Fatalf("Open network: got Security=%q, want %q", open.Security, "Open")
	}
	if open.ChannelWidthMHz != 20 {
		t.Fatalf("Default width: got %d, want 20", open.ChannelWidthMHz)
	}
	if open.HasQBSS {
		t.Fatalf("Empty IE must not report HasQBSS=true")
	}

	// 2. WEP (Privacy bit set, no RSN/WPA IE)
	wep := ParseWifiIEs(0x0011, nil)
	if wep.Security != "WEP" {
		t.Fatalf("WEP network: got Security=%q, want %q", wep.Security, "WEP")
	}

	// 3. WPA1 Vendor IE (00:50:F2:01)
	wpa1 := ParseWifiIEs(0x0011, buildTLV(221, []byte{0x00, 0x50, 0xF2, 0x01, 0x01, 0x00}))
	if wpa1.Security != "WPA" {
		t.Fatalf("WPA1: got Security=%q, want %q", wpa1.Security, "WPA")
	}

	// 4. WPA2-Personal (AKM 2)
	wpa2 := ParseWifiIEs(0x0011, buildRSNIE(2))
	if wpa2.Security != "WPA2" {
		t.Fatalf("WPA2: got Security=%q, want %q", wpa2.Security, "WPA2")
	}

	// 5. WPA2/WPA3 Transition (AKM 2 + 8)
	trans := ParseWifiIEs(0x0011, buildRSNIE(2, 8))
	if trans.Security != "WPA2/WPA3" {
		t.Fatalf("WPA2/WPA3: got Security=%q, want %q", trans.Security, "WPA2/WPA3")
	}

	// 6. WPA3-Personal (AKM 8 SAE)
	wpa3 := ParseWifiIEs(0x0011, buildRSNIE(8))
	if wpa3.Security != "WPA3" {
		t.Fatalf("WPA3: got Security=%q, want %q", wpa3.Security, "WPA3")
	}

	// 7. Enterprise (AKM 1 802.1X)
	ent := ParseWifiIEs(0x0011, buildRSNIE(1))
	if ent.Security != "Enterprise" {
		t.Fatalf("Enterprise: got Security=%q, want %q", ent.Security, "Enterprise")
	}
}

func TestParseWifiIEsChannelWidths(t *testing.T) {
	// HT Operation (IE 61): secondary channel offset above (1) => 40 MHz
	ht40 := make([]byte, 22)
	ht40[0] = 6 // primary channel
	ht40[1] = 1 // SCA (+1)
	d40 := ParseWifiIEs(0x0011, buildTLV(61, ht40))
	if d40.ChannelWidthMHz != 40 {
		t.Fatalf("HT40: got %d MHz, want 40", d40.ChannelWidthMHz)
	}

	// VHT Operation (IE 192): channelWidth=1 => 80 MHz
	vht80 := []byte{1, 42, 0, 0, 0}
	d80 := ParseWifiIEs(0x0011, buildTLV(192, vht80))
	if d80.ChannelWidthMHz != 80 {
		t.Fatalf("VHT80: got %d MHz, want 80", d80.ChannelWidthMHz)
	}

	// VHT Operation Wave 2 160 MHz (channelWidth=1, ccfs0=42, ccfs1=50, diff=8)
	vht160w2 := []byte{1, 42, 50, 0, 0}
	d160w2 := ParseWifiIEs(0x0011, buildTLV(192, vht160w2))
	if d160w2.ChannelWidthMHz != 160 {
		t.Fatalf("VHT160 Wave2: got %d MHz, want 160", d160w2.ChannelWidthMHz)
	}

	// VHT Operation direct 160 MHz (channelWidth=2)
	vht160 := []byte{2, 50, 0, 0, 0}
	d160 := ParseWifiIEs(0x0011, buildTLV(192, vht160))
	if d160.ChannelWidthMHz != 160 {
		t.Fatalf("VHT160: got %d MHz, want 160", d160.ChannelWidthMHz)
	}

	// HE Operation (IE 255, ExtID 36) with 6 GHz Operation Info Present (bit 17 = byte2 bit1 = 0x02),
	// control byte bits 0..1 = 2 (80 MHz)
	he80 := []byte{
		36,               // ExtID = HE Operation
		0x00, 0x00, 0x02, // HE Op Params: bit 17 set (6 GHz Op Info Present)
		0x01,       // BSS Color
		0xFC, 0xFF, // Basic HE-MCS/NSS
		37,   // 6 GHz Primary Channel
		0x02, // 6 GHz Control: width = 2 (80 MHz)
	}
	dHE80 := ParseWifiIEs(0x0011, buildTLV(255, he80))
	if dHE80.ChannelWidthMHz != 80 {
		t.Fatalf("HE 6GHz 80MHz: got %d MHz, want 80", dHE80.ChannelWidthMHz)
	}

	// EHT Operation (IE 255, ExtID 106): opParams bit 0 = 1 (OpInfo present), control bits 0..2 = 4 (320 MHz)
	eht320 := []byte{
		106,        // ExtID = EHT Operation
		0x01,       // EHT Op Params: Op Info Present
		0, 0, 0, 0, // Basic EHT-MCS/NSS set (4 bytes)
		0x04, // EHT Op Info Control: channel width = 4 (320 MHz)
		31, 63,
	}
	d320 := ParseWifiIEs(0x0011, buildTLV(255, eht320))
	if d320.ChannelWidthMHz != 320 {
		t.Fatalf("EHT320: got %d MHz, want 320", d320.ChannelWidthMHz)
	}
}

func TestParseWifiIEsWPSQBSSAndDroneID(t *testing.T) {
	// WPS Vendor IE (00:50:F2:04) with Manufacturer, Model Name, Model Number
	wpsPayload := []byte{0x00, 0x50, 0xF2, 0x04}
	wpsPayload = append(wpsPayload, buildWPSTLV(0x1021, "Keenetic")...)
	wpsPayload = append(wpsPayload, buildWPSTLV(0x1023, "Keenetic Giga")...)
	wpsPayload = append(wpsPayload, buildWPSTLV(0x1024, "KN-1011")...)

	// QBSS Load IE (#11): 14 clients (0x000E LE), util 128/255 (~50%), admission 0
	qbssPayload := []byte{0x0E, 0x00, 128, 0x00, 0x00}

	// Open Drone ID ASTM F3411 Vendor IE (FA:0B:BC:0D)
	// Counter(1) + BasicID message (25 bytes): msgType/proto=0x02, idType/uaType=0x12, 20-byte UAS ID, 3 reserved
	droneMsg := make([]byte, 25)
	droneMsg[0] = 0x02 // MessageType 0 (Basic ID), ProtoVersion 2
	droneMsg[1] = 0x12 // Serial Number, Helicopter/Multirotor
	copy(droneMsg[2:22], "1581F45T220100123456")
	dronePayload := append([]byte{0xFA, 0x0B, 0xBC, 0x0D, 0x01}, droneMsg...)

	var all []byte
	all = append(all, buildRSNIE(2, 8)...)
	all = append(all, buildTLV(221, wpsPayload)...)
	all = append(all, buildTLV(11, qbssPayload)...)
	all = append(all, buildTLV(221, dronePayload)...)

	d := ParseWifiIEs(0x0011, all)
	if !d.WPSEnabled {
		t.Fatalf("expected WPSEnabled=true")
	}
	if d.DeviceModel != "Keenetic Giga KN-1011" {
		t.Fatalf("DeviceModel got %q, want %q", d.DeviceModel, "Keenetic Giga KN-1011")
	}
	if !d.HasQBSS || d.StationCount != 14 || d.ChannelUtilPct != 50 {
		t.Fatalf("QBSS got has=%v sta=%d util=%d, want true/14/50", d.HasQBSS, d.StationCount, d.ChannelUtilPct)
	}
	if !d.IsDroneRemoteID || d.DroneID != "1581F45T220100123456" {
		t.Fatalf("DroneID got flag=%v id=%q, want true/1581F45T220100123456", d.IsDroneRemoteID, d.DroneID)
	}

	// Open Drone ID Message Pack (0xF) containing a Basic ID message
	packBody := []byte{0xFA, 0x0B, 0xBC, 0x0D, 0x02, 0xF2, 25, 1}
	packBody = append(packBody, droneMsg...)
	dp := ParseWifiIEs(0x0011, buildTLV(221, packBody))
	if !dp.IsDroneRemoteID || dp.DroneID != "1581F45T220100123456" {
		t.Fatalf("Drone Message Pack got flag=%v id=%q, want true/1581F45T220100123456", dp.IsDroneRemoteID, dp.DroneID)
	}

	// Zero-client QBSS must still set HasQBSS=true (distinguishing 0 clients from missing IE)
	zeroQBSS := ParseWifiIEs(0x0011, buildTLV(11, []byte{0, 0, 0, 0, 0}))
	if !zeroQBSS.HasQBSS || zeroQBSS.StationCount != 0 || zeroQBSS.ChannelUtilPct != 0 {
		t.Fatalf("Zero QBSS got has=%v sta=%d util=%d, want true/0/0", zeroQBSS.HasQBSS, zeroQBSS.StationCount, zeroQBSS.ChannelUtilPct)
	}
}

func TestParseWifiIEsMalformedInputsNeverPanic(t *testing.T) {
	cases := [][]byte{
		{},
		{48},                      // truncated header
		{48, 50, 0x01, 0x00},      // length exceeds remaining buffer
		{11, 3, 0x01, 0x02, 0x03}, // truncated QBSS (needs 5 bytes)
		{221, 6, 0x00, 0x50, 0xF2, 0x04, 0x10, 0x21}, // truncated WPS TLV
		{255, 0},       // empty extension IE
		{61, 1, 0x06},  // truncated HT Operation
		{192, 1, 0x01}, // truncated VHT Operation
	}
	for i, buf := range cases {
		d := ParseWifiIEs(0x0011, buf)
		if d.ChannelWidthMHz != 20 {
			t.Fatalf("case %d: expected fallback width 20, got %d", i, d.ChannelWidthMHz)
		}
		if d.HasQBSS {
			t.Fatalf("case %d: malformed IE must not set HasQBSS", i)
		}
	}
}

func TestClassifyWifiDeviceAndMACVendor(t *testing.T) {
	cases := []struct {
		name   string
		ap     WifiAP
		vendor string
		want   WifiDeviceClass
	}{
		{"Drone by RemoteID", WifiAP{SSID: "UnknownAP", IsDroneRemoteID: true}, "", WifiClassDrone},
		{"Drone by OUI", WifiAP{SSID: "MyFly", BSSID: "60:60:1F:11:22:33"}, LookupMACVendor("60:60:1F:11:22:33"), WifiClassDrone},
		{"Drone by SSID", WifiAP{SSID: "DJI-Mavic3-4A21"}, "", WifiClassDrone},
		{"Camera by SSID", WifiAP{SSID: "70mai_d06_a89b"}, "", WifiClassCamera},
		{"Camera by OUI", WifiAP{SSID: "CAM_01", BSSID: "44:19:B6:00:11:22"}, LookupMACVendor("44:19:B6:00:11:22"), WifiClassCamera},
		{"Printer Wi-Fi Direct", WifiAP{SSID: "DIRECT-5B-HP LaserJet M110"}, "", WifiClassPrinterTV},
		{"Smart TV", WifiAP{SSID: "[TV] Samsung QLED 55"}, "", WifiClassPrinterTV},
		{"Phone hotspot", WifiAP{SSID: "iPhone (Данил)"}, "", WifiClassPhoneHotspot},
		{"IoT ESP32", WifiAP{SSID: "ESP_8F221A", BSSID: "24:0A:C4:11:22:33"}, LookupMACVendor("24:0A:C4:11:22:33"), WifiClassIoT},
		{"Hidden AP", WifiAP{SSID: "<Скрытая сеть>"}, "", WifiClassHidden},
		{"Hidden AP EN", WifiAP{SSID: "<Hidden network>"}, "", WifiClassHidden},
		{"Regular router", WifiAP{SSID: "Home_5G", BSSID: "50:FF:20:11:22:33"}, LookupMACVendor("50:FF:20:11:22:33"), WifiClassRouter},
	}
	for _, tc := range cases {
		got := ClassifyWifiDevice(tc.ap, tc.vendor)
		if got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}

	origLang := i18n.Mode()
	t.Cleanup(func() { i18n.SetMode(origLang) })
	i18n.SetMode(i18n.ModeRU)
	if got := WifiClassDrone.Label(); got != "Дрон" {
		t.Fatalf("[RU] WifiClassDrone.Label() = %q", got)
	}
	i18n.SetMode(i18n.ModeEN)
	if got := WifiClassDrone.Label(); got != "Drone" {
		t.Fatalf("[EN] WifiClassDrone.Label() = %q", got)
	}
}

func TestAnalyzeChannels6GHzAndWidthOverlap(t *testing.T) {
	st := WifiStatus{
		Available:      true,
		Connected:      true,
		CurrentBand:    "6 GHz",
		CurrentChannel: 37,
		CurrentFreqMHz: 6135,
		APs: []WifiAP{
			{SSID: "My6E", BSSID: "AA:BB:CC:00:00:01", Band: "6 GHz", Channel: 37, FrequencyMHz: 6135, RSSI: -48, ChannelWidthMHz: 160, IsCurrent: true},
			{SSID: "Neighbor6E_1", BSSID: "AA:BB:CC:00:00:02", Band: "6 GHz", Channel: 37, FrequencyMHz: 6135, RSSI: -52, ChannelWidthMHz: 160},
			{SSID: "Neighbor6E_2", BSSID: "AA:BB:CC:00:00:03", Band: "6 GHz", Channel: 37, FrequencyMHz: 6135, RSSI: -55, ChannelWidthMHz: 80},
			{SSID: "Wide24", BSSID: "AA:BB:CC:00:00:04", Band: "2.4 GHz", Channel: 6, FrequencyMHz: 2437, RSSI: -50, ChannelWidthMHz: 40},
		},
	}
	analyzeChannels(&st)

	if len(st.Channels6) != 15 {
		t.Fatalf("expected 15 PSC channels in Channels6, got %d", len(st.Channels6))
	}
	if st.RecommendedBand != "6 GHz" {
		t.Fatalf("RecommendedBand got %q, want 6 GHz", st.RecommendedBand)
	}
	if !st.Congested || st.RecommendedCh != 5 {
		t.Fatalf("expected 6 GHz ch 37 congested and best ch 5, got congested=%v rec=%d", st.Congested, st.RecommendedCh)
	}
	// Verify wide 40 MHz 2.4 GHz AP on ch 6 penalizes ch 10 (diff=4 <= 5) and NOT ch 12 (diff=6 > 5)
	if got := st.Channels24[9].OverlapCnt; got != 1 {
		t.Fatalf("ch 10 OverlapCnt got %d, want 1", got)
	}
	if got := st.Channels24[11].OverlapCnt; got != 0 {
		t.Fatalf("ch 12 OverlapCnt got %d, want 0", got)
	}

	// 5 GHz wide 80 MHz neighbor overlap on ch 40 must count toward ch 36 congestion & neighbor count
	st5 := WifiStatus{
		Available:      true,
		Connected:      true,
		CurrentBand:    "5 GHz",
		CurrentChannel: 36,
		APs: []WifiAP{
			{SSID: "Home5", BSSID: "AA:BB:CC:10:00:01", Band: "5 GHz", Channel: 36, RSSI: -48, ChannelWidthMHz: 80, IsCurrent: true},
			{SSID: "N1", BSSID: "AA:BB:CC:10:00:02", Band: "5 GHz", Channel: 40, RSSI: -45, ChannelWidthMHz: 80},
			{SSID: "N2", BSSID: "AA:BB:CC:10:00:03", Band: "5 GHz", Channel: 44, RSSI: -45, ChannelWidthMHz: 80},
			{SSID: "N3", BSSID: "AA:BB:CC:10:00:04", Band: "5 GHz", Channel: 48, RSSI: -45, ChannelWidthMHz: 80},
		},
	}
	analyzeChannels(&st5)
	if !st5.Congested {
		t.Fatalf("expected 5 GHz ch 36 congested by three 80 MHz neighbors (load=%d)", st5.Channels5[0].LoadScore)
	}
	if st5.Channels5[0].OverlapCnt != 3 {
		t.Fatalf("ch 36 OverlapCnt got %d, want 3", st5.Channels5[0].OverlapCnt)
	}
	if st5.RecommendedCh != 149 {
		t.Fatalf("expected non-DFS free ch 149 recommended, got %d", st5.RecommendedCh)
	}

	// Non-PSC 6 GHz channel (ch 33) must still compute congestion directly
	stNonPSC := WifiStatus{
		Available:      true,
		Connected:      true,
		CurrentBand:    "6 GHz",
		CurrentChannel: 33,
		APs: []WifiAP{
			{SSID: "Mine", BSSID: "AA:BB:CC:20:00:01", Band: "6 GHz", Channel: 33, RSSI: -50, IsCurrent: true},
			{SSID: "Busy1", BSSID: "AA:BB:CC:20:00:02", Band: "6 GHz", Channel: 33, RSSI: -48},
			{SSID: "Busy2", BSSID: "AA:BB:CC:20:00:03", Band: "6 GHz", Channel: 33, RSSI: -48},
		},
	}
	analyzeChannels(&stNonPSC)
	if !stNonPSC.Congested || stNonPSC.RecommendedCh != 5 {
		t.Fatalf("non-PSC 6 GHz ch 33 expected congested=true rec=5, got congested=%v rec=%d", stNonPSC.Congested, stNonPSC.RecommendedCh)
	}

	// Empty APs and idempotent repeated call must reset Congested cleanly
	stNonPSC.APs = nil
	analyzeChannels(&stNonPSC)
	if stNonPSC.Congested {
		t.Fatalf("repeated analyzeChannels with empty APs must reset Congested=false")
	}
}
