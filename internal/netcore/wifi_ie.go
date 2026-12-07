package netcore

import (
	"encoding/binary"
	"strings"

	"hopglass/internal/i18n"
)

// WifiDeviceClass classifies the likely device category behind a Wi-Fi access point / beacon.
type WifiDeviceClass string

const (
	WifiClassRouter       WifiDeviceClass = "Роутер"
	WifiClassDrone        WifiDeviceClass = "Дрон"
	WifiClassCamera       WifiDeviceClass = "Камера / Рег."
	WifiClassPrinterTV    WifiDeviceClass = "Принтер / ТВ"
	WifiClassPhoneHotspot WifiDeviceClass = "Телефон-модем"
	WifiClassIoT          WifiDeviceClass = "Умный дом / IoT"
	WifiClassHidden       WifiDeviceClass = "Скрытая сеть"
)

// Label returns the localized display name of the Wi-Fi device class.
func (c WifiDeviceClass) Label() string {
	switch c {
	case WifiClassRouter:
		return i18n.T("Роутер", "Router")
	case WifiClassDrone:
		return i18n.T("Дрон", "Drone")
	case WifiClassCamera:
		return i18n.T("Камера / Рег.", "Camera / DVR")
	case WifiClassPrinterTV:
		return i18n.T("Принтер / ТВ", "Printer / TV")
	case WifiClassPhoneHotspot:
		return i18n.T("Телефон-модем", "Phone Hotspot")
	case WifiClassIoT:
		return i18n.T("Умный дом / IoT", "Smart Home / IoT")
	case WifiClassHidden:
		return i18n.T("Скрытая сеть", "Hidden network")
	default:
		return string(c)
	}
}

// String implements fmt.Stringer returning the localized class label.
func (c WifiDeviceClass) String() string {
	return c.Label()
}

// HiddenSSIDLabel returns the localized display placeholder for hidden Wi-Fi networks.
func HiddenSSIDLabel() string {
	return i18n.T("<Скрытая сеть>", "<Hidden network>")
}

func isHiddenSSIDLabel(ssid string) bool {
	return ssid == "" || ssid == "<Скрытая сеть>" || ssid == "<Hidden network>"
}

// WifiIEDetails contains parsed metadata extracted from IEEE 802.11 Information Elements.
type WifiIEDetails struct {
	ChannelWidthMHz int
	Security        string // "Open", "WEP", "WPA", "WPA2", "WPA2/WPA3", "WPA3", "Enterprise"
	WPSEnabled      bool
	DeviceModel     string
	HasQBSS         bool
	StationCount    int
	ChannelUtilPct  int // 0..100
	IsDroneRemoteID bool
	DroneID         string
}

const (
	capPrivacyBit = 0x0010

	ieIDQBSSLoad     = 11
	ieIDRSN          = 48
	ieIDHTOperation  = 61
	ieIDVHTOperation = 192
	ieIDVendorSpec   = 221
	ieIDExtension    = 255

	ieExtHEOperation  = 36
	ieExtEHTOperation = 106
)

// ParseWifiIEs parses raw IEEE 802.11 Information Elements from WLAN_BSS_ENTRY along with
// CapabilityInformation. Malformed or truncated elements are ignored safely without panicking.
func ParseWifiIEs(capInfo uint16, ieBytes []byte) WifiIEDetails {
	d := WifiIEDetails{
		ChannelWidthMHz: 20,
	}

	var hasRSN, hasWPA1, hasPSK, hasSAE, hasEnterprise bool

	off := 0
	for off+2 <= len(ieBytes) {
		id := ieBytes[off]
		length := int(ieBytes[off+1])
		off += 2
		if off+length > len(ieBytes) {
			break
		}
		payload := ieBytes[off : off+length]
		off += length

		switch id {
		case ieIDQBSSLoad:
			if len(payload) >= 5 {
				d.HasQBSS = true
				d.StationCount = int(binary.LittleEndian.Uint16(payload[0:2]))
				d.ChannelUtilPct = int(payload[2]) * 100 / 255
			}

		case ieIDRSN:
			hasRSN = true
			psk, sae, ent := parseRSNAKMs(payload)
			hasPSK = hasPSK || psk
			hasSAE = hasSAE || sae
			hasEnterprise = hasEnterprise || ent

		case ieIDHTOperation:
			// Byte 1 bits 0..1: Secondary Channel Offset (1 = above, 3 = below => 40 MHz)
			if len(payload) >= 2 {
				secOffset := payload[1] & 0x03
				if (secOffset == 1 || secOffset == 3) && d.ChannelWidthMHz < 40 {
					d.ChannelWidthMHz = 40
				}
			}

		case ieIDVHTOperation:
			if len(payload) >= 3 {
				cw := payload[0]
				ccfs0 := int(payload[1])
				ccfs1 := int(payload[2])
				switch cw {
				case 1:
					w := 80
					if ccfs1 != 0 {
						diff := ccfs1 - ccfs0
						if diff < 0 {
							diff = -diff
						}
						if diff == 8 {
							w = 160
						}
					}
					if d.ChannelWidthMHz < w {
						d.ChannelWidthMHz = w
					}
				case 2, 3:
					if d.ChannelWidthMHz < 160 {
						d.ChannelWidthMHz = 160
					}
				}
			}

		case ieIDExtension:
			if len(payload) < 1 {
				continue
			}
			extID := payload[0]
			extBody := payload[1:]
			switch extID {
			case ieExtHEOperation:
				// HE Operation Parameters (3 bytes) + BSS Color (1 byte) + Basic HE-MCS (2 bytes) = 6 bytes minimum
				if len(extBody) >= 6 {
					opParams := uint32(extBody[0]) | uint32(extBody[1])<<8 | uint32(extBody[2])<<16
					// Bit 17 = 6 GHz Operation Information Present
					if (opParams & (1 << 17)) != 0 {
						idx := 6
						if (opParams & (1 << 14)) != 0 { // VHT Operation Info present (+3 bytes)
							idx += 3
						}
						if (opParams & (1 << 15)) != 0 { // Max Co-Hosted BSSID (+1 byte)
							idx++
						}
						if idx+2 <= len(extBody) {
							ctrl := extBody[idx+1] & 0x03
							w := 20 << ctrl // 0->20, 1->40, 2->80, 3->160
							if d.ChannelWidthMHz < w {
								d.ChannelWidthMHz = w
							}
						}
					}
				}
			case ieExtEHTOperation:
				// EHT Op Params (1 byte) + Basic EHT-MCS (4 bytes) + optional EHT Op Info (control byte bits 0..2)
				if len(extBody) >= 6 && (extBody[0]&0x01) != 0 {
					ctrl := extBody[5] & 0x07
					var w int
					switch ctrl {
					case 0:
						w = 20
					case 1:
						w = 40
					case 2:
						w = 80
					case 3:
						w = 160
					case 4:
						w = 320
					}
					if d.ChannelWidthMHz < w {
						d.ChannelWidthMHz = w
					}
				}
			}

		case ieIDVendorSpec:
			if len(payload) < 4 {
				continue
			}
			// Microsoft WPA1 OUI 00:50:F2:01
			if payload[0] == 0x00 && payload[1] == 0x50 && payload[2] == 0xF2 && payload[3] == 0x01 {
				hasWPA1 = true
			}
			// Microsoft WPS OUI 00:50:F2:04
			if payload[0] == 0x00 && payload[1] == 0x50 && payload[2] == 0xF2 && payload[3] == 0x04 {
				d.WPSEnabled = true
				if model := parseWPSModel(payload[4:]); model != "" {
					d.DeviceModel = model
				}
			}
			// Open Drone ID ASTM F3411 / ASD-STAN OUI FA:0B:BC type 0x0D
			if payload[0] == 0xFA && payload[1] == 0x0B && payload[2] == 0xBC && payload[3] == 0x0D {
				d.IsDroneRemoteID = true
				if uid := parseOpenDroneID(payload[4:]); uid != "" {
					d.DroneID = uid
				}
			}
		}
	}

	// Derive security label with clear priority
	switch {
	case hasRSN:
		switch {
		case hasEnterprise && !hasPSK && !hasSAE:
			d.Security = "Enterprise"
		case hasSAE && hasPSK:
			d.Security = "WPA2/WPA3"
		case hasSAE:
			d.Security = "WPA3"
		case hasPSK:
			d.Security = "WPA2"
		default:
			d.Security = "WPA2"
		}
	case hasWPA1:
		d.Security = "WPA"
	case (capInfo & capPrivacyBit) != 0:
		d.Security = "WEP"
	default:
		d.Security = "Open"
	}

	return d
}

func parseRSNAKMs(b []byte) (hasPSK, hasSAE, hasEnterprise bool) {
	// Version(2) + GroupCipher(4) + PairwiseCount(2)
	if len(b) < 8 {
		return
	}
	pwCount := int(binary.LittleEndian.Uint16(b[6:8]))
	off := 8 + pwCount*4
	if off+2 > len(b) {
		return
	}
	akmCount := int(binary.LittleEndian.Uint16(b[off : off+2]))
	off += 2
	for i := 0; i < akmCount && off+4 <= len(b); i++ {
		if b[off] == 0x00 && b[off+1] == 0x0F && b[off+2] == 0xAC {
			switch b[off+3] {
			case 1, 3, 5, 11, 12, 13: // 802.1X / FT-802.1X / SHA256 / Suite-B
				hasEnterprise = true
			case 2, 4, 6: // PSK / FT-PSK / PSK-SHA256
				hasPSK = true
			case 8, 9, 18, 24: // SAE / FT-SAE / OWE / SAE-EXT-KEY
				hasSAE = true
			}
		}
		off += 4
	}
	return
}

func parseWPSModel(b []byte) string {
	var manuf, modelName, modelNum, devName string
	off := 0
	for off+4 <= len(b) {
		attrType := binary.BigEndian.Uint16(b[off : off+2])
		attrLen := int(binary.BigEndian.Uint16(b[off+2 : off+4]))
		off += 4
		if off+attrLen > len(b) {
			break
		}
		val := cleanPrintableASCII(b[off : off+attrLen])
		off += attrLen
		switch attrType {
		case 0x1021:
			manuf = val
		case 0x1023:
			modelName = val
		case 0x1024:
			modelNum = val
		case 0x1011:
			devName = val
		}
	}

	// Build concise deduplicated model string
	var parts []string
	addPart := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || strings.EqualFold(s, "none") || strings.EqualFold(s, "unknown") {
			return
		}
		low := strings.ToLower(s)
		for i, existing := range parts {
			exLow := strings.ToLower(existing)
			if strings.Contains(exLow, low) {
				return
			}
			if strings.Contains(low, exLow) {
				parts[i] = s
				return
			}
		}
		parts = append(parts, s)
	}

	addPart(manuf)
	addPart(modelName)
	addPart(modelNum)
	if len(parts) == 0 {
		addPart(devName)
	}
	return strings.Join(parts, " ")
}

func parseOpenDroneID(b []byte) string {
	// Byte 0 is counter; followed by one or more 25-byte ODID messages (or message pack 0xF).
	if len(b) < 26 {
		return ""
	}
	msg := b[1:]
	msgType := msg[0] >> 4
	if msgType == 0x0 { // Basic ID
		return cleanPrintableASCII(msg[2:22])
	}
	if msgType == 0xF && len(msg) >= 3 { // Message Pack: header(1) + msgSize(1) + msgCount(1)
		mSize := int(msg[1])
		mCount := int(msg[2])
		if mSize == 25 {
			off := 3
			for i := 0; i < mCount && off+25 <= len(msg); i++ {
				if (msg[off] >> 4) == 0x0 {
					return cleanPrintableASCII(msg[off+2 : off+22])
				}
				off += 25
			}
		}
	}
	return ""
}

func cleanPrintableASCII(raw []byte) string {
	var sb strings.Builder
	for _, c := range raw {
		if c == 0 {
			break
		}
		if c >= 0x20 && c <= 0x7E {
			sb.WriteByte(c)
		}
	}
	return strings.TrimSpace(sb.String())
}

// ClassifyWifiDevice infers the likely device class from Beacon IE metadata, SSID, BSSID, and vendor.
func ClassifyWifiDevice(ap WifiAP, vendor string) WifiDeviceClass {
	ssidLow := strings.ToLower(strings.TrimSpace(ap.SSID))
	vendorLow := strings.ToLower(strings.TrimSpace(vendor))
	modelLow := strings.ToLower(strings.TrimSpace(ap.DeviceModel))
	combined := ssidLow + " " + modelLow

	// 1. Drones (highest priority — safety / airspace awareness)
	if ap.IsDroneRemoteID ||
		vendorLow == "dji" || vendorLow == "autel" || vendorLow == "parrot" ||
		hasAnyPrefix(ssidLow, "dji-", "dji_", "tello-", "spark-", "mavic", "phantom", "autel-", "anafi", "bebop", "skydio") {
		return WifiClassDrone
	}

	// 2. Cameras & dashcams
	if vendorLow == "hikvision" || vendorLow == "dahua" ||
		hasAnySubstring(combined, "70mai", "viofo", "hikvision", "dahua", "ezviz", "dashcam", "cardv", "nvt_cardv", "yi_", "actioncam", "gopro", "insta360", "tapo_cam", "ipcam", "ipc-") {
		return WifiClassCamera
	}

	// 3. Printers, Smart TVs & Wi-Fi Direct devices
	if strings.HasPrefix(ssidLow, "direct-") ||
		vendorLow == "hp" || vendorLow == "canon" || vendorLow == "epson" || vendorLow == "brother" ||
		hasAnySubstring(combined, "laserjet", "deskjet", "officejet", "printer", "hp-print", "hp-setup", "epson", "canon_", "bravia", "samsungtv", "[tv]", "lgwebos", "webos", "chromecast", "airprint") {
		return WifiClassPrinterTV
	}

	// 4. Smart home & IoT modules
	if vendorLow == "espressif" || vendorLow == "tuya" || vendorLow == "shelly" ||
		hasAnyPrefix(ssidLow, "esp_", "esp-", "tuya", "smartlife", "shelly", "tasmota", "yeelight", "zhimi-", "roborock", "miio", "sonoff", "aqara", "lumi-", "midea_", "haier_") {
		return WifiClassIoT
	}

	// 5. Mobile phone hotspots
	if hasAnySubstring(ssidLow, "iphone", "androidap", "galaxy ", "pixel ", "redmi", "poco ", "honor ", "oneplus", "realme", "ipad", "телефон", "hotspot") {
		return WifiClassPhoneHotspot
	}

	// 6. Hidden SSID (when no specific vendor/signature above matched)
	if isHiddenSSIDLabel(ap.SSID) {
		return WifiClassHidden
	}

	return WifiClassRouter
}

func hasAnyPrefix(s string, prefixes ...string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func hasAnySubstring(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}
