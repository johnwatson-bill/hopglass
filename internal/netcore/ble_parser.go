package netcore

import (
	"encoding/binary"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"time"

	"hopglass/internal/i18n"
)

// BLEDeviceClass categorizes discovered Bluetooth Low Energy devices.
type BLEDeviceClass string

const (
	BLEClassTracker    BLEDeviceClass = "Трекер / Метка"
	BLEClassPhone      BLEDeviceClass = "Смартфон / ПК"
	BLEClassAudio      BLEDeviceClass = "Аудио / Наушники"
	BLEClassWearable   BLEDeviceClass = "Часы / Браслет"
	BLEClassSmartHome  BLEDeviceClass = "Умный дом / Датчик"
	BLEClassPeripheral BLEDeviceClass = "Периферия (HID)"
	BLEClassBeacon     BLEDeviceClass = "Радиомаяк"
	BLEClassUnknown    BLEDeviceClass = "BLE устройство"
)

// Label returns the localized display name of the BLE device class.
func (c BLEDeviceClass) Label() string {
	switch c {
	case BLEClassTracker:
		return i18n.T("Трекер / Метка", "Tracker / Tag")
	case BLEClassPhone:
		return i18n.T("Смартфон / ПК", "Phone / PC")
	case BLEClassAudio:
		return i18n.T("Аудио / Наушники", "Audio / Headphones")
	case BLEClassWearable:
		return i18n.T("Часы / Браслет", "Watch / Band")
	case BLEClassSmartHome:
		return i18n.T("Умный дом / Датчик", "Smart Home / Sensor")
	case BLEClassPeripheral:
		return i18n.T("Периферия (HID)", "Peripheral (HID)")
	case BLEClassBeacon:
		return i18n.T("Радиомаяк", "Beacon")
	case BLEClassUnknown:
		return i18n.T("BLE устройство", "BLE device")
	default:
		return string(c)
	}
}

// String implements fmt.Stringer returning the localized class label.
func (c BLEDeviceClass) String() string {
	return c.Label()
}

// BLEManufacturerData represents one Bluetooth SIG Manufacturer Specific Data block.
type BLEManufacturerData struct {
	CompanyID uint16
	Data      []byte
}

// BLEDataSection represents one raw GAP Advertising Data section (e.g. 0x0A TxPower, 0x16 Service Data).
type BLEDataSection struct {
	DataType byte
	Data     []byte
}

// RawBLEAdv holds raw fields extracted from a Windows BLE Advertisement packet.
type RawBLEAdv struct {
	Address          uint64
	HasAddressType   bool // true when WinRT IBluetoothLEAdvertisementReceivedEventArgs2 reported Public/Random
	AddressIsRandom  bool
	RSSI             int
	LocalName        string
	ServiceUUIDs     []string // short 4-hex UUIDs (e.g. "FD5A") or full GUID strings
	ManufacturerData []BLEManufacturerData
	DataSections     []BLEDataSection
	ReceivedAt       time.Time
}

// BLEDevice describes one visible nearby Bluetooth Low Energy gadget.
type BLEDevice struct {
	Address      string
	RawAddress   uint64
	Name         string
	Vendor       string
	DeviceHint   string
	Class        BLEDeviceClass
	RSSI         int
	TxPower      int
	HasTxPower   bool
	DistanceM    float64
	Services     []string
	IsTracker    bool
	IsRandomAddr bool
	AdvCount     int
	FirstSeen    time.Time
	LastSeen     time.Time
}

// DisplayTitle returns the most informative human-readable label for UI lists and radar pills.
func (d BLEDevice) DisplayTitle() string {
	if strings.TrimSpace(d.Name) != "" {
		return strings.TrimSpace(d.Name)
	}
	if strings.TrimSpace(d.DeviceHint) != "" {
		return strings.TrimSpace(d.DeviceHint)
	}
	if strings.TrimSpace(d.Vendor) != "" {
		return d.Vendor + " (" + d.Class.Label() + ")"
	}
	return "BLE " + d.Address
}

// BLEStatus holds the diagnostic snapshot of the passive Bluetooth LE scanner.
type BLEStatus struct {
	Available  bool
	Running    bool
	StatusText string
	Error      string
	Devices    []BLEDevice
}

// bleCompanyIDs maps common Bluetooth SIG 16-bit Company Identifiers to brand names.
var bleCompanyIDs = map[uint16]string{
	0x0002: "Intel",
	0x0006: "Microsoft",
	0x000A: "Qualcomm",
	0x000F: "Broadcom",
	0x001D: "Qualcomm",
	0x004C: "Apple",
	0x0057: "Harman / JBL",
	0x0059: "Nordic Semi",
	0x0075: "Samsung",
	0x0078: "Nike",
	0x0087: "Garmin",
	0x009E: "Bose",
	0x00D2: "Dialog Semi",
	0x00DA: "Logitech",
	0x00E0: "Google",
	0x010F: "HiSilicon",
	0x012D: "Sony",
	0x0131: "Cypress",
	0x0157: "Amazfit / Huami",
	0x0171: "Amazon",
	0x01A9: "Canon",
	0x01AB: "Facebook / Meta",
	0x022B: "Tesla",
	0x027D: "Huawei",
	0x02E5: "Espressif",
	0x030F: "ASUS",
	0x0310: "Fitbit",
	0x038F: "Xiaomi",
	0x0397: "LEGO",
	0x0499: "Ruuvi",
	0x0583: "OPPO",
	0x0590: "Purism",
	0x05A7: "Sonos",
	0x060F: "Signify / Hue",
	0x067C: "Tile",
	0x072F: "OnePlus",
	0x079A: "Guangdong OPPO",
	0x07D0: "Tuya",
	0x0822: "Shenzhen Goodix",
	0x08A9: "Nothing",
	0x0962: "Nothing / CMF",
	0x0A12: "Anker / Soundcore",
	0x0B0F: "Aqara / Lumi",
	0x0C3E: "Marshall",
}

// LookupBLECompany returns the Bluetooth SIG brand name for a 16-bit company ID, or "".
func LookupBLECompany(companyID uint16) string {
	return bleCompanyIDs[companyID]
}

// FormatBLEAddress converts a 48-bit Bluetooth address into standard uppercase AA:BB:CC:DD:EE:FF form.
func FormatBLEAddress(addr uint64) string {
	return fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X",
		byte(addr>>40), byte(addr>>32), byte(addr>>24),
		byte(addr>>16), byte(addr>>8), byte(addr))
}

// IsRandomBLEAddress reports whether the 48-bit BLE address has the IEEE local/random bit set.
func IsRandomBLEAddress(addr uint64) bool {
	msb := byte(addr >> 40)
	return (msb & 0x02) != 0
}

const (
	bleMinDistMeters = 0.3
	bleMaxDistMeters = 45.0
	bleDefaultTx1m   = -59.0
	blePathLossExp   = 2.4
)

// EstimateBLEDistanceMeters estimates indoor distance (meters) from BLE RSSI and optional calibrated TxPower.
func EstimateBLEDistanceMeters(rssi int, txPower int, hasTxPower bool) float64 {
	if rssi >= 0 || rssi < -115 {
		return 0
	}
	ref := bleDefaultTx1m
	if hasTxPower && txPower >= -100 && txPower <= 20 {
		// GAP TxPower (0x0A) is transmit power at antenna (~0..+4 dBm) whereas iBeacon TxPower is RSSI@1m (-80..-40 dBm).
		if txPower <= -35 {
			ref = float64(txPower)
		} else {
			// Approximate RSSI@1m for 2.4 GHz BLE: txPower(dBm) - 41 dB FSPL@1m - ~18 dB chassis loss
			ref = float64(txPower) - 59.0
		}
	}
	exp := (ref - float64(rssi)) / (10.0 * blePathLossExp)
	dist := math.Pow(10.0, exp)
	if math.IsNaN(dist) || math.IsInf(dist, 0) {
		return 0
	}
	if dist < bleMinDistMeters {
		return bleMinDistMeters
	}
	if dist > bleMaxDistMeters {
		return bleMaxDistMeters
	}
	return dist
}

// ParseBLEAdvertisement decodes manufacturer data, service UUIDs, GAP sections, and device heuristics
// into a structured BLEDevice.
func ParseBLEAdvertisement(raw RawBLEAdv) BLEDevice {
	now := raw.ReceivedAt
	if now.IsZero() {
		now = time.Now()
	}

	isRand := IsRandomBLEAddress(raw.Address)
	if raw.HasAddressType {
		isRand = raw.AddressIsRandom
	}

	dev := BLEDevice{
		Address:      FormatBLEAddress(raw.Address),
		RawAddress:   raw.Address,
		Name:         strings.TrimSpace(raw.LocalName),
		Class:        BLEClassUnknown,
		RSSI:         raw.RSSI,
		IsRandomAddr: isRand,
		AdvCount:     1,
		FirstSeen:    now,
		LastSeen:     now,
	}

	// Collect normalized short service UUIDs from both ServiceUUIDs and GAP 0x16 Service Data sections
	svcSet := make(map[string]struct{})
	addSvc := func(u string) {
		short := normalizeBLEServiceUUID(u)
		if short != "" {
			svcSet[short] = struct{}{}
		}
	}
	for _, u := range raw.ServiceUUIDs {
		addSvc(u)
	}
	for _, sec := range raw.DataSections {
		switch sec.DataType {
		case 0x0A: // Tx Power Level (1 signed byte)
			if len(sec.Data) >= 1 {
				dev.TxPower = int(int8(sec.Data[0]))
				dev.HasTxPower = true
			}
		case 0x16: // 16-bit Service Data (little-endian UUID + payload)
			if len(sec.Data) >= 2 {
				u16 := binary.LittleEndian.Uint16(sec.Data[0:2])
				addSvc(fmt.Sprintf("%04X", u16))
			}
		}
	}
	for s := range svcSet {
		dev.Services = append(dev.Services, s)
	}
	sort.Strings(dev.Services)

	// 1. Manufacturer Specific Data decoding
	for _, mf := range raw.ManufacturerData {
		if dev.Vendor == "" {
			if v := LookupBLECompany(mf.CompanyID); v != "" {
				dev.Vendor = v
			}
		}
		switch mf.CompanyID {
		case 0x004C: // Apple Continuity & iBeacon
			parseAppleContinuity(&dev, mf.Data)
		case 0x067C: // Tile
			dev.Vendor = "Tile"
			dev.Class = BLEClassTracker
			dev.IsTracker = true
			if dev.DeviceHint == "" {
				dev.DeviceHint = "Tile Tracker"
			}
		case 0x0057: // Harman / JBL
			if dev.Class == BLEClassUnknown {
				dev.Class = BLEClassAudio
				dev.DeviceHint = "JBL / Harman Audio"
			}
		case 0x00DA: // Logitech
			if dev.Class == BLEClassUnknown {
				dev.Class = BLEClassPeripheral
				dev.DeviceHint = i18n.T("Logitech устройство", "Logitech device")
			}
		case 0x0087, 0x0157, 0x0310: // Garmin / Amazfit / Fitbit
			if dev.Class == BLEClassUnknown {
				dev.Class = BLEClassWearable
				dev.DeviceHint = dev.Vendor + i18n.T(" часы / браслет", " watch / band")
			}
		case 0x0006: // Microsoft Swift Pair / CDP
			if dev.Class == BLEClassUnknown {
				dev.Class = BLEClassPhone
				dev.DeviceHint = i18n.T("Windows ПК / Microsoft", "Windows PC / Microsoft")
			}
		case 0x0499, 0x060F, 0x07D0, 0x0B0F: // Ruuvi / Hue / Tuya / Aqara
			if dev.Class == BLEClassUnknown {
				dev.Class = BLEClassSmartHome
				dev.DeviceHint = dev.Vendor + i18n.T(" датчик / умный дом", " sensor / smart home")
			}
		}
	}

	// 2. Service UUID signatures (trackers take priority!)
	hasSvc := func(code string) bool {
		_, ok := svcSet[code]
		return ok
	}
	switch {
	case hasSvc("FD5A") || hasSvc("FD59"):
		dev.Vendor = "Samsung"
		dev.Class = BLEClassTracker
		dev.IsTracker = true
		dev.DeviceHint = "Samsung SmartTag"
	case hasSvc("FEED"):
		dev.Vendor = "Tile"
		dev.Class = BLEClassTracker
		dev.IsTracker = true
		dev.DeviceHint = "Tile Tracker"
	case hasSvc("FD44"):
		dev.Vendor = "Apple"
		dev.Class = BLEClassTracker
		dev.IsTracker = true
		dev.DeviceHint = "Apple FindMy / AirTag"
	case hasSvc("FEAA"):
		if dev.Class == BLEClassUnknown {
			dev.Class = BLEClassBeacon
			dev.DeviceHint = i18n.T("Eddystone маяк", "Eddystone beacon")
		}
	case hasSvc("FE95"):
		if dev.Vendor == "" {
			dev.Vendor = "Xiaomi"
		}
		if dev.Class == BLEClassUnknown {
			dev.Class = BLEClassSmartHome
			dev.DeviceHint = i18n.T("Xiaomi MiBeacon (умный дом)", "Xiaomi MiBeacon (smart home)")
		}
	case hasSvc("FCD2"):
		if dev.Class == BLEClassUnknown {
			dev.Class = BLEClassSmartHome
			dev.DeviceHint = i18n.T("BTHome датчик", "BTHome sensor")
		}
	case hasSvc("1812"):
		if dev.Class == BLEClassUnknown {
			dev.Class = BLEClassPeripheral
			dev.DeviceHint = i18n.T("Мышь / клавиатура (HID)", "Mouse / keyboard (HID)")
		}
	case hasSvc("180D") || hasSvc("1814"):
		if dev.Class == BLEClassUnknown {
			dev.Class = BLEClassWearable
			dev.DeviceHint = i18n.T("Фитнес-браслет / часы", "Fitness band / watch")
		}
	case hasSvc("FE9F") || hasSvc("FE2C") || hasSvc("FCF1"):
		if dev.Vendor == "" {
			dev.Vendor = "Google"
		}
		if dev.Class == BLEClassUnknown {
			if hasSvc("FCF1") {
				dev.Class = BLEClassPhone
				dev.DeviceHint = "Google Nearby / Android"
			} else {
				dev.Class = BLEClassAudio
				dev.DeviceHint = "Google Fast Pair"
			}
		}
	}

	// 3. Fallback OUI vendor lookup for public addresses
	if dev.Vendor == "" && !dev.IsRandomAddr {
		if v := LookupMACVendor(dev.Address); v != "" {
			dev.Vendor = v
		}
	}

	// 4. LocalName heuristics when class is still Unknown
	if dev.Name != "" {
		classifyBLEByName(&dev)
	}

	dev.DistanceM = EstimateBLEDistanceMeters(dev.RSSI, dev.TxPower, dev.HasTxPower)
	return dev
}

func parseAppleContinuity(dev *BLEDevice, data []byte) {
	dev.Vendor = "Apple"
	if len(data) < 2 {
		return
	}
	typ := data[0]
	switch typ {
	case 0x12: // Offline Finding / AirTag / FindMy accessory
		// Length 0x19 (25 bytes) is a full standalone FindMy / AirTag beacon (separated or advertising);
		// short 0x02 payload is a nearby-owner status heartbeat from an Apple device.
		if data[1] == 0x19 {
			dev.Class = BLEClassTracker
			dev.IsTracker = true
			dev.DeviceHint = "Apple AirTag / FindMy"
		} else if dev.Class == BLEClassUnknown {
			dev.Class = BLEClassPhone
			dev.DeviceHint = i18n.T("Apple FindMy (устройство)", "Apple FindMy (device)")
		}
	case 0x02: // iBeacon (0x02, 0x15, 16B UUID, 2B Major, 2B Minor, 1B TxPower)
		dev.Class = BLEClassBeacon
		dev.DeviceHint = "Apple iBeacon"
		if len(data) >= 23 && data[1] == 0x15 {
			dev.TxPower = int(int8(data[22]))
			dev.HasTxPower = true
		}
	case 0x07: // Proximity Pairing (AirPods / Beats)
		dev.Class = BLEClassAudio
		dev.DeviceHint = "Apple AirPods / Beats"
		if len(data) >= 5 {
			modelID := binary.BigEndian.Uint16(data[3:5])
			switch modelID {
			case 0x0220:
				dev.DeviceHint = "AirPods (1 Gen)"
			case 0x0F20:
				dev.DeviceHint = "AirPods (2 Gen)"
			case 0x1320:
				dev.DeviceHint = "AirPods (3 Gen)"
			case 0x0E20:
				dev.DeviceHint = "AirPods Pro"
			case 0x1420, 0x2420:
				dev.DeviceHint = "AirPods Pro 2"
			case 0x0A20:
				dev.DeviceHint = "AirPods Max"
			case 0x0320, 0x0520, 0x0620, 0x0920, 0x0B20:
				dev.DeviceHint = i18n.T("Beats наушники", "Beats headphones")
			}
		}
	case 0x10: // Nearby Info (iPhone / iPad / Mac)
		if dev.Class == BLEClassUnknown {
			dev.Class = BLEClassPhone
			dev.DeviceHint = "iPhone / iPad / Mac"
		}
	case 0x0C, 0x05, 0x09: // Handoff / AirDrop / AirPlay
		if dev.Class == BLEClassUnknown {
			dev.Class = BLEClassPhone
			dev.DeviceHint = i18n.T("Apple устройство", "Apple device")
		}
	}
}

func classifyBLEByName(dev *BLEDevice) {
	low := strings.ToLower(dev.Name)
	switch {
	case hasAnySubstring(low, "airtag", "smarttag", "tile", "itag", "tracker"):
		dev.Class = BLEClassTracker
		dev.IsTracker = true
	case hasAnySubstring(low, "airpods", "buds", "jbl", "major", "marshall", "sony wh", "sony wf", "beats", "bose", "soundcore", "headphones", "earbuds", "speaker", "flip ", "charge "):
		if dev.Class == BLEClassUnknown {
			dev.Class = BLEClassAudio
		}
	case hasAnySubstring(low, "watch", "band", "mi band", "garmin", "amazfit", "fitbit", "whoop"):
		if dev.Class == BLEClassUnknown {
			dev.Class = BLEClassWearable
		}
	case hasAnySubstring(low, "mx master", "mx keys", "mouse", "keyboard", "keychron", "razer", "logi", "gamepad", "xbox", "dualsense"):
		if dev.Class == BLEClassUnknown {
			dev.Class = BLEClassPeripheral
		}
	case hasAnySubstring(low, "iphone", "ipad", "macbook", "galaxy", "pixel", "redmi", "xiaomi", "honor", "huawei"):
		if dev.Class == BLEClassUnknown {
			dev.Class = BLEClassPhone
		}
	case hasAnySubstring(low, "lywsd", "thermo", "sensor", "lamp", "bulb", "lock", "scale", "vacuum", "roborock", "aqara", "shelly", "switchbot", "tv"):
		if dev.Class == BLEClassUnknown {
			dev.Class = BLEClassSmartHome
		}
	}
}

func normalizeBLEServiceUUID(u string) string {
	s := strings.ToUpper(strings.TrimSpace(strings.Trim(u, "{}")))
	if len(s) == 4 {
		return s
	}
	// Standard Bluetooth Base UUID: 0000XXXX-0000-1000-8000-00805F9B34FB
	if len(s) == 36 && strings.HasPrefix(s, "0000") && strings.HasSuffix(s, "-0000-1000-8000-00805F9B34FB") {
		return s[4:8]
	}
	return s
}

const bleDeviceTTL = 35 * time.Second

// bleDeviceStore merges incoming BLE packets (Adv + ScanResponse) per address and evicts stale entries.
type bleDeviceStore struct {
	mu      sync.Mutex
	devices map[uint64]*BLEDevice
}

func newBLEDeviceStore() *bleDeviceStore {
	return &bleDeviceStore{
		devices: make(map[uint64]*BLEDevice),
	}
}

func (s *bleDeviceStore) ingest(raw RawBLEAdv) {
	parsed := ParseBLEAdvertisement(raw)
	s.mu.Lock()
	defer s.mu.Unlock()

	cur, exists := s.devices[raw.Address]
	if !exists {
		cp := parsed
		s.devices[raw.Address] = &cp
		return
	}

	cur.AdvCount++
	cur.LastSeen = parsed.LastSeen
	if parsed.RSSI < 0 && parsed.RSSI >= -115 {
		cur.RSSI = parsed.RSSI
	}
	if parsed.Name != "" {
		cur.Name = parsed.Name
	}
	if parsed.Vendor != "" {
		cur.Vendor = parsed.Vendor
	}
	if parsed.IsTracker {
		cur.IsTracker = true
		cur.Class = BLEClassTracker
	} else if cur.Class == BLEClassUnknown && parsed.Class != BLEClassUnknown {
		cur.Class = parsed.Class
	}
	if parsed.DeviceHint != "" && (cur.DeviceHint == "" || parsed.IsTracker) {
		cur.DeviceHint = parsed.DeviceHint
	}
	if parsed.HasTxPower {
		cur.TxPower = parsed.TxPower
		cur.HasTxPower = true
	}
	if len(parsed.Services) > 0 {
		cur.Services = mergeUniqueStrings(cur.Services, parsed.Services)
	}
	if cur.Class == BLEClassUnknown && cur.Name != "" {
		classifyBLEByName(cur)
	}
	cur.DistanceM = EstimateBLEDistanceMeters(cur.RSSI, cur.TxPower, cur.HasTxPower)
}

func (s *bleDeviceStore) snapshot(now time.Time) []BLEDevice {
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make([]BLEDevice, 0, len(s.devices))
	for addr, dev := range s.devices {
		if now.Sub(dev.LastSeen) > bleDeviceTTL {
			delete(s.devices, addr)
			continue
		}
		cp := *dev
		if len(dev.Services) > 0 {
			cp.Services = append([]string(nil), dev.Services...)
		}
		out = append(out, cp)
	}
	// Sort closest-first (strongest RSSI descending), then by address for deterministic order
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].RSSI != out[j].RSSI {
			return out[i].RSSI > out[j].RSSI
		}
		return out[i].Address < out[j].Address
	})
	return out
}

func mergeUniqueStrings(a, b []string) []string {
	m := make(map[string]struct{}, len(a)+len(b))
	for _, v := range a {
		m[v] = struct{}{}
	}
	for _, v := range b {
		m[v] = struct{}{}
	}
	out := make([]string, 0, len(m))
	for v := range m {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}
