//go:build windows

package netcore

import (
	"sort"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"hopglass/internal/i18n"
)

var (
	modWlanapi             = windows.NewLazySystemDLL("wlanapi.dll")
	procWlanOpenHandle     = modWlanapi.NewProc("WlanOpenHandle")
	procWlanCloseHandle    = modWlanapi.NewProc("WlanCloseHandle")
	procWlanEnumInterfaces = modWlanapi.NewProc("WlanEnumInterfaces")
	procWlanScan           = modWlanapi.NewProc("WlanScan")
	procWlanQueryInterface = modWlanapi.NewProc("WlanQueryInterface")
	procWlanGetNetworkBss  = modWlanapi.NewProc("WlanGetNetworkBssList")
	procWlanFreeMemory     = modWlanapi.NewProc("WlanFreeMemory")
)

const (
	wlanIntfOpcodeCurrentConnection = 7
	wlanIntfStateConnected          = 1
)

// RequestWifiLocationPermission is a no-op on Windows (Location Services is controlled via ms-settings).
func RequestWifiLocationPermission() {}

type wlanInterfaceInfo struct {
	InterfaceGuid        windows.GUID
	InterfaceDescription [256]uint16
	State                uint32
}

type wlanInterfaceInfoList struct {
	NumberOfItems uint32
	Index         uint32
	InterfaceInfo [1]wlanInterfaceInfo
}

type dot11SSID struct {
	Length uint32
	SSID   [32]byte
}

type wlanAssociationAttributes struct {
	Dot11Ssid     dot11SSID
	Dot11BssType  uint32
	Dot11Bssid    [6]byte
	_             [2]byte
	Dot11PhyType  uint32
	PhyIndex      uint32
	SignalQuality uint32
	RxRate        uint32
	TxRate        uint32
}

type wlanSecurityAttributes struct {
	SecurityEnabled bool
	_               [3]byte
	OneXEnabled     bool
	_               [3]byte
	AuthAlgorithm   uint32
	CipherAlgorithm uint32
}

type wlanConnectionAttributes struct {
	State                 uint32
	ConnectionMode        uint32
	ProfileName           [256]uint16
	AssociationAttributes wlanAssociationAttributes
	SecurityAttributes    wlanSecurityAttributes
}

// WLAN_BSS_ENTRY (exact Windows x64 layout: 360 bytes)
type wlanBssEntry struct {
	Dot11Ssid             dot11SSID
	PhyId                 uint32
	Dot11Bssid            [6]byte
	_                     [2]byte
	Dot11BssType          uint32
	Dot11BssPhyType       uint32
	Rssi                  int32
	LinkQuality           uint32
	InRegDomain           int32
	BeaconPeriod          uint16
	_                     [2]byte
	Timestamp             uint64
	HostTimestamp         uint64
	CapabilityInformation uint16
	_                     [2]byte
	ChCenterFrequency     uint32 // in kHz (e.g. 2437000 = ch 6, 5180000 = ch 36)
	RateSetLength         uint32
	RateSet               [126]uint16
	IeOffset              uint32
	IeSize                uint32
}

type wlanBssList struct {
	TotalSize     uint32
	NumberOfItems uint32
	Entries       [1]wlanBssEntry
}

func phyTypeName(p uint32) string {
	switch p {
	case 4:
		return "802.11a"
	case 5:
		return "802.11b"
	case 6:
		return "802.11g"
	case 7:
		return "Wi-Fi 4 (n)"
	case 8:
		return "Wi-Fi 5 (ac)"
	case 10:
		return "Wi-Fi 6 (ax)"
	case 11:
		return "Wi-Fi 7 (be)"
	default:
		return "802.11"
	}
}

func authAlgoName(a uint32) string {
	switch a {
	case 1:
		return "Open"
	case 2:
		return "Shared WEP"
	case 4:
		return "WPA"
	case 5:
		return "WPA-PSK"
	case 6:
		return "WPA2-Enterprise"
	case 7:
		return "WPA2-Personal"
	case 8:
		return "WPA3-Enterprise"
	case 9:
		return "WPA3-Personal (SAE)"
	default:
		return "WPA2/WPA3"
	}
}

// ScanWiFi queries the Windows Native Wi-Fi API (wlanapi.dll) and computes channel congestion & recommendations.
func ScanWiFi(triggerActiveScan bool) WifiStatus {
	var st WifiStatus

	if procWlanOpenHandle.Find() != nil {
		st.Error = i18n.T("Служба Wi-Fi (wlanapi.dll) недоступна на этой системе.", "Wi-Fi service (wlanapi.dll) is unavailable on this system.")
		return st
	}

	var negotiated uint32
	var handle uintptr
	r, _, _ := procWlanOpenHandle.Call(2, 0, uintptr(unsafe.Pointer(&negotiated)), uintptr(unsafe.Pointer(&handle)))
	if r != 0 {
		st.Error = i18n.Tf("Не удалось открыть WlanApi (код %d). Возможно, служба WLAN AutoConfig отключена.", "Failed to open WlanApi (code %d). WLAN AutoConfig service may be disabled.", r)
		return st
	}
	defer procWlanCloseHandle.Call(handle, 0)

	var ifListPtr *wlanInterfaceInfoList
	r, _, _ = procWlanEnumInterfaces.Call(handle, 0, uintptr(unsafe.Pointer(&ifListPtr)))
	if r != 0 || ifListPtr == nil || ifListPtr.NumberOfItems == 0 {
		st.Error = i18n.T("Активные Wi-Fi адаптеры не обнаружены.", "No active Wi-Fi adapters detected.")
		return st
	}
	defer procWlanFreeMemory.Call(uintptr(unsafe.Pointer(ifListPtr)))

	ifaces := unsafe.Slice(&ifListPtr.InterfaceInfo[0], int(ifListPtr.NumberOfItems))
	chosen := ifaces[0]
	for _, inf := range ifaces {
		if inf.State == wlanIntfStateConnected {
			chosen = inf
			break
		}
	}

	st.Available = true
	st.InterfaceName = windows.UTF16ToString(chosen.InterfaceDescription[:])
	guid := chosen.InterfaceGuid

	if triggerActiveScan {
		_, _, _ = procWlanScan.Call(handle, uintptr(unsafe.Pointer(&guid)), 0, 0, 0)
	}

	// 1. Current connection info
	var dataSize uint32
	var connPtr *wlanConnectionAttributes
	var opcodeValType uint32
	r, _, _ = procWlanQueryInterface.Call(
		handle,
		uintptr(unsafe.Pointer(&guid)),
		wlanIntfOpcodeCurrentConnection,
		0,
		uintptr(unsafe.Pointer(&dataSize)),
		uintptr(unsafe.Pointer(&connPtr)),
		uintptr(unsafe.Pointer(&opcodeValType)),
	)
	if r == uintptr(windows.ERROR_ACCESS_DENIED) {
		st.LocationBlocked = true
		st.Error = i18n.T("Windows 11 блокирует доступ к данным Wi-Fi: включите службы геолокации в параметрах конфиденциальности.", "Windows 11 is blocking Wi-Fi data access: enable Location Services in Privacy settings.")
		return st
	}
	if r == 0 && connPtr != nil {
		defer procWlanFreeMemory.Call(uintptr(unsafe.Pointer(connPtr)))
		if connPtr.State == wlanIntfStateConnected {
			st.Connected = true
			assoc := connPtr.AssociationAttributes
			n := int(assoc.Dot11Ssid.Length)
			if n > 32 {
				n = 32
			}
			st.CurrentSSID = string(assoc.Dot11Ssid.SSID[:n])
			st.CurrentBSSID = formatBSSID(assoc.Dot11Bssid)
			st.SignalPct = int(assoc.SignalQuality)
			st.RxMbps = float64(assoc.RxRate) / 1000.0
			st.TxMbps = float64(assoc.TxRate) / 1000.0
			st.PhyType = phyTypeName(assoc.Dot11PhyType)
			st.Security = authAlgoName(connPtr.SecurityAttributes.AuthAlgorithm)
		}
	}

	// 2. Visible BSS List (all nearby access points, RSSI, frequencies/channels)
	var bssListPtr *wlanBssList
	r, _, _ = procWlanGetNetworkBss.Call(
		handle,
		uintptr(unsafe.Pointer(&guid)),
		0, // all SSIDs
		3, // dot11_BSS_type_any
		0, // securityEnabled ignored when SSID is nil
		0,
		uintptr(unsafe.Pointer(&bssListPtr)),
	)
	if r == uintptr(windows.ERROR_ACCESS_DENIED) {
		st.LocationBlocked = true
		st.Error = i18n.T("Windows 11 требует разрешение геолокации для сканирования соседних Wi-Fi сетей.", "Windows 11 requires Location permission to scan nearby Wi-Fi networks.")
		return st
	}
	if r == 0 && bssListPtr != nil {
		defer procWlanFreeMemory.Call(uintptr(unsafe.Pointer(bssListPtr)))
		baseAddr := uintptr(unsafe.Pointer(bssListPtr))
		rawBuf := unsafe.Slice((*byte)(unsafe.Pointer(bssListPtr)), int(bssListPtr.TotalSize))
		entryMinSize := uint32(unsafe.Sizeof(wlanBssEntry{}))
		entries := unsafe.Slice(&bssListPtr.Entries[0], int(bssListPtr.NumberOfItems))
		for i := range entries {
			e := &entries[i]
			n := int(e.Dot11Ssid.Length)
			if n > 32 {
				n = 32
			}
			ssid := strings.TrimSpace(string(e.Dot11Ssid.SSID[:n]))
			if ssid == "" {
				ssid = HiddenSSIDLabel()
			}
			bssid := formatBSSID(e.Dot11Bssid)
			band, ch, mhz := freqKHzToBandChannel(e.ChCenterFrequency)
			isCur := st.Connected && strings.EqualFold(bssid, st.CurrentBSSID)
			sigPct := int(e.LinkQuality)
			if sigPct == 0 {
				sigPct = rssiToQuality(int(e.Rssi))
			}

			var ieSlice []byte
			if e.IeSize > 0 && e.IeOffset >= entryMinSize {
				entryAddr := uintptr(unsafe.Pointer(e))
				if entryAddr >= baseAddr {
					entryOff := int(entryAddr - baseAddr)
					ieStart := entryOff + int(e.IeOffset)
					ieEnd := ieStart + int(e.IeSize)
					if ieStart >= entryOff && ieEnd >= ieStart && ieEnd <= len(rawBuf) {
						ieSlice = rawBuf[ieStart:ieEnd]
					}
				}
			}
			ie := ParseWifiIEs(e.CapabilityInformation, ieSlice)
			vendor := LookupMACVendor(bssid)

			ap := WifiAP{
				SSID:            ssid,
				BSSID:           bssid,
				Band:            band,
				Channel:         ch,
				FrequencyMHz:    mhz,
				ChannelWidthMHz: ie.ChannelWidthMHz,
				RSSI:            int(e.Rssi),
				SignalPct:       sigPct,
				PhyType:         phyTypeName(e.Dot11BssPhyType),
				Security:        ie.Security,
				WPSEnabled:      ie.WPSEnabled,
				DeviceModel:     ie.DeviceModel,
				HasQBSS:         ie.HasQBSS,
				StationCount:    ie.StationCount,
				ChannelUtilPct:  ie.ChannelUtilPct,
				IsDroneRemoteID: ie.IsDroneRemoteID,
				DroneID:         ie.DroneID,
				Vendor:          vendor,
				IsCurrent:       isCur,
			}
			ap.DeviceClass = ClassifyWifiDevice(ap, vendor)
			if isCur {
				st.CurrentBand = band
				st.CurrentChannel = ch
				st.CurrentFreqMHz = mhz
				st.RSSI = int(e.Rssi)
			}
			st.APs = append(st.APs, ap)
		}
	}

	// Sort APs: current network first, then strongest RSSI
	sort.SliceStable(st.APs, func(i, j int) bool {
		if st.APs[i].IsCurrent != st.APs[j].IsCurrent {
			return st.APs[i].IsCurrent
		}
		return st.APs[i].RSSI > st.APs[j].RSSI
	})

	analyzeChannels(&st)
	return st
}
