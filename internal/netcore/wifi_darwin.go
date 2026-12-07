//go:build darwin && cgo

package netcore

/*
#cgo CFLAGS: -x objective-c -fobjc-arc
#cgo LDFLAGS: -framework CoreWLAN -framework CoreLocation -framework Foundation
#include "wifi_darwin.h"
*/
import "C"

import (
	"sort"
	"strings"
	"unsafe"

	"hopglass/internal/i18n"
)

// RequestWifiLocationPermission triggers the macOS CoreLocation prompt so HopGlass appears
// in System Settings -> Privacy & Security -> Location Services.
func RequestWifiLocationPermission() {
	C.hopglass_wifi_request_location_auth()
}

// ScanWiFi queries macOS CoreWLAN and computes channel congestion, IE telemetry & recommendations.
func ScanWiFi(triggerActiveScan bool) WifiStatus {
	var st WifiStatus
	active := C.int(0)
	if triggerActiveScan {
		active = 1
	}

	raw := C.hopglass_wifi_scan(active)
	if raw == nil {
		st.Error = i18n.T("Не удалось выделить буфер для сканирования CoreWLAN.", "Failed to allocate CoreWLAN scan buffer.")
		return st
	}
	defer C.hopglass_wifi_free(raw)

	st.Available = raw.available != 0
	if raw.iface_name != nil {
		st.InterfaceName = C.GoString(raw.iface_name)
	}
	if raw.error_msg != nil {
		st.Error = C.GoString(raw.error_msg)
	}
	if !st.Available {
		if st.Error == "" {
			st.Error = i18n.T("Wi-Fi адаптер не найден на этом Mac.", "No Wi-Fi adapter found on this Mac.")
		}
		return st
	}

	if raw.connected != 0 {
		st.Connected = true
		if raw.cur_ssid != nil {
			st.CurrentSSID = C.GoString(raw.cur_ssid)
		}
		if raw.cur_bssid != nil {
			st.CurrentBSSID = strings.ToUpper(C.GoString(raw.cur_bssid))
		}
		st.RSSI = int(raw.cur_rssi)
		st.SignalPct = rssiToQuality(st.RSSI)
		st.CurrentBand = darwinBandName(int(raw.cur_band))
		st.CurrentChannel = int(raw.cur_channel)
		st.CurrentFreqMHz = channelBandToFreqMHz(st.CurrentBand, st.CurrentChannel)
		st.TxMbps = float64(raw.tx_rate_mbps)
		st.RxMbps = st.TxMbps
		st.PhyType = darwinPHYModeName(int(raw.cur_phy_mode))
		st.Security = darwinSecurityName(int(raw.cur_security))
	}

	hiddenSSIDCount := 0
	if raw.aps != nil && raw.ap_count > 0 {
		entries := unsafe.Slice(raw.aps, int(raw.ap_count))
		st.APs = make([]WifiAP, 0, len(entries))
		for i := range entries {
			e := &entries[i]
			var ssid, bssid string
			if e.ssid != nil {
				ssid = C.GoString(e.ssid)
			}
			if e.bssid != nil {
				bssid = C.GoString(e.bssid)
			}
			if strings.TrimSpace(ssid) == "" && strings.TrimSpace(bssid) == "" {
				hiddenSSIDCount++
			}
			var ieBytes []byte
			if e.ie_data != nil && e.ie_len > 0 {
				ieBytes = C.GoBytes(unsafe.Pointer(e.ie_data), e.ie_len)
			}
			ap := buildDarwinWifiAP(
				ssid, bssid,
				int(e.band), int(e.channel), int(e.width_mhz), int(e.rssi),
				int(e.phy_mode), int(e.security),
				ieBytes,
				st.Connected, st.CurrentSSID, st.CurrentBSSID,
				i,
			)
			st.APs = append(st.APs, ap)
		}
	}

	// macOS 14 Sonoma / 15 Sequoia redacts SSID & BSSID until Location Services are granted to HopGlass.app
	if (st.Connected && st.CurrentSSID == "" && st.CurrentBSSID == "") ||
		(len(st.APs) > 0 && hiddenSSIDCount == len(st.APs)) {
		st.LocationBlocked = true
		if st.Error == "" {
			st.Error = i18n.T(
				"macOS скрыла названия Wi-Fi сетей (SSID) и MAC-адреса (BSSID). Откройте «Системные настройки → Конфиденциальность и безопасность → Службы геолокации», включите доступ для HopGlass и нажмите «Повторить скан».",
				"macOS redacted Wi-Fi names (SSID) and MAC addresses (BSSID). Open System Settings → Privacy & Security → Location Services, enable access for HopGlass, and click Retry scan.",
			)
		}
	}

	sort.SliceStable(st.APs, func(i, j int) bool {
		if st.APs[i].IsCurrent != st.APs[j].IsCurrent {
			return st.APs[i].IsCurrent
		}
		return st.APs[i].RSSI > st.APs[j].RSSI
	})

	analyzeChannels(&st)
	return st
}
