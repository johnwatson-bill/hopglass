//go:build darwin && !cgo

package netcore

import "hopglass/internal/i18n"

// RequestWifiLocationPermission is a no-op when built without CGo on macOS.
func RequestWifiLocationPermission() {}

// ScanWiFi requires CGO_ENABLED=1 on macOS to call Apple CoreWLAN.
func ScanWiFi(_ bool) WifiStatus {
	return WifiStatus{
		Error: i18n.T("Сканирование Wi-Fi через CoreWLAN требует сборки macOS с CGO_ENABLED=1.", "Wi-Fi scanning via CoreWLAN requires a macOS build with CGO_ENABLED=1."),
	}
}
