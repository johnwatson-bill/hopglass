//go:build darwin && !cgo

package netcore

// ScanWiFi requires CGO_ENABLED=1 on macOS to call Apple CoreWLAN.
func ScanWiFi(_ bool) WifiStatus {
	return WifiStatus{
		Error: "Сканирование Wi-Fi через CoreWLAN требует сборки macOS с CGO_ENABLED=1.",
	}
}
