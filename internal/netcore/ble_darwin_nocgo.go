//go:build darwin && !cgo

package netcore

import (
	"context"
	"errors"
	"time"
)

// BLEScanner requires CGO_ENABLED=1 on macOS to call Apple CoreBluetooth.
type BLEScanner struct {
	store *bleDeviceStore
}

// NewBLEScanner constructs a non-CGo placeholder scanner used only for cross-compilation checks.
func NewBLEScanner(_ func()) *BLEScanner {
	return &BLEScanner{store: newBLEDeviceStore()}
}

func (s *BLEScanner) Start() error {
	return errors.New("BLE-сканер CoreBluetooth требует сборки macOS с CGO_ENABLED=1")
}

func (s *BLEScanner) Stop() {}

func (s *BLEScanner) Snapshot() BLEStatus {
	return BLEStatus{
		Available:  false,
		Running:    false,
		StatusText: "Недоступен (без CGo)",
		Error:      "BLE-сканер CoreBluetooth требует сборки macOS с CGO_ENABLED=1.",
	}
}

func ScanBLEOnce(_ context.Context, _ time.Duration) BLEStatus {
	return NewBLEScanner(nil).Snapshot()
}
