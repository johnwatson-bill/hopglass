//go:build darwin && cgo

package netcore

/*
#cgo CFLAGS: -x objective-c -fobjc-arc
#cgo LDFLAGS: -framework CoreBluetooth -framework Foundation
#include "ble_darwin.h"
*/
import "C"

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"hopglass/internal/i18n"
)

var (
	darwinBLESeq      atomic.Uint64
	darwinBLEScanners sync.Map // map[uint64]*BLEScanner
)

// BLEScanner manages a live macOS CoreBluetooth BLE advertisement scanner.
type BLEScanner struct {
	mu           sync.Mutex
	id           uint64
	handle       unsafe.Pointer
	running      bool
	available    bool
	statusText   string
	errText      string
	store        *bleDeviceStore
	onUpdate     func()
	lastNotifyAt time.Time
}

// NewBLEScanner creates a macOS CoreBluetooth BLE scanner with optional UI invalidation callback.
func NewBLEScanner(onUpdate func()) *BLEScanner {
	return &BLEScanner{
		available:  true,
		statusText: i18n.T("Остановлен", "Stopped"),
		store:      newBLEDeviceStore(),
		onUpdate:   onUpdate,
	}
}

func (s *BLEScanner) notifyUpdate() {
	if s.onUpdate == nil {
		return
	}
	now := time.Now()
	s.mu.Lock()
	if now.Sub(s.lastNotifyAt) < 250*time.Millisecond {
		s.mu.Unlock()
		return
	}
	s.lastNotifyAt = now
	s.mu.Unlock()
	s.onUpdate()
}

// Start begins live CoreBluetooth scanning for nearby BLE advertisements.
func (s *BLEScanner) Start() error {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return nil
	}
	id := darwinBLESeq.Add(1)
	s.id = id
	s.running = true
	s.available = true
	s.errText = ""
	s.statusText = i18n.T("Запуск Bluetooth LE (CoreBluetooth)...", "Starting Bluetooth LE (CoreBluetooth)...")
	s.mu.Unlock()

	darwinBLEScanners.Store(id, s)
	h := C.hopglass_ble_start(C.uint64_t(id))
	if h == nil {
		darwinBLEScanners.Delete(id)
		s.mu.Lock()
		s.running = false
		s.available = false
		s.errText = i18n.T("Не удалось запустить CoreBluetooth", "Failed to start CoreBluetooth")
		s.statusText = i18n.T("Недоступен", "Unavailable")
		s.mu.Unlock()
		return fmt.Errorf("hopglass_ble_start returned nil")
	}

	s.mu.Lock()
	if s.id == id && s.running {
		s.handle = h
	} else {
		// Stopped concurrently before handle assignment
		s.mu.Unlock()
		C.hopglass_ble_stop(h)
		return nil
	}
	s.mu.Unlock()
	return nil
}

// Stop stops the macOS CoreBluetooth scanner cleanly. Idempotent.
func (s *BLEScanner) Stop() {
	s.mu.Lock()
	if !s.running && s.handle == nil {
		s.mu.Unlock()
		return
	}
	id := s.id
	h := s.handle
	s.handle = nil
	s.running = false
	if s.errText == "" {
		s.statusText = i18n.T("Остановлен", "Stopped")
	}
	s.mu.Unlock()

	darwinBLEScanners.Delete(id)
	if h != nil {
		C.hopglass_ble_stop(h)
	}
}

// Snapshot returns the current status and non-expired BLE devices sorted closest-first.
func (s *BLEScanner) Snapshot() BLEStatus {
	s.mu.Lock()
	st := BLEStatus{
		Available:  s.available,
		Running:    s.running,
		StatusText: s.statusText,
		Error:      s.errText,
	}
	s.mu.Unlock()
	st.Devices = s.store.snapshot(time.Now())
	return st
}

// ScanBLEOnce runs a bounded BLE advertisement scan for the given duration (or until ctx is cancelled).
func ScanBLEOnce(ctx context.Context, duration time.Duration) BLEStatus {
	if duration <= 0 {
		duration = 2 * time.Second
	}
	if duration > 15*time.Second {
		duration = 15 * time.Second
	}
	sc := NewBLEScanner(nil)
	if err := sc.Start(); err != nil {
		return sc.Snapshot()
	}
	defer sc.Stop()

	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
	sc.Stop()
	return sc.Snapshot()
}

//export hopglassOnMacBLEState
func hopglassOnMacBLEState(scannerID C.uint64_t, state C.int) {
	v, ok := darwinBLEScanners.Load(uint64(scannerID))
	if !ok {
		return
	}
	sc := v.(*BLEScanner)
	sc.mu.Lock()
	if sc.id != uint64(scannerID) {
		sc.mu.Unlock()
		return
	}
	switch int(state) {
	case 5: // CBManagerStatePoweredOn
		sc.available = true
		sc.errText = ""
		sc.statusText = i18n.T("BLE активен (CoreBluetooth 2.4 ГГц)", "BLE active (CoreBluetooth 2.4 GHz)")
	case 4: // CBManagerStatePoweredOff
		sc.available = false
		sc.errText = i18n.T("Bluetooth выключен на этом Mac — включите его в Системных настройках.", "Bluetooth is turned off on this Mac — enable it in System Settings.")
		sc.statusText = i18n.T("Bluetooth выключен", "Bluetooth off")
	case 3: // CBManagerStateUnauthorized
		sc.available = false
		sc.errText = i18n.T("Нет разрешения Bluetooth для HopGlass — разрешите доступ в «Конфиденциальность и безопасность → Bluetooth».", "Bluetooth permission denied for HopGlass — allow access in Privacy & Security → Bluetooth.")
		sc.statusText = i18n.T("Нет разрешения Bluetooth", "No Bluetooth permission")
	case 2: // CBManagerStateUnsupported
		sc.available = false
		sc.errText = i18n.T("Bluetooth LE не поддерживается этим устройством.", "Bluetooth LE is not supported on this device.")
		sc.statusText = i18n.T("Не поддерживается", "Not supported")
	default:
		sc.statusText = i18n.T("Инициализация Bluetooth LE...", "Initializing Bluetooth LE...")
	}
	sc.mu.Unlock()
	sc.notifyUpdate()
}

//export hopglassOnMacBLEAdv
func hopglassOnMacBLEAdv(
	scannerID C.uint64_t,
	addr C.uint64_t,
	rssi C.int,
	hasTx C.int,
	txPower C.int,
	localName *C.char,
	mfrBytes *C.uint8_t,
	mfrLen C.int,
	svc16 *C.uint16_t,
	svc16Len C.int,
) {
	v, ok := darwinBLEScanners.Load(uint64(scannerID))
	if !ok {
		return
	}
	sc := v.(*BLEScanner)
	var name string
	if localName != nil {
		name = C.GoString(localName)
	}
	var mfrRaw []byte
	if mfrBytes != nil && mfrLen > 0 {
		mfrRaw = C.GoBytes(unsafe.Pointer(mfrBytes), mfrLen)
	}
	var svcList []uint16
	if svc16 != nil && svc16Len > 0 {
		slice := unsafe.Slice(svc16, int(svc16Len))
		svcList = make([]uint16, len(slice))
		for i, u := range slice {
			svcList[i] = uint16(u)
		}
	}
	raw := buildDarwinRawBLEAdv(uint64(addr), int(rssi), hasTx != 0, int(txPower), name, mfrRaw, svcList, time.Now())
	sc.store.ingest(raw)
	sc.notifyUpdate()
}
