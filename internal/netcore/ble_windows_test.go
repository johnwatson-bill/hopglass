//go:build windows

package netcore

import "testing"

func TestBLEScannerHandleWatcherStoppedGenerationAndCleanup(t *testing.T) {
	sc := NewBLEScanner(nil)
	stopCh := make(chan struct{})
	sc.id = 2
	sc.running = true
	sc.available = true
	sc.stopCh = stopCh
	sc.statusText = "BLE активен (2.4 ГГц)"

	// Stale generation (id=1) must NOT touch active session (id=2)
	sc.handleWatcherStopped(1, 5)
	st := sc.Snapshot()
	if !st.Running || !st.Available || st.Error != "" {
		t.Fatalf("stale generation must be ignored, got %+v", st)
	}

	// Matching generation with RadioNotAvailable (errCode=1) must stop, mark unavailable, and close stopCh
	sc.handleWatcherStopped(2, 1)
	select {
	case <-stopCh:
	default:
		t.Fatalf("expected handleWatcherStopped to close stopCh so runWatcher exits cleanly")
	}
	st = sc.Snapshot()
	if st.Running || st.Available || st.Error == "" || st.StatusText != "Bluetooth выключен" {
		t.Fatalf("expected clean stopped unavailable state, got %+v", st)
	}
}
