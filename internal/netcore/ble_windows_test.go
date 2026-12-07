//go:build windows

package netcore

import (
	"testing"

	"hopglass/internal/i18n"
)

func TestBLEScannerHandleWatcherStoppedGenerationAndCleanup(t *testing.T) {
	origLang := i18n.Mode()
	t.Cleanup(func() { i18n.SetMode(origLang) })

	for _, tc := range []struct {
		mode    string
		wantOff string
	}{
		{i18n.ModeRU, "Bluetooth выключен"},
		{i18n.ModeEN, "Bluetooth off"},
	} {
		i18n.SetMode(tc.mode)
		sc := NewBLEScanner(nil)
		stopCh := make(chan struct{})
		sc.id = 2
		sc.running = true
		sc.available = true
		sc.stopCh = stopCh
		sc.statusText = i18n.T("BLE активен (2.4 ГГц)", "BLE active (2.4 GHz)")

		// Stale generation (id=1) must NOT touch active session (id=2)
		sc.handleWatcherStopped(1, 5)
		st := sc.Snapshot()
		if !st.Running || !st.Available || st.Error != "" {
			t.Fatalf("[%s] stale generation must be ignored, got %+v", tc.mode, st)
		}

		// Matching generation with RadioNotAvailable (errCode=1) must stop, mark unavailable, and close stopCh
		sc.handleWatcherStopped(2, 1)
		select {
		case <-stopCh:
		default:
			t.Fatalf("[%s] expected handleWatcherStopped to close stopCh so runWatcher exits cleanly", tc.mode)
		}
		st = sc.Snapshot()
		if st.Running || st.Available || st.Error == "" || st.StatusText != tc.wantOff {
			t.Fatalf("[%s] expected clean stopped unavailable state (%q), got %+v", tc.mode, tc.wantOff, st)
		}
	}
}
