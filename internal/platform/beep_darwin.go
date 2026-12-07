//go:build darwin

package platform

import (
	"context"
	"os"
	"os/exec"
	"sync"
	"time"
)

var (
	darwinBeepMu     sync.Mutex
	darwinBeepCancel context.CancelFunc
)

// PlayGeigerBeep triggers a non-blocking realistic Geiger crackle burst via macOS afplay.
// Concurrent calls while a burst is still playing are dropped so bursts never pile up.
func PlayGeigerBeep(hotnessPct int) {
	if !geigerBeepBusy.CompareAndSwap(false, true) {
		return
	}
	seed := geigerSeedSeq.Add(1)
	wav := BuildGeigerWAV(hotnessPct, seed)
	go func() {
		defer geigerBeepBusy.Store(false)
		f, err := os.CreateTemp("", "hopglass-geiger-*.wav")
		if err != nil {
			return
		}
		tmpPath := f.Name()
		defer func() { _ = os.Remove(tmpPath) }()
		if _, err := f.Write(wav); err != nil {
			_ = f.Close()
			return
		}
		if err := f.Close(); err != nil {
			return
		}

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		darwinBeepMu.Lock()
		darwinBeepCancel = cancel
		darwinBeepMu.Unlock()

		cmd := exec.CommandContext(ctx, "/usr/bin/afplay", tmpPath)
		_ = cmd.Run()

		darwinBeepMu.Lock()
		darwinBeepCancel = nil
		darwinBeepMu.Unlock()
		cancel()
	}()
}

// StopGeigerBeep immediately silences any currently playing Geiger burst.
func StopGeigerBeep() {
	darwinBeepMu.Lock()
	cancel := darwinBeepCancel
	darwinBeepCancel = nil
	darwinBeepMu.Unlock()
	if cancel != nil {
		cancel()
	}
}
