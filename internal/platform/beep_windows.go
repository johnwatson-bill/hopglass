//go:build windows

package platform

import (
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// JUSTIFIED-BY: Win32 kernel32.Beep produces a harsh tonal beep on the System Sounds channel and is
// often muted on Bluetooth/USB headphones. Synthesizing realistic short Geiger-Muller clicks into a
// ~40 KB in-memory PCM WAV and playing via winmm.dll PlaySoundW(SND_MEMORY|SND_SYNC) uses the normal
// app audio stream with zero external dependencies and CGO_ENABLED=0. | UPGRADE: Replace if a shared
// streaming audio mixer is ever added to HopGlass.

var (
	modWinmm       = windows.NewLazySystemDLL("winmm.dll")
	procPlaySoundW = modWinmm.NewProc("PlaySoundW")
)

const (
	sndSync      = 0x0000
	sndNoDefault = 0x0002
	sndMemory    = 0x0004
)

// PlayGeigerBeep triggers a non-blocking realistic Geiger crackle burst via winmm.dll PlaySoundW.
// Concurrent calls while a burst is still playing are dropped so bursts never pile up.
func PlayGeigerBeep(hotnessPct int) {
	if procPlaySoundW.Find() != nil {
		return
	}
	if !geigerBeepBusy.CompareAndSwap(false, true) {
		return
	}
	seed := geigerSeedSeq.Add(1)
	wav := BuildGeigerWAV(hotnessPct, seed)
	go func() {
		defer geigerBeepBusy.Store(false)
		_, _, _ = procPlaySoundW.Call(
			uintptr(unsafe.Pointer(&wav[0])),
			0,
			uintptr(sndMemory|sndSync|sndNoDefault),
		)
		runtime.KeepAlive(wav)
	}()
}

// StopGeigerBeep immediately silences any currently playing Geiger burst.
func StopGeigerBeep() {
	if procPlaySoundW.Find() != nil {
		return
	}
	_, _, _ = procPlaySoundW.Call(0, 0, 0)
}
