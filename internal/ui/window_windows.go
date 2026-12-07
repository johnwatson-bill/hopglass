//go:build windows

package ui

import (
	"gioui.org/app"
	"gioui.org/io/event"

	"hopglass/internal/platform"
)

func (a *App) handlePlatformEvent(ev event.Event) {
	if e, ok := ev.(app.Win32ViewEvent); ok && e.Valid() {
		a.hwnd = e.HWND
		dark := a.cfg.DarkMode
		// Asynchronous DWM/Icon setup prevents Win32 cross-thread WndProc deadlocks
		go func(h uintptr, d bool) {
			platform.ApplyLiquidGlass(h, d)
			platform.ApplyEmbeddedWindowIcon(h)
		}(e.HWND, dark)
	}
}
