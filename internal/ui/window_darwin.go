//go:build darwin

package ui

import (
	"gioui.org/app"
	"gioui.org/io/event"

	"hopglass/internal/platform"
)

func (a *App) handlePlatformEvent(ev event.Event) {
	if e, ok := ev.(app.AppKitViewEvent); ok && e.Valid() {
		dark := a.cfg.DarkMode
		go platform.ApplyLiquidGlass(0, dark)
	}
}
