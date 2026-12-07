package ui

import (
	"image"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gioui.org/io/input"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/unit"

	"hopglass/internal/i18n"
	"hopglass/internal/netcore"
	"hopglass/internal/settings"
)

// TestAllTabsLayoutNoPanic exercises all 9 navigation pages, both Dark & Light themes,
// both standard (1320x840) and minimum (1040x680) sizes, plus floating popovers.
func TestAllTabsLayoutNoPanic(t *testing.T) {
	cfg := settings.Default()
	a := &App{
		theme:           NewTheme(true),
		build:           BuildInfo{Version: "1.1.0", BuildDate: "2026-12-06", GitCommit: "test"},
		cfg:             cfg,
		selectedIfIndex: -1,
	}
	a.monitor = newMonitorTab(nil)
	defer a.monitor.stop()
	a.speedtest = newSpeedtestTab(nil, nil, nil)
	defer a.speedtest.stop()
	a.wifi = newWifiTab()
	defer a.wifi.stop()
	a.ping = newPingTab(cfg.PingTargets, nil)
	a.mtr = newMTRTab(nil, "1.1.1.1")
	a.http = newHTTPTab()
	a.ssl = newSSLTab()
	a.portMTU = newPortMTUTab()
	a.tspu = newTSPUTab(nil)
	defer a.tspu.stop()
	a.lan = newLANTab("192.168.1.0/24")
	a.dnsNet = newDNSNetTab()
	a.optimizer = newOptimizerTab()
	a.remote = newRemoteTab(nil)
	defer a.remote.stop()

	sizes := []image.Point{
		{X: 1320, Y: 840},
		{X: 1040, Y: 680},
	}

	var ops op.Ops
	router := new(input.Router)

	for _, dark := range []bool{true, false} {
		a.cfg.DarkMode = dark
		a.theme.SetDark(dark)

		for _, sz := range sizes {
			for tabIdx := 0; tabIdx < len(navItems); tabIdx++ {
				a.activeTab = tabIdx
				a.showIfMenu = false
				a.showAbout = false

				ops.Reset()
				gtx := layout.Context{
					Ops:         &ops,
					Constraints: layout.Exact(sz),
					Metric:      unit.Metric{PxPerDp: 1, PxPerSp: 1},
					Source:      router.Source(),
				}
				d := a.layout(gtx)
				if d.Size != sz {
					t.Fatalf("tab %d (dark=%v, size=%v): got dims %v, want %v", tabIdx, dark, sz, d.Size, sz)
				}
			}

			// Exercise TSPU tab with populated results (verdict + stages + external nodes)
			a.tspu.result = &netcore.TSPUCheckResult{
				Host:       "discord.com",
				Port:       443,
				Mode:       netcore.TSPUModeHTTPS,
				ResolvedIP: "162.159.135.232",
				Done:       true,
				Verdict: netcore.TSPUVerdict{
					Code:        netcore.VerdictTSPUBlocked,
					Confidence:  "Высокая",
					Title:       "Обнаружена блокировка ТСПУ / DPI",
					Explanation: "Контрольный тест SNI подтвердил блокировку.",
					Hint:        "Сам ресурс работает.",
				},
				Stages: []netcore.TSPUStage{
					{ID: "dns", Name: "1. DNS и сверка с DoH", Status: netcore.TSPUStageOK, Summary: "IP: 162.159.135.232", DurationMs: 42},
					{ID: "tls_sni", Name: "4. TLS и контрольный тест SNI", Status: netcore.TSPUStageBlocked, Summary: "ТСПУ блокирует по SNI", Detail: "Нейтральный SNI прошёл.", DurationMs: 510},
				},
				ExternalNodes: []netcore.ExternalNodeResult{
					{Node: "de1", Country: "DE", City: "Frankfurt", OK: true, Detail: "HTTP 200 OK", TimeMs: 48},
				},
				ExternalLink: "https://check-host.net/check-report/test",
			}
			a.activeTab = 8
			a.showIfMenu = false
			a.showAbout = false
			ops.Reset()
			gtx := layout.Context{
				Ops:         &ops,
				Constraints: layout.Exact(sz),
				Metric:      unit.Metric{PxPerDp: 1, PxPerSp: 1},
				Source:      router.Source(),
			}
			if d := a.layout(gtx); d.Size != sz {
				t.Fatalf("TSPU populated tab (dark=%v, size=%v): got dims %v, want %v", dark, sz, d.Size, sz)
			}
			a.tspu.result = nil

			// Exercise both popovers
			a.activeTab = 0
			for _, mode := range []string{"ifmenu", "about"} {
				a.showIfMenu = mode == "ifmenu"
				a.showAbout = mode == "about"
				ops.Reset()
				gtx := layout.Context{
					Ops:         &ops,
					Constraints: layout.Exact(sz),
					Metric:      unit.Metric{PxPerDp: 1, PxPerSp: 1},
					Source:      router.Source(),
				}
				d := a.layout(gtx)
				if d.Size != sz {
					t.Fatalf("popover %s: got dims %v, want %v", mode, d.Size, sz)
				}
			}
		}
	}
}

func TestLanguageSwitcherUpdatesModeAndPersists(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("AppData", tmp)
	t.Setenv("APPDATA", tmp)
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_CONFIG_HOME", tmp)

	origMode := i18n.Mode()
	t.Cleanup(func() { i18n.SetMode(origMode) })

	a := &App{
		theme: NewTheme(true),
		cfg:   settings.Default(),
	}

	// Switch to EN
	a.applyLanguageMode(i18n.ModeEN)
	if i18n.Mode() != i18n.ModeEN || !i18n.IsEnglish() {
		t.Fatalf("expected EN mode, got mode=%q cur=%q", i18n.Mode(), i18n.Current())
	}
	if a.langIdx != 2 || a.settingsSaveErr != "" {
		t.Fatalf("expected langIdx=2 and no save error, got idx=%d err=%q", a.langIdx, a.settingsSaveErr)
	}
	if got := navItems[0].title(); got != "Network & IP" {
		t.Fatalf("EN navItems[0].title() = %q, want %q", got, "Network & IP")
	}
	if loaded := settings.Load(); loaded.Language != i18n.ModeEN {
		t.Fatalf("persisted language = %q, want %q", loaded.Language, i18n.ModeEN)
	}

	// Switch to RU
	a.applyLanguageMode(i18n.ModeRU)
	if i18n.Mode() != i18n.ModeRU || i18n.IsEnglish() {
		t.Fatalf("expected RU mode, got mode=%q cur=%q", i18n.Mode(), i18n.Current())
	}
	if a.langIdx != 1 || a.settingsSaveErr != "" {
		t.Fatalf("expected langIdx=1 and no save error, got idx=%d err=%q", a.langIdx, a.settingsSaveErr)
	}
	if got := navItems[0].title(); got != "Сеть и IP" {
		t.Fatalf("RU navItems[0].title() = %q, want %q", got, "Сеть и IP")
	}
	if loaded := settings.Load(); loaded.Language != i18n.ModeRU {
		t.Fatalf("persisted language = %q, want %q", loaded.Language, i18n.ModeRU)
	}

	// Switch back to Auto
	a.applyLanguageMode(i18n.ModeAuto)
	if i18n.Mode() != i18n.ModeAuto || a.langIdx != 0 {
		t.Fatalf("expected Auto mode & idx=0, got mode=%q idx=%d", i18n.Mode(), a.langIdx)
	}
	if loaded := settings.Load(); loaded.Language != i18n.ModeAuto {
		t.Fatalf("persisted language = %q, want %q", loaded.Language, i18n.ModeAuto)
	}

	// Table check for langModeToIndex and langIndexToMode boundaries
	modeIdxCases := []struct {
		mode string
		idx  int
	}{
		{i18n.ModeAuto, 0},
		{i18n.ModeRU, 1},
		{i18n.ModeEN, 2},
		{"", 0},
		{"fr", 0},
	}
	for _, tc := range modeIdxCases {
		if got := langModeToIndex(tc.mode); got != tc.idx {
			t.Errorf("langModeToIndex(%q) = %d, want %d", tc.mode, got, tc.idx)
		}
	}
	idxModeCases := []struct {
		idx  int
		mode string
	}{
		{-1, i18n.ModeAuto},
		{0, i18n.ModeAuto},
		{1, i18n.ModeRU},
		{2, i18n.ModeEN},
		{3, i18n.ModeAuto},
	}
	for _, tc := range idxModeCases {
		if got := langIndexToMode(tc.idx); got != tc.mode {
			t.Errorf("langIndexToMode(%d) = %q, want %q", tc.idx, got, tc.mode)
		}
	}

	// Invalid mode input & repeated idempotent call
	a.applyLanguageMode("fr")
	if i18n.Mode() != i18n.ModeAuto || a.langIdx != 0 {
		t.Fatalf("invalid mode should normalize to auto/0, got mode=%q idx=%d", i18n.Mode(), a.langIdx)
	}
	a.applyLanguageMode(i18n.ModeEN)
	a.applyLanguageMode(i18n.ModeEN)
	if i18n.Mode() != i18n.ModeEN || a.langIdx != 2 {
		t.Fatalf("repeated EN switch failed: mode=%q idx=%d", i18n.Mode(), a.langIdx)
	}

	// Save failure path: replace settings.json with a directory so os.WriteFile fails, then recover
	cfgDir, err := os.UserConfigDir()
	if err != nil {
		t.Fatalf("UserConfigDir: %v", err)
	}
	settingsFile := filepath.Join(cfgDir, "HopGlass", "settings.json")
	_ = os.Remove(settingsFile)
	if err := os.MkdirAll(settingsFile, 0o755); err != nil {
		t.Fatalf("MkdirAll blocker: %v", err)
	}
	a.applyLanguageMode(i18n.ModeEN)
	if !strings.HasPrefix(a.settingsSaveErr, "Failed to save settings:") {
		t.Fatalf("expected EN save error prefix, got %q", a.settingsSaveErr)
	}
	a.applyLanguageMode(i18n.ModeRU)
	if !strings.HasPrefix(a.settingsSaveErr, "Ошибка сохранения настроек:") {
		t.Fatalf("expected RU save error prefix, got %q", a.settingsSaveErr)
	}
	if err := os.Remove(settingsFile); err != nil {
		t.Fatalf("Remove blocker: %v", err)
	}
	a.applyLanguageMode(i18n.ModeRU)
	if a.settingsSaveErr != "" {
		t.Fatalf("expected settingsSaveErr to clear after recovery, got %q", a.settingsSaveErr)
	}
}
