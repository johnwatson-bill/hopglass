package ui

import (
	"image"
	"testing"

	"gioui.org/io/input"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/unit"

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
