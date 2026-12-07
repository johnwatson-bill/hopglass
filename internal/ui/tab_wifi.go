package ui

import (
	"context"
	"fmt"
	"image"
	"image/color"
	"sort"
	"strings"
	"sync"
	"time"

	"gioui.org/font"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/unit"
	"gioui.org/widget"
	"gioui.org/widget/material"

	"hopglass/internal/i18n"
	"hopglass/internal/netcore"
	"hopglass/internal/platform"
)

type wifiTab struct {
	mu       sync.Mutex
	scanning bool
	status   *netcore.WifiStatus

	// Sub-tabs: 0 = Эфир и каналы, 1 = Карта Wi-Fi (Радар), 2 = Монитор сигнала (Live), 3 = Сохранённые сети и пароли
	subIdx    int
	subClicks [4]widget.Clickable

	radar           *wifiRadarWidget
	radarList       widget.List
	radarRowClicks  []widget.Clickable
	radarSideIdx    int // 0 = Эфир (устройства), 1 = Журнал событий
	radarSideClicks [2]widget.Clickable
	eventList       widget.List
	clearLogBtn     widget.Clickable

	ble            *netcore.BLEScanner
	bleStatus      netcore.BLEStatus
	bleOnceCancel  context.CancelFunc
	monitor        *netcore.AirspaceMonitor
	airspace       netcore.AirspaceReport
	finder         *netcore.SignalFinder
	finderSound    bool
	finderSoundBtn widget.Clickable
	finderCloseBtn widget.Clickable
	finderQuickBtn widget.Clickable
	scanGen        uint64
	liveGen        uint64

	scanBtn    widget.Clickable
	openLocBtn widget.Clickable
	bandIdx    int // 0 = 2.4 GHz, 1 = 5 GHz, 2 = 6 GHz
	bandClicks [3]widget.Clickable
	apList     widget.List

	// Live Signal Monitor (1s polling when running)
	liveRunning bool
	liveStopCh  chan struct{}
	liveBtn     widget.Clickable
	sigPctHist  []float64
	rxMbpsHist  []float64
	rssiMin     int
	rssiMax     int
	liveSamples int

	// Saved Wi-Fi Profiles & Passwords Manager
	profiles        []netcore.SavedWifiProfile
	profilesLoaded  bool
	profilesLoading bool
	profilesErr     string
	profRefBtn      widget.Clickable
	profList        widget.List
	profReveal      map[string]bool
	profShowBtns    []widget.Clickable
	profCopyBtns    []widget.Clickable
	profDelBtns     []widget.Clickable
	profCopyMsg     string
	profCopyUntil   time.Time

	initialized bool
}

func newWifiTab() *wifiTab {
	t := &wifiTab{
		radar:      newWifiRadarWidget(),
		monitor:    netcore.NewAirspaceMonitor(),
		finder:     netcore.NewSignalFinder(),
		profReveal: make(map[string]bool),
	}
	t.apList.Axis = layout.Vertical
	t.radarList.Axis = layout.Vertical
	t.eventList.Axis = layout.Vertical
	t.profList.Axis = layout.Vertical
	return t
}

func (t *wifiTab) stop() {
	t.mu.Lock()
	t.liveGen++
	t.scanGen++
	t.scanning = false
	ch := t.liveStopCh
	t.liveStopCh = nil
	t.liveRunning = false
	ble := t.ble
	t.ble = nil
	if t.bleStatus.Running {
		t.bleStatus.Running = false
		if t.bleStatus.Error == "" {
			t.bleStatus.StatusText = i18n.T("Остановлен", "Stopped")
		}
	}
	onceCancel := t.bleOnceCancel
	t.bleOnceCancel = nil
	t.finderSound = false
	t.mu.Unlock()
	t.finder.Stop()
	platform.StopGeigerBeep()
	if onceCancel != nil {
		onceCancel()
	}
	if ch != nil {
		close(ch)
	}
	if ble != nil {
		ble.Stop()
	}
}

func (t *wifiTab) toggleLiveMonitor(onUpdate func()) {
	t.mu.Lock()
	if t.liveRunning {
		t.liveGen++
		ch := t.liveStopCh
		t.liveStopCh = nil
		t.liveRunning = false
		ble := t.ble
		t.ble = nil
		t.bleStatus.Running = false
		if t.bleStatus.Error == "" {
			t.bleStatus.StatusText = i18n.T("Остановлен", "Stopped")
		}
		t.mu.Unlock()
		if ch != nil {
			close(ch)
		}
		if ble != nil {
			go ble.Stop()
		}
		if onUpdate != nil {
			onUpdate()
		}
		return
	}
	t.liveGen++
	gen := t.liveGen
	stopCh := make(chan struct{})
	t.liveStopCh = stopCh
	t.liveRunning = true
	t.sigPctHist = nil
	t.rxMbpsHist = nil
	t.rssiMin = 0
	t.rssiMax = -100
	t.liveSamples = 0
	ble := netcore.NewBLEScanner(onUpdate)
	t.ble = ble
	onceCancel := t.bleOnceCancel
	t.bleOnceCancel = nil
	t.mu.Unlock()
	if onceCancel != nil {
		onceCancel()
	}
	if onUpdate != nil {
		onUpdate()
	}

	go func() {
		// Start passive/active BLE watcher in background without blocking Gio UI thread
		_ = ble.Start()
		defer ble.Stop()

		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		tickCount := 0
		sample := func() {
			// Every 4th tick trigger an active hardware BSS refresh so nearby AP distances update live while walking
			active := tickCount > 0 && tickCount%4 == 0
			tickCount++
			st := netcore.ScanWiFi(active)
			bleSt := ble.Snapshot()
			now := time.Now()
			rep := t.monitor.Ingest(now, &st, &bleSt)
			fSnap := t.finder.Ingest(now, &st, &bleSt)
			t.mu.Lock()
			if t.liveGen != gen {
				t.mu.Unlock()
				return
			}
			t.status = &st
			t.bleStatus = bleSt
			t.airspace = rep
			playSound := t.finderSound && fSnap.Active && fSnap.Present && fSnap.Samples > 0 && fSnap.SourceError == ""
			hotPct := fSnap.HotnessPct
			if st.Connected {
				t.sigPctHist = append(t.sigPctHist, float64(st.SignalPct))
				t.rxMbpsHist = append(t.rxMbpsHist, st.RxMbps)
				if len(t.sigPctHist) > 60 {
					t.sigPctHist = t.sigPctHist[len(t.sigPctHist)-60:]
					t.rxMbpsHist = t.rxMbpsHist[len(t.rxMbpsHist)-60:]
				}
				if t.liveSamples == 0 || st.RSSI < t.rssiMin {
					t.rssiMin = st.RSSI
				}
				if t.liveSamples == 0 || st.RSSI > t.rssiMax {
					t.rssiMax = st.RSSI
				}
				t.liveSamples++
			}
			t.mu.Unlock()
			if playSound {
				platform.PlayGeigerBeep(hotPct)
			}
			if onUpdate != nil {
				onUpdate()
			}
		}
		sample()
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				sample()
			}
		}
	}()
}

func (t *wifiTab) loadProfiles(onUpdate func()) {
	t.mu.Lock()
	if t.profilesLoading {
		t.mu.Unlock()
		return
	}
	t.profilesLoading = true
	t.profilesLoaded = true
	t.mu.Unlock()
	if onUpdate != nil {
		onUpdate()
	}

	go func() {
		list, err := netcore.ListSavedWifiProfiles()
		t.mu.Lock()
		t.profilesLoading = false
		if err != nil {
			t.profilesErr = err.Error()
		} else {
			t.profilesErr = ""
			t.profiles = list
		}
		t.mu.Unlock()
		if onUpdate != nil {
			onUpdate()
		}
	}()
}

func (t *wifiTab) triggerScan(a *App, active bool) {
	t.mu.Lock()
	if t.scanning {
		t.mu.Unlock()
		return
	}
	t.scanning = true
	t.initialized = true
	t.scanGen++
	gen := t.scanGen
	liveRunning := t.liveRunning
	if t.bleOnceCancel != nil {
		t.bleOnceCancel()
	}
	bleCtx, bleCancel := context.WithCancel(context.Background())
	t.bleOnceCancel = bleCancel
	t.mu.Unlock()
	a.invalidate()

	go func() {
		defer bleCancel()

		var bleCh chan netcore.BLEStatus
		if !liveRunning {
			bleCh = make(chan netcore.BLEStatus, 1)
			go func() {
				bleCh <- netcore.ScanBLEOnce(bleCtx, 2*time.Second)
			}()
		}

		if active {
			_ = netcore.ScanWiFi(true)
			time.Sleep(1500 * time.Millisecond)
		}
		st := netcore.ScanWiFi(false)

		t.mu.Lock()
		if t.scanGen != gen {
			t.mu.Unlock()
			return
		}
		var blePtr *netcore.BLEStatus
		if t.bleStatus.Available {
			cp := t.bleStatus
			blePtr = &cp
		}
		rep := t.monitor.Ingest(time.Now(), &st, blePtr)
		t.status = &st
		t.airspace = rep
		t.scanning = false
		switch st.CurrentBand {
		case "6 GHz":
			t.bandIdx = 2
		case "5 GHz":
			t.bandIdx = 1
		case "2.4 GHz":
			t.bandIdx = 0
		}
		t.mu.Unlock()
		a.invalidate()

		if bleCh != nil {
			bleSt := <-bleCh
			if bleCtx.Err() != nil {
				return
			}
			t.mu.Lock()
			if t.scanGen != gen || t.liveRunning {
				t.mu.Unlock()
				return
			}
			t.bleStatus = bleSt
			if t.status != nil {
				t.airspace = t.monitor.Ingest(time.Now(), t.status, &bleSt)
			}
			t.mu.Unlock()
			a.invalidateTab(2)
		}
	}()
}

func (t *wifiTab) layout(gtx C, a *App) D {
	th := a.theme
	p := th.Palette

	t.mu.Lock()
	if !t.initialized {
		t.mu.Unlock()
		t.triggerScan(a, false)
		t.mu.Lock()
	}
	st := t.status
	scanning := t.scanning
	liveRunning := t.liveRunning
	profLoaded := t.profilesLoaded
	t.mu.Unlock()

	if t.scanBtn.Clicked(gtx) && !scanning {
		t.triggerScan(a, true)
	}
	if t.openLocBtn.Clicked(gtx) {
		if platform.IsMacOS() {
			netcore.RequestWifiLocationPermission()
			go func() {
				_ = platform.OpenURL("x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices")
			}()
		} else {
			go func() {
				_ = platform.OpenURL("ms-settings:privacy-location")
			}()
		}
	}
	if t.liveBtn.Clicked(gtx) {
		t.toggleLiveMonitor(func() { a.invalidateTab(2) })
	}
	if t.profRefBtn.Clicked(gtx) {
		t.loadProfiles(func() { a.invalidateTab(2) })
	}

	if st == nil {
		return GlassCard(gtx, p, unit.Dp(20), func(gtx C) D {
			return layout.Center.Layout(gtx, func(gtx C) D {
				return Label(gtx, th, unit.Sp(13), font.Medium, p.Accent, i18n.T("Сканирование Wi-Fi адаптера...", "Scanning Wi-Fi adapter..."))
			})
		})
	}

	if st.LocationBlocked && len(st.APs) == 0 && !st.Connected {
		return GlassCard(gtx, p, unit.Dp(20), func(gtx C) D {
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
				layout.Rigid(func(gtx C) D {
					bLbl := i18n.T("ТРЕБУЕТСЯ РАЗРЕШЕНИЕ WINDOWS", "WINDOWS PERMISSION REQUIRED")
					if platform.IsMacOS() {
						bLbl = i18n.T("ТРЕБУЕТСЯ РАЗРЕШЕНИЕ MACOS", "MACOS PERMISSION REQUIRED")
					}
					return Badge(gtx, th, bLbl, p.AmberSoft, p.Amber)
				}),
				layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
				layout.Rigid(func(gtx C) D {
					locTitle := i18n.T("Включите службы геолокации Windows для сканирования Wi-Fi", "Enable Windows Location Services to scan Wi-Fi")
					if platform.IsMacOS() {
						locTitle = i18n.T("Включите службы геолокации macOS для сканирования Wi-Fi", "Enable macOS Location Services to scan Wi-Fi")
					}
					return Label(gtx, th, unit.Sp(14), font.Bold, p.Text, locTitle)
				}),
				layout.Rigid(layout.Spacer{Height: unit.Dp(6)}.Layout),
				layout.Rigid(func(gtx C) D {
					return Label(gtx, th, unit.Sp(12.5), font.Normal, p.TextMuted, st.Error)
				}),
				layout.Rigid(layout.Spacer{Height: unit.Dp(14)}.Layout),
				layout.Rigid(func(gtx C) D {
					return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
						layout.Rigid(func(gtx C) D {
							return PillButton(gtx, th, &t.openLocBtn, i18n.T("Открыть настройки геолокации", "Open Location Settings"), BtnPrimary)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
						layout.Rigid(func(gtx C) D {
							return PillButton(gtx, th, &t.scanBtn, i18n.T("Повторить скан", "Retry Scan"), BtnSecondary)
						}),
					)
				}),
			)
		})
	}

	if !st.Available {
		return GlassCard(gtx, p, unit.Dp(20), func(gtx C) D {
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
				layout.Rigid(func(gtx C) D { return Label(gtx, th, unit.Sp(14), font.Medium, p.Amber, st.Error) }),
				layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
				layout.Rigid(func(gtx C) D {
					return PillButton(gtx, th, &t.scanBtn, i18n.T("Повторить поиск адаптера", "Retry Adapter Scan"), BtnSecondary)
				}),
			)
		})
	}

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		// Non-blocking warning banner when macOS masks SSID/BSSID until Location Services is enabled
		layout.Rigid(func(gtx C) D {
			if !st.LocationBlocked {
				return D{}
			}
			return layout.Inset{Bottom: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
				return GlassCard(gtx, p, unit.Dp(12), func(gtx C) D {
					return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
						layout.Flexed(1, func(gtx C) D {
							return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
								layout.Rigid(func(gtx C) D {
									return Label(gtx, th, unit.Sp(12.5), font.Bold, p.Amber,
										i18n.T("Имена Wi-Fi сетей (SSID) и MAC-адреса (BSSID) скрыты системой до включения геолокации", "Wi-Fi names (SSID) and MAC addresses (BSSID) are hidden by the system until Location Services are enabled"))
								}),
								layout.Rigid(layout.Spacer{Height: unit.Dp(2)}.Layout),
								layout.Rigid(func(gtx C) D {
									return Label(gtx, th, unit.Sp(11.5), font.Normal, p.TextMuted,
										i18n.T("Разрешите доступ HopGlass в «Службах геолокации» и нажмите «Повторить скан» — каналы, уровень сигнала и BLE-радар уже доступны ниже.", "Allow HopGlass in Location Services and click \"Retry Scan\" — channels, signal strength and BLE radar are already available below."))
								}),
							)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
						layout.Rigid(func(gtx C) D {
							return CompactButton(gtx, th, &t.openLocBtn, i18n.T("Открыть геолокацию", "Location Settings"), BtnPrimary)
						}),
					)
				})
			})
		}),
		// Top Mode Switcher Bar
		layout.Rigid(func(gtx C) D {
			return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
				layout.Rigid(func(gtx C) D {
					d, changed := SmallSegmentedControl(gtx, th,
						[]string{
							i18n.T("Эфир и каналы", "Spectrum & Channels"),
							i18n.T("Карта Wi-Fi (Радар)", "Wi-Fi Radar"),
							i18n.T("Монитор сигнала", "Signal Monitor"),
							i18n.T("Сохранённые пароли", "Saved Passwords"),
						},
						t.subClicks[:], &t.subIdx)
					if changed && t.subIdx == 3 && !profLoaded {
						t.loadProfiles(func() { a.invalidateTab(2) })
					}
					return d
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
				layout.Flexed(1, func(gtx C) D { return D{} }),
				layout.Rigid(func(gtx C) D {
					if t.subIdx == 1 {
						if liveRunning {
							return CompactButton(gtx, th, &t.liveBtn, i18n.T("Остановить радар", "Stop Radar"), BtnDanger)
						}
						return CompactButton(gtx, th, &t.liveBtn, i18n.T("Запустить Live-радар", "Start Live Radar"), BtnPrimary)
					}
					if t.subIdx == 2 {
						if liveRunning {
							return CompactButton(gtx, th, &t.liveBtn, i18n.T("Остановить мониторинг", "Stop Monitor"), BtnDanger)
						}
						return CompactButton(gtx, th, &t.liveBtn, i18n.T("Запустить Live-монитор", "Start Live Monitor"), BtnPrimary)
					}
					if t.subIdx == 3 {
						return CompactButton(gtx, th, &t.profRefBtn, i18n.T("Обновить профили", "Refresh Profiles"), BtnSecondary)
					}
					lbl := i18n.T("Сканировать эфир", "Scan Wi-Fi")
					if scanning {
						lbl = i18n.T("Сканирование...", "Scanning...")
					}
					return CompactButton(gtx, th, &t.scanBtn, lbl, BtnPrimary)
				}),
			)
		}),
		layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
		// Active sub-page
		layout.Flexed(1, func(gtx C) D {
			switch t.subIdx {
			case 1:
				return t.layoutRadar(gtx, a, st, liveRunning)
			case 2:
				return t.layoutLiveMonitor(gtx, a, st)
			case 3:
				return t.layoutSavedProfiles(gtx, a)
			default:
				return t.layoutSpectrum(gtx, a, st)
			}
		}),
	)
}

func (t *wifiTab) layoutSpectrum(gtx C, a *App, st *netcore.WifiStatus) D {
	th := a.theme
	p := th.Palette
	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		// Row 1: Current Wi-Fi KPI Tiles
		layout.Rigid(func(gtx C) D {
			ssid := st.CurrentSSID
			if !st.Connected {
				ssid = i18n.T("Не подключено", "Disconnected")
			}
			sigCol := p.Green
			if st.SignalPct < 45 {
				sigCol = p.Red
			} else if st.SignalPct < 70 {
				sigCol = p.Amber
			}
			chStr := "—"
			if st.CurrentChannel > 0 {
				chStr = i18n.Tf("Канал %d", "Channel %d", st.CurrentChannel)
			}
			return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
				layout.Flexed(1, func(gtx C) D {
					return MetricTile(gtx, th, i18n.T("Текущая Wi-Fi сеть", "Current Wi-Fi"), ssid, st.PhyType+" · "+st.Security, p.Text)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
				layout.Flexed(1, func(gtx C) D {
					return MetricTile(gtx, th, i18n.T("Уровень сигнала", "Signal Strength"), fmt.Sprintf("%d%%", st.SignalPct),
						fmt.Sprintf("RSSI: %d dBm", st.RSSI), sigCol)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
				layout.Flexed(1, func(gtx C) D {
					return MetricTile(gtx, th, i18n.T("Скорость линка", "Link Speed"), fmt.Sprintf("%.0f Mbps", st.RxMbps),
						i18n.Tf("Rx %.0f · Tx %.0f Мбит/с", "Rx %.0f · Tx %.0f Mbps", st.RxMbps, st.TxMbps), p.Accent)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
				layout.Flexed(1, func(gtx C) D {
					return MetricTile(gtx, th, i18n.T("Диапазон и канал", "Band & Channel"), chStr,
						fmt.Sprintf("%s · %d MHz", fallbackDash(st.CurrentBand), st.CurrentFreqMHz), p.Accent)
				}),
			)
		}),

		layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),

		// Row 2: Smart Channel Recommendation Banner
		layout.Rigid(func(gtx C) D {
			bg, border, fg, badgeTxt := p.GreenSoft, color.NRGBA{R: p.Green.R, G: p.Green.G, B: p.Green.B, A: 0x50}, p.Green, i18n.T("КАНАЛ СВОБОДЕН", "CHANNEL CLEAR")
			if st.Congested {
				bg, border, fg, badgeTxt = p.AmberSoft, color.NRGBA{R: p.Amber.R, G: p.Amber.G, B: p.Amber.B, A: 0x55}, p.Amber, i18n.T("СМЕНИТЕ КАНАЛ", "CHANGE CHANNEL")
			}
			return GlassCardColored(gtx, bg, border, color.NRGBA{}, unit.Dp(14), unit.Dp(14), func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D { return Badge(gtx, th, badgeTxt, p.Card, fg) }),
					layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
					layout.Flexed(1, func(gtx C) D {
						return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
							layout.Rigid(func(gtx C) D { return SingleLineSans(gtx, th, unit.Sp(13), font.Bold, p.Text, st.AdviceTitle) }),
							layout.Rigid(layout.Spacer{Height: unit.Dp(2)}.Layout),
							layout.Rigid(func(gtx C) D { return Label(gtx, th, unit.Sp(11.5), font.Normal, p.TextMuted, st.AdviceDetail) }),
						)
					}),
				)
			})
		}),

		layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),

		// Row 3: Channel Congestion Bar Chart
		layout.Rigid(func(gtx C) D {
			return GlassCard(gtx, p, unit.Dp(14), func(gtx C) D {
				t.mu.Lock()
				bandIdx := t.bandIdx
				t.mu.Unlock()

				channels := st.Channels24
				switch bandIdx {
				case 1:
					channels = st.Channels5
				case 2:
					channels = st.Channels6
				}
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								return SingleLineSans(gtx, th, unit.Sp(13), font.Medium, p.Text, i18n.T("Загруженность Wi-Fi каналов (ниже столбец — чище канал)", "Wi-Fi Channel Congestion (lower bar = cleaner channel)"))
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
							layout.Flexed(1, func(gtx C) D { return D{} }),
							layout.Rigid(func(gtx C) D {
								d, changed := SmallSegmentedControl(gtx, th, []string{"2.4 GHz (1–13)", "5 GHz (36–165)", "6 GHz (PSC)"}, t.bandClicks[:], &bandIdx)
								if changed {
									t.mu.Lock()
									t.bandIdx = bandIdx
									t.mu.Unlock()
								}
								return d
							}),
						)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawChannelChart(gtx, th, channels, unit.Dp(145))
					}),
				)
			})
		}),

		layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),

		// Row 4: Nearby Access Points Table (with MAC Vendor OUI!)
		layout.Flexed(1, func(gtx C) D {
			return GlassCard(gtx, p, unit.Dp(14), func(gtx C) D {
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return SingleLineSans(gtx, th, unit.Sp(13), font.Medium, p.Text, i18n.Tf("Точки доступа рядом (%d)", "Nearby Access Points (%d)", len(st.APs)))
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
					layout.Rigid(func(gtx C) D {
						return layout.Inset{Left: unit.Dp(6), Right: unit.Dp(6), Bottom: unit.Dp(5)}.Layout(gtx, func(gtx C) D {
							return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
								layout.Flexed(1, func(gtx C) D {
									return ClippedFlex(gtx, func(gtx C) D { return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, "SSID") })
								}),
								layout.Rigid(func(gtx C) D {
									return ClippedFixed(gtx, 132, func(gtx C) D { return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, "BSSID (MAC)") })
								}),
								layout.Rigid(func(gtx C) D {
									return ClippedFixed(gtx, 95, func(gtx C) D {
										return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, i18n.T("Производитель", "Vendor"))
									})
								}),
								layout.Rigid(func(gtx C) D {
									return ClippedFixed(gtx, 64, func(gtx C) D {
										return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, i18n.T("Диапазон", "Band"))
									})
								}),
								layout.Rigid(func(gtx C) D {
									return ClippedFixed(gtx, 56, func(gtx C) D {
										return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, i18n.T("Канал", "Channel"))
									})
								}),
								layout.Rigid(func(gtx C) D {
									return ClippedFixed(gtx, 108, func(gtx C) D {
										return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, i18n.T("Сигнал (RSSI)", "Signal (RSSI)"))
									})
								}),
								layout.Rigid(func(gtx C) D {
									return ClippedFixed(gtx, 62, func(gtx C) D {
										return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, i18n.T("~Дист.", "~Dist."))
									})
								}),
								layout.Rigid(func(gtx C) D {
									return ClippedFixed(gtx, 98, func(gtx C) D {
										return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, i18n.T("Защита / Шир.", "Sec / Width"))
									})
								}),
								layout.Rigid(func(gtx C) D {
									return ClippedFixed(gtx, 74, func(gtx C) D {
										return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, i18n.T("Стандарт", "Standard"))
									})
								}),
							)
						})
					}),
					layout.Rigid(func(gtx C) D { return HDivider(gtx, p.Divider) }),
					layout.Rigid(layout.Spacer{Height: unit.Dp(4)}.Layout),
					layout.Flexed(1, func(gtx C) D {
						return material.List(th.Mat, &t.apList).Layout(gtx, len(st.APs), func(gtx C, i int) D {
							ap := st.APs[i]
							sigCol := p.Green
							if ap.RSSI < -75 {
								sigCol = p.Red
							} else if ap.RSSI < -65 {
								sigCol = p.Amber
							}
							vendor := fallbackDash(netcore.LookupMACVendor(ap.BSSID))
							macro := op.Record(gtx.Ops)
							d := layout.Inset{Left: unit.Dp(6), Right: unit.Dp(6), Top: unit.Dp(5), Bottom: unit.Dp(5)}.Layout(gtx, func(gtx C) D {
								return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
									layout.Flexed(1, func(gtx C) D {
										return ClippedFlex(gtx, func(gtx C) D {
											if ap.IsCurrent {
												return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
													layout.Rigid(func(gtx C) D { return DrawDot(gtx, unit.Dp(7), p.Accent) }),
													layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
													layout.Rigid(func(gtx C) D {
														return SingleLineSans(gtx, th, unit.Sp(12), font.Medium, p.Accent, ap.SSID+i18n.T(" (текущая)", " (current)"))
													}),
												)
											}
											return SingleLineSans(gtx, th, unit.Sp(12), font.Medium, p.Text, ap.SSID)
										})
									}),
									layout.Rigid(func(gtx C) D {
										return ClippedFixed(gtx, 132, func(gtx C) D { return SingleLineMono(gtx, th, unit.Sp(11), font.Normal, p.TextMuted, ap.BSSID) })
									}),
									layout.Rigid(func(gtx C) D {
										return ClippedFixed(gtx, 95, func(gtx C) D { return SingleLineSans(gtx, th, unit.Sp(11.5), font.Normal, p.TextMuted, vendor) })
									}),
									layout.Rigid(func(gtx C) D {
										return ClippedFixed(gtx, 64, func(gtx C) D { return SingleLineMono(gtx, th, unit.Sp(11), font.Normal, p.TextMuted, ap.Band) })
									}),
									layout.Rigid(func(gtx C) D {
										return ClippedFixed(gtx, 56, func(gtx C) D {
											return SingleLineMono(gtx, th, unit.Sp(11.5), font.Bold, p.Text, fmt.Sprintf("Ch %d", ap.Channel))
										})
									}),
									layout.Rigid(func(gtx C) D {
										return ClippedFixed(gtx, 108, func(gtx C) D {
											return SingleLineMono(gtx, th, unit.Sp(11.5), font.Medium, sigCol, fmt.Sprintf("%d%% (%d dBm)", ap.SignalPct, ap.RSSI))
										})
									}),
									layout.Rigid(func(gtx C) D {
										dist := netcore.EstimateWifiDistanceMeters(ap.RSSI, ap.FrequencyMHz)
										return ClippedFixed(gtx, 62, func(gtx C) D {
											return SingleLineMono(gtx, th, unit.Sp(11), font.Normal, p.TextMuted, netcore.FormatWifiDistance(dist))
										})
									}),
									layout.Rigid(func(gtx C) D {
										secStr := fallbackDash(ap.Security)
										if ap.ChannelWidthMHz > 0 {
											secStr = fmt.Sprintf("%s · %dM", secStr, ap.ChannelWidthMHz)
										}
										secCol := p.TextMuted
										if strings.EqualFold(ap.Security, "Open") || strings.EqualFold(ap.Security, "WEP") {
											secCol = p.Red
										}
										return ClippedFixed(gtx, 98, func(gtx C) D { return SingleLineMono(gtx, th, unit.Sp(10.5), font.Medium, secCol, secStr) })
									}),
									layout.Rigid(func(gtx C) D {
										return ClippedFixed(gtx, 74, func(gtx C) D { return SingleLineMono(gtx, th, unit.Sp(11), font.Normal, p.TextDim, ap.PhyType) })
									}),
								)
							})
							call := macro.Stop()
							if ap.IsCurrent {
								FillRoundedRect(gtx, d.Size, unit.Dp(6), p.AccentSoft, color.NRGBA{})
							} else if i%2 == 1 {
								FillRoundedRect(gtx, d.Size, unit.Dp(5), p.RowAltBg, color.NRGBA{})
							}
							call.Add(gtx.Ops)
							return d
						})
					}),
				)
			})
		}),
	)
}

func (t *wifiTab) layoutLiveMonitor(gtx C, a *App, st *netcore.WifiStatus) D {
	th := a.theme
	p := th.Palette
	t.mu.Lock()
	sigHist := append([]float64(nil), t.sigPctHist...)
	rxHist := append([]float64(nil), t.rxMbpsHist...)
	rMin, rMax, cnt := t.rssiMin, t.rssiMax, t.liveSamples
	running := t.liveRunning
	t.mu.Unlock()

	bssid := "—"
	vendor := "—"
	for _, ap := range st.APs {
		if ap.IsCurrent {
			bssid = ap.BSSID
			vendor = fallbackDash(netcore.LookupMACVendor(ap.BSSID))
			break
		}
	}

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		layout.Rigid(func(gtx C) D {
			minMaxStr := i18n.T("Нажмите «Запустить Live-монитор»", "Click \"Start Live Monitor\"")
			if cnt > 0 {
				minMaxStr = i18n.Tf("Мин: %d dBm · Макс: %d dBm (%d точек)", "Min: %d dBm · Max: %d dBm (%d samples)", rMin, rMax, cnt)
			}
			sigCol := p.Green
			if st.SignalPct < 45 {
				sigCol = p.Red
			} else if st.SignalPct < 70 {
				sigCol = p.Amber
			}
			return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
				layout.Flexed(1, func(gtx C) D {
					return MetricTile(gtx, th, i18n.T("Сигнал (сейчас)", "Current Signal"), fmt.Sprintf("%d%% · %d dBm", st.SignalPct, st.RSSI), minMaxStr, sigCol)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
				layout.Flexed(1, func(gtx C) D {
					return MetricTile(gtx, th, i18n.T("Точка доступа (BSSID)", "Access Point (BSSID)"), bssid, i18n.T("Производитель: ", "Vendor: ")+vendor, p.Text)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
				layout.Flexed(1, func(gtx C) D {
					return MetricTile(gtx, th, i18n.T("Канал и скорость", "Channel & Rate"), fmt.Sprintf("Ch %d · %.0f Mbps", st.CurrentChannel, st.RxMbps),
						fmt.Sprintf("%s · %s · %s", st.CurrentBand, st.PhyType, st.Security), p.Accent)
				}),
			)
		}),
		layout.Rigid(layout.Spacer{Height: unit.Dp(12)}.Layout),
		layout.Flexed(1, func(gtx C) D {
			return GlassCard(gtx, p, unit.Dp(16), func(gtx C) D {
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								title := i18n.T("Мониторинг качества сигнала Wi-Fi (%) и скорости линка (Mbps)", "Wi-Fi Signal Quality (%) & Link Rate (Mbps)")
								if running {
									title = i18n.T("Live-мониторинг (обновление каждую 1 сек)", "Live Monitor (updating every 1s)")
								}
								return SingleLineSans(gtx, th, unit.Sp(13.5), font.Medium, p.Text, title)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
							layout.Flexed(1, func(gtx C) D { return D{} }),
							layout.Rigid(func(gtx C) D {
								return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
									layout.Rigid(func(gtx C) D { return DrawDot(gtx, unit.Dp(8), p.Accent) }),
									layout.Rigid(layout.Spacer{Width: unit.Dp(5)}.Layout),
									layout.Rigid(func(gtx C) D {
										return SingleLineSans(gtx, th, unit.Sp(11.5), font.Normal, p.TextMuted, i18n.T("Качество сигнала (%)", "Signal Quality (%)"))
									}),
									layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
									layout.Rigid(func(gtx C) D { return DrawDot(gtx, unit.Dp(8), p.Green) }),
									layout.Rigid(layout.Spacer{Width: unit.Dp(5)}.Layout),
									layout.Rigid(func(gtx C) D {
										return SingleLineSans(gtx, th, unit.Sp(11.5), font.Normal, p.TextMuted, i18n.T("Линк Rx (Mbps)", "Rx Link (Mbps)"))
									}),
								)
							}),
						)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
					layout.Rigid(func(gtx C) D {
						return Label(gtx, th, unit.Sp(12), font.Normal, p.TextDim,
							i18n.T("Удобно для поиска «мёртвых зон» Wi-Fi: запустите мониторинг и пройдитесь с ноутбуком по комнатам, отслеживая просадки dBm и скорости линка.", "Great for finding Wi-Fi dead zones: start monitoring and walk through rooms with your laptop to track dBm drops and link rate."))
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(12)}.Layout),
					layout.Flexed(1, func(gtx C) D {
						hDp := unit.Dp(260)
						if gtx.Constraints.Max.Y > 180 {
							hDp = unit.Dp(float32(gtx.Constraints.Max.Y) / gtx.Metric.PxPerDp)
						}
						return DrawThroughputChart(gtx, th, sigHist, rxHist, hDp)
					}),
				)
			})
		}),
	)
}

func (t *wifiTab) layoutSavedProfiles(gtx C, a *App) D {
	th := a.theme
	p := th.Palette

	t.mu.Lock()
	profs := append([]netcore.SavedWifiProfile(nil), t.profiles...)
	loading := t.profilesLoading
	errMsg := t.profilesErr
	t.mu.Unlock()

	if len(t.profShowBtns) < len(profs) {
		t.profShowBtns = make([]widget.Clickable, len(profs))
		t.profCopyBtns = make([]widget.Clickable, len(profs))
		t.profDelBtns = make([]widget.Clickable, len(profs))
	}

	for i, pr := range profs {
		if t.profShowBtns[i].Clicked(gtx) {
			if pr.Password != "" {
				t.profReveal[pr.Name] = !t.profReveal[pr.Name]
			} else if pr.Protected {
				name := pr.Name
				t.mu.Lock()
				t.profCopyMsg = i18n.Tf("Запрос пароля «%s» из Keychain...", "Requesting password for \"%s\" from Keychain...", name)
				t.profCopyUntil = time.Now().Add(4 * time.Second)
				t.mu.Unlock()
				retrievedMsg := i18n.Tf("Пароль от «%s» получен", "Password for \"%s\" retrieved", name)
				go func() {
					pw, err := netcore.RevealSavedWifiPassword(name)
					t.mu.Lock()
					if err != nil {
						t.profCopyMsg = err.Error()
						t.profCopyUntil = time.Now().Add(4 * time.Second)
					} else {
						for j := range t.profiles {
							if t.profiles[j].Name == name {
								t.profiles[j].Password = pw
								break
							}
						}
						t.profReveal[name] = true
						t.profCopyMsg = retrievedMsg
						t.profCopyUntil = time.Now().Add(2 * time.Second)
					}
					t.mu.Unlock()
					a.invalidate()
				}()
			}
		}
		if t.profCopyBtns[i].Clicked(gtx) {
			if pr.Password != "" {
				pw := pr.Password
				name := pr.Name
				copiedMsg := i18n.Tf("Пароль от «%s» скопирован", "Password for \"%s\" copied", name)
				go func() {
					if err := platform.CopyToClipboard(pw); err == nil {
						t.mu.Lock()
						t.profCopyMsg = copiedMsg
						t.profCopyUntil = time.Now().Add(2 * time.Second)
						t.mu.Unlock()
						a.invalidate()
					}
				}()
			} else if pr.Protected {
				name := pr.Name
				copiedMsg := i18n.Tf("Пароль от «%s» скопирован", "Password for \"%s\" copied", name)
				go func() {
					pw, err := netcore.RevealSavedWifiPassword(name)
					if err != nil {
						t.mu.Lock()
						t.profCopyMsg = err.Error()
						t.profCopyUntil = time.Now().Add(4 * time.Second)
						t.mu.Unlock()
						a.invalidate()
						return
					}
					_ = platform.CopyToClipboard(pw)
					t.mu.Lock()
					for j := range t.profiles {
						if t.profiles[j].Name == name {
							t.profiles[j].Password = pw
							break
						}
					}
					t.profCopyMsg = copiedMsg
					t.profCopyUntil = time.Now().Add(2 * time.Second)
					t.mu.Unlock()
					a.invalidate()
				}()
			}
		}
		if t.profDelBtns[i].Clicked(gtx) {
			name := pr.Name
			go func() {
				if err := netcore.DeleteSavedWifiProfile(name); err == nil {
					t.loadProfiles(a.invalidate)
				}
			}()
		}
	}

	t.mu.Lock()
	copyMsg := t.profCopyMsg
	copyUntil := t.profCopyUntil
	t.mu.Unlock()
	showCopy := time.Now().Before(copyUntil)
	if showCopy {
		gtx.Execute(op.InvalidateCmd{At: copyUntil})
	}

	return GlassCard(gtx, p, unit.Dp(16), func(gtx C) D {
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			layout.Rigid(func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						osLabel := "Windows"
						if platform.IsMacOS() {
							osLabel = "macOS"
						}
						return SingleLineSans(gtx, th, unit.Sp(13.5), font.Medium, p.Text,
							i18n.Tf("Сохранённые Wi-Fi сети %s (%d)", "Saved %s Wi-Fi Networks (%d)", osLabel, len(profs)))
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
					layout.Flexed(1, func(gtx C) D { return D{} }),
					layout.Rigid(func(gtx C) D {
						if showCopy && copyMsg != "" {
							return Badge(gtx, th, copyMsg, p.GreenSoft, p.Green)
						}
						return D{}
					}),
				)
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
			layout.Rigid(func(gtx C) D {
				return layout.Inset{Left: unit.Dp(6), Right: unit.Dp(6), Bottom: unit.Dp(5)}.Layout(gtx, func(gtx C) D {
					return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
						layout.Flexed(1, func(gtx C) D {
							return ClippedFlex(gtx, func(gtx C) D {
								return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, i18n.T("Имя сети (SSID)", "Network Name (SSID)"))
							})
						}),
						layout.Rigid(func(gtx C) D {
							return ClippedFixed(gtx, 120, func(gtx C) D {
								return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, i18n.T("Защита", "Security"))
							})
						}),
						layout.Rigid(func(gtx C) D {
							return ClippedFixed(gtx, 190, func(gtx C) D {
								return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, i18n.T("Пароль Wi-Fi", "Wi-Fi Password"))
							})
						}),
						layout.Rigid(func(gtx C) D {
							return ClippedFixed(gtx, 250, func(gtx C) D {
								return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, i18n.T("Действия", "Actions"))
							})
						}),
					)
				})
			}),
			layout.Rigid(func(gtx C) D { return HDivider(gtx, p.Divider) }),
			layout.Rigid(layout.Spacer{Height: unit.Dp(4)}.Layout),
			layout.Flexed(1, func(gtx C) D {
				if loading {
					return layout.Center.Layout(gtx, func(gtx C) D {
						return SingleLineSans(gtx, th, unit.Sp(12.5), font.Medium, p.TextMuted, i18n.T("Чтение сохранённых профилей Wi-Fi...", "Loading saved Wi-Fi profiles..."))
					})
				}
				if errMsg != "" {
					return layout.Center.Layout(gtx, func(gtx C) D {
						return SingleLineSans(gtx, th, unit.Sp(12.5), font.Normal, p.Amber, errMsg)
					})
				}
				if len(profs) == 0 {
					return layout.Center.Layout(gtx, func(gtx C) D {
						return SingleLineSans(gtx, th, unit.Sp(12.5), font.Normal, p.TextDim, i18n.T("Нет сохранённых Wi-Fi профилей", "No saved Wi-Fi profiles"))
					})
				}
				return material.List(th.Mat, &t.profList).Layout(gtx, len(profs), func(gtx C, i int) D {
					pr := profs[i]
					revealed := t.profReveal[pr.Name]
					passDisp := "—"
					canReveal := pr.Password != "" || pr.Protected
					if pr.Password != "" {
						if revealed {
							passDisp = pr.Password
						} else {
							passDisp = strings.Repeat("*", minInt(len(pr.Password), 12))
						}
					} else if pr.Protected {
						passDisp = i18n.T("Keychain (по запросу)", "Keychain (on demand)")
					} else if strings.EqualFold(pr.Auth, "Открытая") || strings.EqualFold(pr.Auth, "Open") {
						passDisp = i18n.T("(без пароля)", "(no password)")
					}
					authDisp := pr.Auth
					if strings.EqualFold(authDisp, "Открытая") || strings.EqualFold(authDisp, "Open") {
						authDisp = i18n.T("Открытая", "Open")
					}
					macro := op.Record(gtx.Ops)
					d := layout.Inset{Left: unit.Dp(6), Right: unit.Dp(6), Top: unit.Dp(5), Bottom: unit.Dp(5)}.Layout(gtx, func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Flexed(1, func(gtx C) D {
								return ClippedFlex(gtx, func(gtx C) D {
									return SingleLineSans(gtx, th, unit.Sp(12), font.Medium, p.Text, pr.Name)
								})
							}),
							layout.Rigid(func(gtx C) D {
								return ClippedFixed(gtx, 120, func(gtx C) D {
									return SingleLineSans(gtx, th, unit.Sp(11.5), font.Normal, p.TextMuted, authDisp)
								})
							}),
							layout.Rigid(func(gtx C) D {
								return ClippedFixed(gtx, 190, func(gtx C) D {
									col := p.TextDim
									if revealed && pr.Password != "" {
										col = p.Green
									}
									return SingleLineMono(gtx, th, unit.Sp(11.5), font.Medium, col, passDisp)
								})
							}),
							layout.Rigid(func(gtx C) D {
								return ClippedFixed(gtx, 250, func(gtx C) D {
									return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
										layout.Rigid(func(gtx C) D {
											if !canReveal {
												return D{}
											}
											lbl := i18n.T("Показать", "Show")
											if revealed && pr.Password != "" {
												lbl = i18n.T("Скрыть", "Hide")
											}
											return CompactButton(gtx, th, &t.profShowBtns[i], lbl, BtnSecondary)
										}),
										layout.Rigid(func(gtx C) D {
											if !canReveal {
												return D{}
											}
											return layout.Spacer{Width: unit.Dp(5)}.Layout(gtx)
										}),
										layout.Rigid(func(gtx C) D {
											if !canReveal {
												return D{}
											}
											return CompactButton(gtx, th, &t.profCopyBtns[i], i18n.T("Копир.", "Copy"), BtnSecondary)
										}),
										layout.Rigid(layout.Spacer{Width: unit.Dp(5)}.Layout),
										layout.Rigid(func(gtx C) D {
											return CompactButton(gtx, th, &t.profDelBtns[i], i18n.T("Забыть", "Forget"), BtnDanger)
										}),
									)
								})
							}),
						)
					})
					call := macro.Stop()
					if i%2 == 1 {
						FillRoundedRect(gtx, d.Size, unit.Dp(5), p.RowAltBg, color.NRGBA{})
					}
					call.Add(gtx.Ops)
					return d
				})
			}),
		)
	})
}

func (t *wifiTab) layoutRadar(gtx C, a *App, st *netcore.WifiStatus, liveRunning bool) D {
	th := a.theme
	p := th.Palette

	t.mu.Lock()
	bleSt := t.bleStatus
	rep := t.airspace
	soundOn := t.finderSound
	t.mu.Unlock()

	fSnap := t.finder.Snapshot(time.Now())
	if fSnap.Active {
		t.radar.finderTargetID = fSnap.TargetID
	} else {
		t.radar.finderTargetID = ""
	}

	if t.finderCloseBtn.Clicked(gtx) {
		t.finder.Stop()
		platform.StopGeigerBeep()
		t.mu.Lock()
		t.finderSound = false
		t.mu.Unlock()
		fSnap = netcore.SignalFinderSnapshot{}
		t.radar.finderTargetID = ""
	}
	if t.finderSoundBtn.Clicked(gtx) {
		t.mu.Lock()
		t.finderSound = !t.finderSound
		soundOn = t.finderSound
		t.mu.Unlock()
		if soundOn {
			platform.PlayGeigerBeep(fSnap.HotnessPct)
		} else {
			platform.StopGeigerBeep()
		}
	}

	if t.clearLogBtn.Clicked(gtx) {
		t.monitor.Reset()
		rep = t.monitor.Ingest(time.Now(), st, &bleSt)
		t.mu.Lock()
		t.airspace = rep
		t.mu.Unlock()
	}

	// Build unified proximity list matching radar layer filter (Wi-Fi + BLE), sorted closest-first
	type sideItem struct {
		isBLE     bool
		id        string
		title     string
		sub       string
		distM     float64
		col       color.NRGBA
		isNew     bool
		hasThreat bool
		isCurrent bool
	}
	bleCol := radarBLEColor(p.Dark)
	var aps []netcore.WifiAP
	if st != nil {
		aps = st.APs
	}
	radarNodes := buildWifiRadarNodes(aps, bleSt.Devices, rep, t.radar.bandFilter, image.Pt(400, 400))
	items := make([]sideItem, 0, len(radarNodes))
	for _, n := range radarNodes {
		if n.IsBLE {
			dev := n.BLE
			col := bleCol
			if n.HasThreat || dev.IsTracker {
				col = p.Red
			}
			sub := fmt.Sprintf("BLE · %d dBm · %s", dev.RSSI, dev.Class.Label())
			if dev.Vendor != "" {
				sub += " · " + dev.Vendor
			}
			items = append(items, sideItem{
				isBLE:     true,
				id:        n.ID,
				title:     dev.DisplayTitle(),
				sub:       sub,
				distM:     n.DistanceM,
				col:       col,
				isNew:     n.IsNew,
				hasThreat: n.HasThreat,
			})
			continue
		}
		ap := n.AP
		col := p.Green
		if n.HasThreat {
			col = p.Red
		} else if ap.IsCurrent {
			col = p.Accent
		} else if ap.RSSI < -75 {
			col = p.Red
		} else if ap.RSSI < -65 {
			col = p.Amber
		}
		name := ap.SSID
		if ap.IsCurrent {
			name += i18n.T(" (текущая)", " (current)")
		}
		vendor := ap.Vendor
		if vendor == "" {
			vendor = netcore.LookupMACVendor(ap.BSSID)
		}
		sec := fallbackDash(ap.Security)
		wPart := ""
		if ap.ChannelWidthMHz > 0 {
			wPart = fmt.Sprintf("/%dM", ap.ChannelWidthMHz)
		}
		clsTag := ""
		if ap.DeviceClass != "" && ap.DeviceClass != netcore.WifiClassRouter {
			clsTag = " · " + ap.DeviceClass.Label()
		}
		sub := fmt.Sprintf("%d dBm · %s Ch %d%s · %s%s", ap.RSSI, ap.Band, ap.Channel, wPart, sec, clsTag)
		if vendor != "" && clsTag == "" {
			sub += " · " + vendor
		}
		items = append(items, sideItem{
			isBLE:     false,
			id:        n.ID,
			title:     name,
			sub:       sub,
			distM:     n.DistanceM,
			col:       col,
			isNew:     n.IsNew,
			hasThreat: n.HasThreat,
			isCurrent: ap.IsCurrent,
		})
	}
	// Sort unified proximity list: threats first, then current Wi-Fi, then closest distance first
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].hasThreat != items[j].hasThreat {
			return items[i].hasThreat
		}
		if items[i].isCurrent != items[j].isCurrent {
			return items[i].isCurrent
		}
		return items[i].distM < items[j].distM
	})
	if len(t.radarRowClicks) < len(items) {
		t.radarRowClicks = make([]widget.Clickable, len(items)+4)
	}

	radarContent := func(gtx C) D {
		launchFinder := func(id string, src netcore.SignalSource, title string) {
			t.startFinder(id, src, title, st, &bleSt, func() { a.invalidateTab(2) })
			fSnap = t.finder.Snapshot(time.Now())
			t.radar.finderTargetID = fSnap.TargetID
		}

		if t.finderQuickBtn.Clicked(gtx) && t.radar.selectedID != "" {
			for _, it := range items {
				if strings.EqualFold(it.id, t.radar.selectedID) {
					src := netcore.SignalSourceWiFi
					if it.isBLE {
						src = netcore.SignalSourceBLE
					}
					launchFinder(it.id, src, it.title)
					break
				}
			}
		}

		d := layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
			// Left: Interactive Wi-Fi + BLE Proximity Radar Canvas
			layout.Flexed(1.30, func(gtx C) D {
				return GlassCard(gtx, p, unit.Dp(12), func(gtx C) D {
					return t.radar.layout(gtx, th, st, bleSt, rep, liveRunning)
				})
			}),
			layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
			// Right: Signal Finder (when active) OR Live Proximity List + Airspace Event Log
			layout.Flexed(0.70, func(gtx C) D {
				if fSnap.Active {
					return t.layoutSignalFinderPanel(gtx, th, fSnap, soundOn, liveRunning)
				}
				return GlassCard(gtx, p, unit.Dp(12), func(gtx C) D {
					return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
						layout.Rigid(func(gtx C) D {
							return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
								layout.Rigid(func(gtx C) D {
									d, _ := SmallSegmentedControl(gtx, th,
										[]string{
											i18n.Tf("Эфир (%d)", "Airspace (%d)", len(items)),
											i18n.Tf("Журнал (%d)", "Events (%d)", len(rep.Events)),
										},
										t.radarSideClicks[:], &t.radarSideIdx)
									return d
								}),
								layout.Flexed(1, func(gtx C) D { return D{} }),
								layout.Rigid(func(gtx C) D {
									if t.radarSideIdx == 0 && t.radar.selectedID != "" {
										return CompactButton(gtx, th, &t.finderQuickBtn, i18n.T("Найти", "Find"), BtnPrimary)
									}
									if t.radarSideIdx == 1 && len(rep.Events) > 0 {
										return CompactButton(gtx, th, &t.clearLogBtn, i18n.T("Сброс", "Clear"), BtnGhost)
									}
									if liveRunning {
										return Badge(gtx, th, "LIVE", p.GreenSoft, p.Green)
									}
									return Badge(gtx, th, i18n.T("СНИМОК", "SNAPSHOT"), p.SegmentBg, p.TextMuted)
								}),
							)
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(5)}.Layout),
						// Honest BLE adapter status bar
						layout.Rigid(func(gtx C) D {
							bleMsg := bleSt.StatusText
							if bleMsg == "" || bleMsg == "BLE: ожидание скана" {
								bleMsg = i18n.T("BLE: ожидание скана", "BLE: waiting to scan")
							} else if bleMsg == "Остановлен" || bleMsg == "Stopped" {
								bleMsg = i18n.T("Остановлен", "Stopped")
							}
							bleMsgCol := p.TextDim
							if bleSt.Error != "" {
								bleMsg = bleSt.Error
								bleMsgCol = p.Amber
							} else if bleSt.Available {
								bleMsg = i18n.Tf("Bluetooth BLE: %s (найдено %d)", "Bluetooth BLE: %s (%d found)", bleSt.StatusText, len(bleSt.Devices))
								if bleSt.Running {
									bleMsgCol = bleCol
								}
							}
							return SingleLineSans(gtx, th, unit.Sp(10.5), font.Normal, bleMsgCol, bleMsg)
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(5)}.Layout),
						layout.Rigid(func(gtx C) D { return HDivider(gtx, p.Divider) }),
						layout.Rigid(layout.Spacer{Height: unit.Dp(4)}.Layout),
						layout.Flexed(1, func(gtx C) D {
							if t.radarSideIdx == 1 {
								if len(rep.Events) == 0 {
									return layout.Center.Layout(gtx, func(gtx C) D {
										return Label(gtx, th, unit.Sp(11.5), font.Normal, p.TextDim,
											i18n.T("Событий пока нет. Запустите Live-радар — новые и исчезнувшие устройства появятся здесь.", "No events yet. Start Live Radar to track new and vanished devices here."))
									})
								}
								return material.List(th.Mat, &t.eventList).Layout(gtx, len(rep.Events), func(gtx C, i int) D {
									ev := rep.Events[i]
									tag := i18n.T("НОВОЕ", "NEW")
									tagCol := p.Green
									tagBg := p.GreenSoft
									switch ev.Kind {
									case netcore.EventDisappeared:
										tag = i18n.T("УШЛО", "GONE")
										tagCol = p.TextMuted
										tagBg = p.SegmentBg
									case netcore.EventThreat:
										tag = i18n.T("УГРОЗА", "THREAT")
										tagCol = p.Red
										tagBg = p.RedSoft
									default:
										if ev.Severity == netcore.SeverityWarn {
											tag = i18n.T("БЛИЗКО", "NEAR")
											tagCol = p.Amber
											tagBg = p.AmberSoft
										}
									}
									macro := op.Record(gtx.Ops)
									d := layout.Inset{Left: unit.Dp(6), Right: unit.Dp(6), Top: unit.Dp(5), Bottom: unit.Dp(5)}.Layout(gtx, func(gtx C) D {
										return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
											layout.Rigid(func(gtx C) D {
												return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
													layout.Rigid(func(gtx C) D { return Badge(gtx, th, tag, tagBg, tagCol) }),
													layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
													layout.Flexed(1, func(gtx C) D {
														return ClippedFlex(gtx, func(gtx C) D {
															return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.Text, ev.Title)
														})
													}),
													layout.Rigid(func(gtx C) D {
														return SingleLineMono(gtx, th, unit.Sp(9.5), font.Normal, p.TextDim, ev.Time.Format("15:04:05"))
													}),
												)
											}),
											layout.Rigid(layout.Spacer{Height: unit.Dp(2)}.Layout),
											layout.Rigid(func(gtx C) D {
												return SingleLineMono(gtx, th, unit.Sp(9.5), font.Normal, p.TextDim, ev.Detail)
											}),
										)
									})
									call := macro.Stop()
									if i%2 == 1 {
										FillRoundedRect(gtx, d.Size, unit.Dp(5), p.RowAltBg, color.NRGBA{})
									}
									call.Add(gtx.Ops)
									return d
								})
							}

							if len(items) == 0 {
								return layout.Center.Layout(gtx, func(gtx C) D {
									return Label(gtx, th, unit.Sp(12), font.Normal, p.TextDim, i18n.T("Нет устройств в выбранном слое", "No devices in selected layer"))
								})
							}
							return material.List(th.Mat, &t.radarList).Layout(gtx, len(items), func(gtx C, i int) D {
								it := items[i]
								click := &t.radarRowClicks[i]
								if click.Clicked(gtx) {
									if strings.EqualFold(t.radar.selectedID, it.id) {
										t.radar.selectedID = ""
									} else {
										t.radar.selectedID = it.id
									}
								}
								selected := t.radar.selectedID != "" && strings.EqualFold(t.radar.selectedID, it.id)

								var rowBg, rowBdr color.NRGBA
								if selected {
									rowBg = p.AccentSoft
									rowBdr = color.NRGBA{R: p.Accent.R, G: p.Accent.G, B: p.Accent.B, A: 0x66}
								} else if it.hasThreat {
									rowBg = p.RedSoft
									rowBdr = color.NRGBA{R: p.Red.R, G: p.Red.G, B: p.Red.B, A: 0x55}
								} else if click.Hovered() {
									rowBg = p.CardHover
								} else if i%2 == 1 {
									rowBg = p.RowAltBg
								}

								return click.Layout(gtx, func(gtx C) D {
									macro := op.Record(gtx.Ops)
									d := layout.Inset{Left: unit.Dp(7), Right: unit.Dp(7), Top: unit.Dp(5.5), Bottom: unit.Dp(5.5)}.Layout(gtx, func(gtx C) D {
										return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
											layout.Rigid(func(gtx C) D {
												return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
													layout.Rigid(func(gtx C) D { return DrawDot(gtx, unit.Dp(7), it.col) }),
													layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
													layout.Flexed(1, func(gtx C) D {
														lbl := it.title
														if it.isNew {
															lbl = "[NEW] " + lbl
														}
														return ClippedFlex(gtx, func(gtx C) D {
															return SingleLineSans(gtx, th, unit.Sp(11.5), font.Medium, p.Text, lbl)
														})
													}),
													layout.Rigid(func(gtx C) D {
														return SingleLineMono(gtx, th, unit.Sp(11), font.Bold, it.col, netcore.FormatWifiDistance(it.distM))
													}),
												)
											}),
											layout.Rigid(layout.Spacer{Height: unit.Dp(2)}.Layout),
											layout.Rigid(func(gtx C) D {
												return SingleLineMono(gtx, th, unit.Sp(9.8), font.Normal, p.TextDim, it.sub)
											}),
										)
									})
									call := macro.Stop()
									if rowBg.A > 0 || rowBdr.A > 0 {
										FillRoundedRect(gtx, d.Size, unit.Dp(6), rowBg, rowBdr)
									}
									call.Add(gtx.Ops)
									return d
								})
							})
						}),
					)
				})
			}),
		)
		if req := t.radar.pendingFinder; req != nil {
			t.radar.pendingFinder = nil
			launchFinder(req.ID, req.Source, req.Title)
			gtx.Execute(op.InvalidateCmd{})
		}
		return d
	}

	if len(rep.Alerts) == 0 {
		return radarContent(gtx)
	}

	topAlert := rep.Alerts[0]
	bg, bdr, fg, badgeTxt := p.AmberSoft, color.NRGBA{R: p.Amber.R, G: p.Amber.G, B: p.Amber.B, A: 0x60}, p.Amber, i18n.T("ВНИМАНИЕ ЭФИРА", "AIRSPACE NOTICE")
	if topAlert.Severity == netcore.SeverityAlert {
		bg, bdr, fg, badgeTxt = p.RedSoft, color.NRGBA{R: p.Red.R, G: p.Red.G, B: p.Red.B, A: 0x66}, p.Red, i18n.T("УГРОЗА ЭФИРА", "AIRSPACE THREAT")
	}
	extra := ""
	if len(rep.Alerts) > 1 {
		extra = i18n.Tf(" (+ещё %d)", " (+%d more)", len(rep.Alerts)-1)
	}

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		layout.Rigid(func(gtx C) D {
			return GlassCardColored(gtx, bg, bdr, color.NRGBA{}, unit.Dp(10), unit.Dp(10), func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D { return Badge(gtx, th, badgeTxt, p.Card, fg) }),
					layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
					layout.Flexed(1, func(gtx C) D {
						return SingleLineSans(gtx, th, unit.Sp(12), font.Bold, p.Text, topAlert.Title+extra+" — "+topAlert.Detail)
					}),
				)
			})
		}),
		layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
		layout.Flexed(1, radarContent),
	)
}

func (t *wifiTab) startFinder(id string, src netcore.SignalSource, title string, st *netcore.WifiStatus, bleSt *netcore.BLEStatus, onUpdate func()) {
	now := time.Now()
	t.finder.Start(id, src, title, now)
	t.finder.Ingest(now, st, bleSt)
	t.mu.Lock()
	needLive := !t.liveRunning
	t.mu.Unlock()
	if needLive {
		t.toggleLiveMonitor(onUpdate)
	}
}

func finderHotnessColor(p Palette, pct int) color.NRGBA {
	switch {
	case pct >= 85:
		return p.Red
	case pct >= 60:
		return p.Green
	case pct >= 30:
		return p.Amber
	default:
		return p.Accent
	}
}

func (t *wifiTab) layoutSignalFinderPanel(gtx C, th *Theme, snap netcore.SignalFinderSnapshot, soundOn bool, liveRunning bool) D {
	p := th.Palette

	hotCol := finderHotnessColor(p, snap.HotnessPct)
	if snap.SourceError != "" || (!snap.Present && snap.Samples > 0) {
		hotCol = p.Red
	}

	trendTxt, trendBg, trendFg := i18n.T("СБОР ДАННЫХ...", "SAMPLING..."), p.AccentSoft, p.Accent
	if snap.SourceError != "" {
		trendTxt = i18n.Tf("ОШИБКА АДАПТЕРА (%s)", "ADAPTER ERROR (%s)", string(snap.TargetSource))
		trendBg, trendFg = p.RedSoft, p.Red
	} else {
		switch snap.Trend {
		case netcore.TrendWarming:
			trendTxt = i18n.Tf("ТЕПЛЕЕ (+%.1f dB) — ПРИБЛИЖАЕТЕСЬ", "WARMER (+%.1f dB) — CLOSER", snap.TrendDeltaDB)
			trendBg, trendFg = p.GreenSoft, p.Green
		case netcore.TrendCooling:
			trendTxt = i18n.Tf("ХОЛОДНЕЕ (%.1f dB) — ОТДАЛЯЕТЕСЬ", "COLDER (%.1f dB) — FARTHER", snap.TrendDeltaDB)
			trendBg, trendFg = p.AccentSoft, p.Accent
		case netcore.TrendSteady:
			trendTxt = i18n.T("СИГНАЛ СТАБИЛЕН (НА МЕСТЕ)", "SIGNAL STEADY")
			trendBg, trendFg = p.SegmentBg, p.TextMuted
		case netcore.TrendLost:
			trendTxt = i18n.Tf("СИГНАЛ ПОТЕРЯН (%d с)", "SIGNAL LOST (%d s)", snap.LostSec)
			trendBg, trendFg = p.RedSoft, p.Red
		}
	}

	soundLbl := i18n.T("Звук: Выкл", "Sound: Off")
	soundStyle := BtnSecondary
	if soundOn {
		soundLbl = i18n.T("Звук: Вкл", "Sound: On")
		soundStyle = BtnPrimary
	}

	elapsedStr := fmt.Sprintf("%02d:%02d", snap.ElapsedSec/60, snap.ElapsedSec%60)
	rssiStr := "—"
	distStr := "—"
	peakStr := i18n.T("Ожидание пика...", "Waiting for peak...")
	if snap.Samples > 0 {
		rssiStr = fmt.Sprintf("%d dBm", snap.CurrentRSSI)
		distStr = netcore.FormatWifiDistance(snap.CurrentDistM)
		peakStr = i18n.Tf("Пик: %d dBm (%s) · мин: %d dBm", "Peak: %d dBm (%s) · min: %d dBm",
			snap.BestRSSI, netcore.FormatWifiDistance(snap.BestDistM), snap.WorstRSSI)
	}

	return GlassCard(gtx, p, unit.Dp(12), func(gtx C) D {
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			// Header
			layout.Rigid(func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return SingleLineSans(gtx, th, unit.Sp(13), font.Bold, p.Text, i18n.T("Пеленгатор", "Signal Finder"))
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx C) D {
						return Badge(gtx, th, string(snap.TargetSource), p.AccentSoft, p.Accent)
					}),
					layout.Flexed(1, func(gtx C) D { return D{} }),
					layout.Rigid(func(gtx C) D {
						return CompactButton(gtx, th, &t.finderSoundBtn, soundLbl, soundStyle)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(5)}.Layout),
					layout.Rigid(func(gtx C) D {
						return CompactButton(gtx, th, &t.finderCloseBtn, i18n.T("Закрыть", "Close"), BtnGhost)
					}),
				)
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(6)}.Layout),
			layout.Rigid(func(gtx C) D { return HDivider(gtx, p.Divider) }),
			layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
			// Target info
			layout.Rigid(func(gtx C) D {
				return SingleLineSans(gtx, th, unit.Sp(12.5), font.Bold, p.Text, snap.TargetTitle)
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(2)}.Layout),
			layout.Rigid(func(gtx C) D {
				liveTag := i18n.T("пауза", "paused")
				if liveRunning {
					liveTag = i18n.T("LIVE 1с", "LIVE 1s")
				}
				return SingleLineMono(gtx, th, unit.Sp(10), font.Normal, p.TextDim,
					i18n.Tf("%s · поиск %s · замеров: %d · %s", "%s · search %s · samples: %d · %s", snap.TargetID, elapsedStr, snap.Samples, liveTag))
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
			// Trend banner
			layout.Rigid(func(gtx C) D {
				return GlassCardColored(gtx, trendBg, color.NRGBA{R: trendFg.R, G: trendFg.G, B: trendFg.B, A: 0x55}, color.NRGBA{}, unit.Dp(8), unit.Dp(8), func(gtx C) D {
					return SingleLineSans(gtx, th, unit.Sp(11.5), font.Bold, trendFg, trendTxt)
				})
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
			// Big Hot/Cold metric row
			layout.Rigid(func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Baseline}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return SingleLineMono(gtx, th, unit.Sp(24), font.Bold, hotCol, fmt.Sprintf("%d%%", snap.HotnessPct))
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
					layout.Rigid(func(gtx C) D {
						return SingleLineMono(gtx, th, unit.Sp(13), font.Bold, p.Text, rssiStr)
					}),
					layout.Flexed(1, func(gtx C) D { return D{} }),
					layout.Rigid(func(gtx C) D {
						return SingleLineMono(gtx, th, unit.Sp(13), font.Bold, hotCol, distStr)
					}),
				)
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(6)}.Layout),
			// Hot/Cold progress bar (pure FillRoundedRect, 0 GPU overhead, HiDPI-safe)
			layout.Rigid(func(gtx C) D {
				barW := gtx.Constraints.Max.X
				if barW < 40 {
					barW = 40
				}
				barH := gtx.Dp(unit.Dp(14))
				FillRoundedRect(gtx, image.Pt(barW, barH), unit.Dp(7), p.SegmentBg, p.Border)
				fillW := barW * snap.HotnessPct / 100
				if fillW > 0 {
					if fillW < barH {
						fillW = barH
					}
					if fillW > barW {
						fillW = barW
					}
					FillRoundedRect(gtx, image.Pt(fillW, barH), unit.Dp(7), hotCol, color.NRGBA{})
				}
				return D{Size: image.Pt(barW, barH)}
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
			// Peak record
			layout.Rigid(func(gtx C) D {
				return SingleLineMono(gtx, th, unit.Sp(10.5), font.Medium, p.TextMuted, peakStr)
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
			// Zone / neighbor hint
			layout.Rigid(func(gtx C) D {
				return Label(gtx, th, unit.Sp(11.5), font.Normal, p.Text, snap.ZoneHint)
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
			// Live signal history bar chart
			layout.Rigid(func(gtx C) D {
				return SingleLineSans(gtx, th, unit.Sp(10.5), font.Medium, p.TextDim, i18n.T("История силы сигнала (последние 40 замеров)", "Signal Strength History (last 40 samples)"))
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(5)}.Layout),
			layout.Flexed(1, func(gtx C) D {
				return drawFinderSparkline(gtx, p, snap.History)
			}),
		)
	})
}

func drawFinderSparkline(gtx C, p Palette, hist []float64) D {
	w := gtx.Constraints.Max.X
	h := gtx.Constraints.Max.Y
	minH := gtx.Dp(unit.Dp(72))
	maxH := gtx.Dp(unit.Dp(140))
	if h <= 0 || h > maxH {
		h = maxH
	}
	if h < minH {
		h = minH
	}
	if w < 60 {
		w = 60
	}
	sz := image.Pt(w, h)
	FillRoundedRect(gtx, sz, unit.Dp(8), p.SegmentBg, p.Border)

	pad := gtx.Dp(unit.Dp(6))
	plotW := w - pad*2
	plotH := h - pad*2
	if plotW <= 4 || plotH <= 4 || len(hist) == 0 {
		return D{Size: sz}
	}

	const maxSlots = 40
	gap := gtx.Dp(unit.Dp(2))
	if gap < 1 {
		gap = 1
	}
	barW := (plotW - gap*(maxSlots-1)) / maxSlots
	if barW < 2 {
		barW = 2
	}

	startSlot := maxSlots - len(hist)
	if startSlot < 0 {
		startSlot = 0
		hist = hist[len(hist)-maxSlots:]
	}
	for i, val := range hist {
		if val < 0 {
			val = 0
		}
		if val > 100 {
			val = 100
		}
		bh := int(float64(plotH) * val / 100.0)
		if bh < 2 {
			bh = 2
		}
		x := pad + (startSlot+i)*(barW+gap)
		if x+barW > w-pad {
			break
		}
		y := pad + plotH - bh
		col := finderHotnessColor(p, int(val))
		rect := image.Rect(x, y, x+barW, pad+plotH)
		paint.FillShape(gtx.Ops, col, clip.Rect(rect).Op())
	}
	return D{Size: sz}
}

var _ = image.Point{}
