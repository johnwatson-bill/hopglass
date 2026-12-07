package ui

import (
	"context"
	"fmt"
	"image/color"
	"strings"
	"sync"
	"time"

	"gioui.org/font"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/unit"
	"gioui.org/widget"
	"gioui.org/widget/material"

	"hopglass/internal/i18n"
	"hopglass/internal/netcore"
	"hopglass/internal/platform"
)

type optimizerTab struct {
	mu          sync.Mutex
	initialized bool
	busy        bool
	statusMsg   string
	statusIsErr bool

	tcpState  *netcore.TCPStackState
	tcpBackup *netcore.TCPStackState

	// DNS benchmark & switcher
	dnsBench    map[string]netcore.DNSBenchResult
	dnsBenching bool
	dnsBtns     [6]widget.Clickable
	benchBtn    widget.Clickable

	// TCP profile & rollback buttons
	refreshBtn   widget.Clickable
	lowLatBtn    widget.Clickable
	winDefBtn    widget.Clickable
	rollbackBtn  widget.Clickable
	toggleRSCBtn widget.Clickable
	toggleECNBtn widget.Clickable

	// Quick Network Maintenance tools
	flushDNSBtn  widget.Clickable
	clearARPBtn  widget.Clickable
	renewDHCPBtn widget.Clickable
	openHostsBtn widget.Clickable
	hostsEntries []netcore.HostsEntry

	pageList widget.List
}

func newOptimizerTab() *optimizerTab {
	t := &optimizerTab{
		dnsBench: make(map[string]netcore.DNSBenchResult),
	}
	t.pageList.Axis = layout.Vertical
	return t
}

func (t *optimizerTab) refreshAll(a *App) {
	t.mu.Lock()
	if t.busy {
		t.mu.Unlock()
		return
	}
	t.busy = true
	t.initialized = true
	t.mu.Unlock()
	a.invalidate()

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		st, err := netcore.ReadTCPStackState(ctx)
		bak, _ := netcore.LoadTCPStackBackup()
		hosts, _ := netcore.ReadActiveHostsEntries()

		t.mu.Lock()
		t.busy = false
		if err != nil {
			t.statusMsg = err.Error()
			t.statusIsErr = true
		} else {
			t.tcpState = &st
		}
		t.tcpBackup = bak
		t.hostsEntries = hosts
		t.mu.Unlock()
		a.invalidate()
	}()
}

func (t *optimizerTab) runAsyncAction(a *App, label string, fn func(context.Context) (string, error)) {
	t.mu.Lock()
	if t.busy {
		t.mu.Unlock()
		return
	}
	t.busy = true
	t.statusMsg = label + "..."
	t.statusIsErr = false
	t.mu.Unlock()
	a.invalidate()

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 18*time.Second)
		defer cancel()
		msg, err := fn(ctx)
		st, stErr := netcore.ReadTCPStackState(ctx)
		bak, _ := netcore.LoadTCPStackBackup()
		hosts, _ := netcore.ReadActiveHostsEntries()

		t.mu.Lock()
		t.busy = false
		if err != nil {
			t.statusMsg = err.Error()
			t.statusIsErr = true
		} else {
			t.statusMsg = msg
			t.statusIsErr = false
		}
		if stErr == nil {
			t.tcpState = &st
		}
		t.tcpBackup = bak
		t.hostsEntries = hosts
		t.mu.Unlock()
		a.invalidate()
	}()
}

func (t *optimizerTab) runDNSBench(a *App) {
	t.mu.Lock()
	if t.dnsBenching {
		t.mu.Unlock()
		return
	}
	t.dnsBenching = true
	t.mu.Unlock()
	a.invalidate()

	bind := a.currentBinding()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		res := netcore.BenchmarkDNSPresets(ctx, bind)
		t.mu.Lock()
		t.dnsBench = res
		t.dnsBenching = false
		t.mu.Unlock()
		a.invalidate()
	}()
}

func (t *optimizerTab) layout(gtx C, a *App) D {
	th := a.theme
	p := th.Palette

	t.mu.Lock()
	if !t.initialized {
		t.mu.Unlock()
		t.refreshAll(a)
		t.runDNSBench(a)
		t.mu.Lock()
	}
	st := t.tcpState
	bak := t.tcpBackup
	busy := t.busy
	statusMsg := t.statusMsg
	statusErr := t.statusIsErr
	bench := make(map[string]netcore.DNSBenchResult, len(t.dnsBench))
	for k, v := range t.dnsBench {
		bench[k] = v
	}
	benching := t.dnsBenching
	hosts := append([]netcore.HostsEntry(nil), t.hostsEntries...)
	t.mu.Unlock()

	if t.refreshBtn.Clicked(gtx) {
		t.refreshAll(a)
	}
	if t.lowLatBtn.Clicked(gtx) {
		t.runAsyncAction(a, i18n.T("Применение безопасного профиля «Низкий пинг»", "Applying Low Latency profile"), func(ctx context.Context) (string, error) {
			return netcore.ApplyTCPStackState(ctx, netcore.PresetLowLatencyTCP())
		})
	}
	if t.winDefBtn.Clicked(gtx) {
		lbl := i18n.T("Восстановление стандарта Windows", "Restoring Windows defaults")
		if platform.IsMacOS() {
			lbl = i18n.T("Восстановление стандарта macOS", "Restoring macOS defaults")
		}
		t.runAsyncAction(a, lbl, func(ctx context.Context) (string, error) {
			return netcore.ApplyTCPStackState(ctx, netcore.PresetWindowsDefaultTCP())
		})
	}
	if t.rollbackBtn.Clicked(gtx) {
		t.runAsyncAction(a, i18n.T("Откат TCP/IP к сохранённому снимку", "Rolling back TCP/IP to backup snapshot"), func(ctx context.Context) (string, error) {
			return netcore.RollbackTCPStack(ctx)
		})
	}
	if t.toggleRSCBtn.Clicked(gtx) && st != nil {
		next := *st
		if next.RSC == "enabled" {
			next.RSC = "disabled"
		} else {
			next.RSC = "enabled"
		}
		t.runAsyncAction(a, i18n.T("Переключение RSC", "Toggling RSC"), func(ctx context.Context) (string, error) {
			return netcore.ApplyTCPStackState(ctx, next)
		})
	}
	if t.toggleECNBtn.Clicked(gtx) && st != nil {
		next := *st
		if next.ECN == "enabled" {
			next.ECN = "disabled"
		} else {
			next.ECN = "enabled"
		}
		t.runAsyncAction(a, i18n.T("Переключение ECN", "Toggling ECN"), func(ctx context.Context) (string, error) {
			return netcore.ApplyTCPStackState(ctx, next)
		})
	}
	if t.benchBtn.Clicked(gtx) {
		t.runDNSBench(a)
	}
	for i, pr := range netcore.BuiltinDNSPresets {
		if i < len(t.dnsBtns) && t.dnsBtns[i].Clicked(gtx) {
			preset := pr
			ifIdx := a.currentBinding().IfIndex
			presetName, _ := localizedDNSPreset(preset)
			t.runAsyncAction(a, i18n.T("Применение ", "Applying ")+presetName, func(ctx context.Context) (string, error) {
				msg, err := netcore.ApplyAdapterDNS(ctx, ifIdx, preset)
				if err == nil {
					go func() { a.refreshInterfaces(); a.invalidate() }()
				}
				return msg, err
			})
		}
	}
	if t.flushDNSBtn.Clicked(gtx) {
		t.runAsyncAction(a, i18n.T("Очистка кэша DNS", "Flushing DNS cache"), netcore.FlushWindowsDNSCache)
	}
	if t.clearARPBtn.Clicked(gtx) {
		t.runAsyncAction(a, i18n.T("Очистка ARP-таблицы", "Clearing ARP cache"), netcore.ClearWindowsARPCache)
	}
	if t.renewDHCPBtn.Clicked(gtx) {
		t.runAsyncAction(a, i18n.T("Обновление IP по DHCP", "Renewing DHCP lease"), netcore.RenewWindowsDHCP)
	}
	if t.openHostsBtn.Clicked(gtx) {
		_ = platform.OpenTextFile(netcore.HostsFilePath())
	}

	// Current adapter DNS servers for display
	curDNS := i18n.T("Авто / системный", "Auto / System")
	a.mu.Lock()
	var activeIf *netcore.InterfaceInfo
	if a.selectedIfIndex >= 0 && a.selectedIfIndex < len(a.ifaces) {
		cp := a.ifaces[a.selectedIfIndex]
		activeIf = &cp
	} else {
		for i := range a.ifaces {
			if len(a.ifaces[i].Gateways) > 0 {
				cp := a.ifaces[i]
				activeIf = &cp
				break
			}
		}
	}
	a.mu.Unlock()
	adapterLabel := i18n.T("Основной адаптер", "Primary Adapter")
	if activeIf != nil {
		adapterLabel = activeIf.Name
		if len(activeIf.DNSServers) > 0 {
			curDNS = strings.Join(activeIf.DNSServers, ", ")
		}
	}

	sections := []layout.Widget{
		// Section 1: Safe TCP/IP Stack Optimizer with Auto-Backup & 1-Click Rollback
		func(gtx C) D {
			return GlassCard(gtx, p, unit.Dp(16), func(gtx C) D {
				bakBadge := i18n.T("Бэкап создастся автоматически перед изменением", "Auto-backup created before changes")
				bakBg, bakFg := p.RowAltBg, p.TextDim
				if bak != nil {
					bakBadge = i18n.T("Бэкап сохранён: ", "Backup saved: ") + bak.CapturedAt.Format("02.01 15:04")
					bakBg, bakFg = p.GreenSoft, p.Green
				}
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
									layout.Rigid(func(gtx C) D {
										title := i18n.T("Безопасная оптимизация сетевого стека Windows (TCP/IP)", "Safe Windows TCP/IP Stack Optimizer")
										if platform.IsMacOS() {
											title = i18n.T("Безопасная оптимизация сетевого стека macOS (TCP/IP)", "Safe macOS TCP/IP Stack Optimizer")
										}
										return SingleLineSans(gtx, th, unit.Sp(14), font.Bold, p.Text, title)
									}),
									layout.Rigid(layout.Spacer{Height: unit.Dp(2)}.Layout),
									layout.Rigid(func(gtx C) D {
										sub := i18n.T(
											"Только официальные команды Microsoft netsh — без рискованного мусора в реестре. Всегда можно откатить назад.",
											"Official Microsoft netsh commands only — no risky registry tweaks. One-click rollback anytime.",
										)
										if platform.IsMacOS() {
											sub = i18n.T(
												"Только официальные параметры sysctl и networksetup — безопасно с автобэкапом и откатом в 1 клик.",
												"Official sysctl & networksetup parameters only — safe auto-backup with one-click rollback.",
											)
										}
										return SingleLineSans(gtx, th, unit.Sp(11.5), font.Normal, p.TextMuted, sub)
									}),
								)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
							layout.Flexed(1, func(gtx C) D { return D{} }),
							layout.Rigid(func(gtx C) D { return Badge(gtx, th, bakBadge, bakBg, bakFg) }),
						)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(12)}.Layout),
					layout.Rigid(func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								return PillButton(gtx, th, &t.lowLatBtn, i18n.T("Профиль «Низкий пинг / Без фризов»", "Low Latency Profile"), BtnPrimary)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
							layout.Rigid(func(gtx C) D {
								defLbl := i18n.T("Стандарт Windows", "Windows Defaults")
								if platform.IsMacOS() {
									defLbl = i18n.T("Стандарт macOS", "macOS Defaults")
								}
								return PillButton(gtx, th, &t.winDefBtn, defLbl, BtnSecondary)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
							layout.Rigid(func(gtx C) D {
								if bak == nil {
									return D{}
								}
								return PillButton(gtx, th, &t.rollbackBtn, i18n.T("Откатить к снимку", "Rollback Snapshot"), BtnDanger)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
							layout.Flexed(1, func(gtx C) D { return D{} }),
							layout.Rigid(func(gtx C) D {
								lbl := i18n.T("Прочитать состояние", "Refresh State")
								if busy {
									lbl = i18n.T("Выполнение...", "Working...")
								}
								return CompactButton(gtx, th, &t.refreshBtn, lbl, BtnSecondary)
							}),
						)
					}),
					layout.Rigid(func(gtx C) D {
						if statusMsg == "" {
							return D{}
						}
						col := p.Green
						if statusErr {
							col = p.Red
						}
						return layout.Inset{Top: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
							return Label(gtx, th, unit.Sp(12), font.Medium, col, statusMsg)
						})
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(12)}.Layout),
					layout.Rigid(func(gtx C) D { return HDivider(gtx, p.Divider) }),
					layout.Rigid(layout.Spacer{Height: unit.Dp(12)}.Layout),
					// Current TCP/IP Inspector Grid (2x3) + quick individual safe toggles
					layout.Rigid(func(gtx C) D {
						autoTun, cong, rss, rsc, ecn, heur := "—", "—", "—", "—", "—", "—"
						if st != nil {
							autoTun = st.AutoTuning
							cong = strings.ToUpper(st.CongestionProvider)
							rss = st.RSS
							rsc = st.RSC
							ecn = st.ECN
							heur = st.Heuristics
						}
						return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
									layout.Flexed(1, func(gtx C) D {
										return InspectorField(gtx, th, i18n.T("AUTO-TUNING (ОКНО TCP)", "AUTO-TUNING (TCP WINDOW)"), autoTun+i18n.T(" (реком. normal)", " (rec. normal)"), true)
									}),
									layout.Rigid(layout.Spacer{Width: unit.Dp(16)}.Layout),
									layout.Flexed(1, func(gtx C) D {
										return InspectorField(gtx, th, i18n.T("АЛГОРИТМ ПЕРЕГРУЗКИ", "CONGESTION CONTROL"), cong+i18n.T(" (реком. CUBIC)", " (rec. CUBIC)"), true)
									}),
									layout.Rigid(layout.Spacer{Width: unit.Dp(16)}.Layout),
									layout.Flexed(1, func(gtx C) D {
										return InspectorField(gtx, th, i18n.T("RSS (МНОГОЯДЕРНАЯ СЕТЬ)", "RSS (MULTI-CORE NET)"), rss+i18n.T(" (реком. enabled)", " (rec. enabled)"), true)
									}),
								)
							}),
							layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
							layout.Rigid(func(gtx C) D {
								return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
									layout.Flexed(1, func(gtx C) D {
										return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
											layout.Flexed(1, func(gtx C) D {
												return InspectorField(gtx, th, i18n.T("RSC (СКЛЕЙКА ПАКЕТОВ WI-FI)", "RSC (WI-FI COALESCING)"), rsc, true)
											}),
											layout.Rigid(func(gtx C) D {
												return CompactButton(gtx, th, &t.toggleRSCBtn, i18n.T("Перекл.", "Toggle"), BtnSecondary)
											}),
										)
									}),
									layout.Rigid(layout.Spacer{Width: unit.Dp(16)}.Layout),
									layout.Flexed(1, func(gtx C) D {
										return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
											layout.Flexed(1, func(gtx C) D {
												return InspectorField(gtx, th, i18n.T("ECN (УВЕДОМЛ. ПЕРЕГРУЗКИ)", "ECN (CONGESTION NOTIFY)"), ecn, true)
											}),
											layout.Rigid(func(gtx C) D {
												return CompactButton(gtx, th, &t.toggleECNBtn, i18n.T("Перекл.", "Toggle"), BtnSecondary)
											}),
										)
									}),
									layout.Rigid(layout.Spacer{Width: unit.Dp(16)}.Layout),
									layout.Flexed(1, func(gtx C) D {
										return InspectorField(gtx, th, "SCALING HEURISTICS", heur+i18n.T(" (реком. disabled)", " (rec. disabled)"), true)
									}),
								)
							}),
						)
					}),
				)
			})
		},

		// Section 2: 1-Click DNS Switcher + Live DNS Latency Benchmark
		func(gtx C) D {
			return GlassCard(gtx, p, unit.Dp(16), func(gtx C) D {
				var rows []layout.FlexChild
				rows = append(rows,
					layout.Rigid(func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
									layout.Rigid(func(gtx C) D {
										return SingleLineSans(gtx, th, unit.Sp(14), font.Bold, p.Text, i18n.T("Быстрый переключатель DNS и DNS-бенчмарк", "Quick DNS Switcher & Benchmark"))
									}),
									layout.Rigid(layout.Spacer{Height: unit.Dp(2)}.Layout),
									layout.Rigid(func(gtx C) D {
										return SingleLineMono(gtx, th, unit.Sp(11.5), font.Normal, p.TextMuted,
											i18n.Tf("Адаптер: %s  ·  Текущие DNS: %s", "Adapter: %s  ·  Current DNS: %s", adapterLabel, curDNS))
									}),
								)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
							layout.Flexed(1, func(gtx C) D { return D{} }),
							layout.Rigid(func(gtx C) D {
								lbl := i18n.T("Замерить пинг DNS", "Benchmark DNS")
								if benching {
									lbl = i18n.T("Замер...", "Testing...")
								}
								return CompactButton(gtx, th, &t.benchBtn, lbl, BtnSecondary)
							}),
						)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
					layout.Rigid(func(gtx C) D { return HDivider(gtx, p.Divider) }),
					layout.Rigid(layout.Spacer{Height: unit.Dp(6)}.Layout),
				)

				for i, pr := range netcore.BuiltinDNSPresets {
					idx := i
					preset := pr
					presetName, presetDesc := localizedDNSPreset(preset)
					rows = append(rows, layout.Rigid(func(gtx C) D {
						ipPair := i18n.T("DHCP (от роутера)", "DHCP (from router)")
						if !preset.AutoDHCP {
							ipPair = preset.Primary + ", " + preset.Secondary
						}
						pingTxt := "—"
						pingCol := p.TextDim
						if b, ok := bench[preset.ID]; ok {
							if b.OK {
								pingTxt = fmt.Sprintf("%.1f ms", b.LatencyMs)
								if b.LatencyMs < 35 {
									pingCol = p.Green
								} else if b.LatencyMs < 80 {
									pingCol = p.Amber
								} else {
									pingCol = p.Red
								}
							} else {
								pingTxt = i18n.T("Таймаут", "Timeout")
								pingCol = p.Red
							}
						}
						macro := op.Record(gtx.Ops)
						d := layout.Inset{Top: unit.Dp(6), Bottom: unit.Dp(6), Left: unit.Dp(6), Right: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
							return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
								layout.Rigid(func(gtx C) D {
									return ClippedFixed(gtx, 175, func(gtx C) D {
										return SingleLineSans(gtx, th, unit.Sp(12.5), font.Medium, p.Text, presetName)
									})
								}),
								layout.Rigid(func(gtx C) D {
									return ClippedFixed(gtx, 200, func(gtx C) D {
										return SingleLineMono(gtx, th, unit.Sp(11.5), font.Normal, p.TextMuted, ipPair)
									})
								}),
								layout.Flexed(1, func(gtx C) D {
									return ClippedFlex(gtx, func(gtx C) D {
										return SingleLineSans(gtx, th, unit.Sp(11.5), font.Normal, p.TextDim, presetDesc)
									})
								}),
								layout.Rigid(func(gtx C) D {
									return ClippedFixed(gtx, 78, func(gtx C) D {
										return SingleLineMono(gtx, th, unit.Sp(11.5), font.Bold, pingCol, pingTxt)
									})
								}),
								layout.Rigid(func(gtx C) D {
									return CompactButton(gtx, th, &t.dnsBtns[idx], i18n.T("Применить", "Apply"), BtnSecondary)
								}),
							)
						})
						call := macro.Stop()
						if idx%2 == 1 {
							FillRoundedRect(gtx, d.Size, unit.Dp(6), p.RowAltBg, color.NRGBA{})
						}
						call.Add(gtx.Ops)
						return d
					}))
				}

				return layout.Flex{Axis: layout.Vertical}.Layout(gtx, rows...)
			})
		},

		// Section 3: Network Quick-Fix Maintenance & Active hosts File Entries
		func(gtx C) D {
			return GlassCard(gtx, p, unit.Dp(16), func(gtx C) D {
				var hostLines []string
				for i, h := range hosts {
					if i >= 12 {
						hostLines = append(hostLines, i18n.Tf("... ещё %d записей", "... %d more entries", len(hosts)-i))
						break
					}
					hostLines = append(hostLines, fmt.Sprintf("%-16s -> %s", h.IP, h.Host))
				}
				hostsText := i18n.T("Пользовательских записей в файле hosts нет.", "No custom entries in hosts file.")
				if len(hostLines) > 0 {
					hostsText = strings.Join(hostLines, "\n")
				}
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return SingleLineSans(gtx, th, unit.Sp(14), font.Bold, p.Text, i18n.T("Обслуживание сети («Скорая помощь») и файл hosts", "Network Maintenance & Hosts File"))
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
					layout.Rigid(func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								return CompactButton(gtx, th, &t.flushDNSBtn, i18n.T("Очистить кэш DNS", "Flush DNS Cache"), BtnSecondary)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
							layout.Rigid(func(gtx C) D {
								return CompactButton(gtx, th, &t.clearARPBtn, i18n.T("Очистить ARP-таблицу", "Clear ARP Cache"), BtnSecondary)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
							layout.Rigid(func(gtx C) D {
								return CompactButton(gtx, th, &t.renewDHCPBtn, i18n.T("Обновить IP (DHCP Renew)", "Renew DHCP Lease"), BtnSecondary)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
							layout.Rigid(func(gtx C) D {
								hostsLbl := i18n.T("Открыть hosts в Блокноте", "Open hosts in Notepad")
								if platform.IsMacOS() {
									hostsLbl = i18n.T("Открыть файл hosts", "Open hosts File")
								}
								return CompactButton(gtx, th, &t.openHostsBtn, hostsLbl, BtnSecondary)
							}),
						)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
					layout.Rigid(func(gtx C) D { return HDivider(gtx, p.Divider) }),
					layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
					layout.Rigid(func(gtx C) D {
						return InspectorField(gtx, th, i18n.Tf("АКТИВНЫЕ ЗАПИСИ %s (%d)", "ACTIVE ENTRIES %s (%d)", netcore.HostsFilePath(), len(hosts)), hostsText, true)
					}),
				)
			})
		},
	}

	return material.List(th.Mat, &t.pageList).Layout(gtx, len(sections), func(gtx C, i int) D {
		bottom := unit.Dp(12)
		if i == len(sections)-1 {
			bottom = 0
		}
		return layout.Inset{Bottom: bottom}.Layout(gtx, sections[i])
	})
}

func localizedDNSPreset(pr netcore.DNSPreset) (string, string) {
	switch pr.ID {
	case "dhcp":
		return i18n.T("Авто (DHCP роутера)", "Auto (Router DHCP)"),
			i18n.T("Получать DNS автоматически от роутера/провайдера", "Obtain DNS automatically from router / ISP")
	case "yandex":
		return i18n.T("Яндекс DNS", "Yandex DNS"),
			i18n.T("Быстрый базовый DNS по РФ и СНГ", "Fast DNS for Russia & CIS")
	case "cloudflare":
		return "Cloudflare DNS",
			i18n.T("Минимальный пинг по миру, без фильтрации", "Lowest global latency, unfiltered")
	case "google":
		return "Google Public DNS",
			i18n.T("Надёжный глобальный DNS", "Reliable global public DNS")
	case "quad9":
		return i18n.T("Quad9 (защита)", "Quad9 (Security)"),
			i18n.T("Блокирует фишинг и вредоносные домены", "Blocks phishing and malicious domains")
	case "adguard":
		return "AdGuard DNS",
			i18n.T("Блокировка рекламы и трекеров на уровне DNS", "DNS-level ad and tracker blocking")
	default:
		return pr.Name, pr.Desc
	}
}

var _ = color.NRGBA{}
