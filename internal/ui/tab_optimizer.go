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
		t.runAsyncAction(a, "Применение безопасного профиля «Низкий пинг»", func(ctx context.Context) (string, error) {
			return netcore.ApplyTCPStackState(ctx, netcore.PresetLowLatencyTCP())
		})
	}
	if t.winDefBtn.Clicked(gtx) {
		lbl := "Восстановление стандарта Windows"
		if platform.IsMacOS() {
			lbl = "Восстановление стандарта macOS"
		}
		t.runAsyncAction(a, lbl, func(ctx context.Context) (string, error) {
			return netcore.ApplyTCPStackState(ctx, netcore.PresetWindowsDefaultTCP())
		})
	}
	if t.rollbackBtn.Clicked(gtx) {
		t.runAsyncAction(a, "Откат TCP/IP к сохранённому снимку", func(ctx context.Context) (string, error) {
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
		t.runAsyncAction(a, "Переключение RSC", func(ctx context.Context) (string, error) {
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
		t.runAsyncAction(a, "Переключение ECN", func(ctx context.Context) (string, error) {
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
			t.runAsyncAction(a, "Применение "+preset.Name, func(ctx context.Context) (string, error) {
				msg, err := netcore.ApplyAdapterDNS(ctx, ifIdx, preset)
				if err == nil {
					go func() { a.refreshInterfaces(); a.invalidate() }()
				}
				return msg, err
			})
		}
	}
	if t.flushDNSBtn.Clicked(gtx) {
		t.runAsyncAction(a, "Очистка кэша DNS", netcore.FlushWindowsDNSCache)
	}
	if t.clearARPBtn.Clicked(gtx) {
		t.runAsyncAction(a, "Очистка ARP-таблицы", netcore.ClearWindowsARPCache)
	}
	if t.renewDHCPBtn.Clicked(gtx) {
		t.runAsyncAction(a, "Обновление IP по DHCP", netcore.RenewWindowsDHCP)
	}
	if t.openHostsBtn.Clicked(gtx) {
		_ = platform.OpenTextFile(netcore.HostsFilePath())
	}

	// Current adapter DNS servers for display
	curDNS := "Авто / системный"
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
	adapterLabel := "Основной адаптер"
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
				bakBadge := "Бэкап создастся автоматически перед изменением"
				bakBg, bakFg := p.RowAltBg, p.TextDim
				if bak != nil {
					bakBadge = "Бэкап сохранён: " + bak.CapturedAt.Format("02.01 15:04")
					bakBg, bakFg = p.GreenSoft, p.Green
				}
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
									layout.Rigid(func(gtx C) D {
										title := "Безопасная оптимизация сетевого стека Windows (TCP/IP)"
										if platform.IsMacOS() {
											title = "Безопасная оптимизация сетевого стека macOS (TCP/IP)"
										}
										return SingleLineSans(gtx, th, unit.Sp(14), font.Bold, p.Text, title)
									}),
									layout.Rigid(layout.Spacer{Height: unit.Dp(2)}.Layout),
									layout.Rigid(func(gtx C) D {
										sub := "Только официальные команды Microsoft netsh — без рискованного мусора в реестре. Всегда можно откатить назад."
										if platform.IsMacOS() {
											sub = "Только официальные параметры sysctl и networksetup — безопасно с автобэкапом и откатом в 1 клик."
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
								return PillButton(gtx, th, &t.lowLatBtn, "Профиль «Низкий пинг / Без фризов»", BtnPrimary)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
							layout.Rigid(func(gtx C) D {
								defLbl := "Стандарт Windows"
								if platform.IsMacOS() {
									defLbl = "Стандарт macOS"
								}
								return PillButton(gtx, th, &t.winDefBtn, defLbl, BtnSecondary)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
							layout.Rigid(func(gtx C) D {
								if bak == nil {
									return D{}
								}
								return PillButton(gtx, th, &t.rollbackBtn, "Откатить к снимку", BtnDanger)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
							layout.Flexed(1, func(gtx C) D { return D{} }),
							layout.Rigid(func(gtx C) D {
								lbl := "Прочитать состояние"
								if busy {
									lbl = "Выполнение..."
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
										return InspectorField(gtx, th, "AUTO-TUNING (ОКНО TCP)", autoTun+" (реком. normal)", true)
									}),
									layout.Rigid(layout.Spacer{Width: unit.Dp(16)}.Layout),
									layout.Flexed(1, func(gtx C) D {
										return InspectorField(gtx, th, "АЛГОРИТМ ПЕРЕГРУЗКИ", cong+" (реком. CUBIC)", true)
									}),
									layout.Rigid(layout.Spacer{Width: unit.Dp(16)}.Layout),
									layout.Flexed(1, func(gtx C) D {
										return InspectorField(gtx, th, "RSS (МНОГОЯДЕРНАЯ СЕТЬ)", rss+" (реком. enabled)", true)
									}),
								)
							}),
							layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
							layout.Rigid(func(gtx C) D {
								return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
									layout.Flexed(1, func(gtx C) D {
										return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
											layout.Flexed(1, func(gtx C) D { return InspectorField(gtx, th, "RSC (СКЛЕЙКА ПАКЕТОВ WI-FI)", rsc, true) }),
											layout.Rigid(func(gtx C) D { return CompactButton(gtx, th, &t.toggleRSCBtn, "Перекл.", BtnSecondary) }),
										)
									}),
									layout.Rigid(layout.Spacer{Width: unit.Dp(16)}.Layout),
									layout.Flexed(1, func(gtx C) D {
										return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
											layout.Flexed(1, func(gtx C) D { return InspectorField(gtx, th, "ECN (УВЕДОМЛ. ПЕРЕГРУЗКИ)", ecn, true) }),
											layout.Rigid(func(gtx C) D { return CompactButton(gtx, th, &t.toggleECNBtn, "Перекл.", BtnSecondary) }),
										)
									}),
									layout.Rigid(layout.Spacer{Width: unit.Dp(16)}.Layout),
									layout.Flexed(1, func(gtx C) D {
										return InspectorField(gtx, th, "SCALING HEURISTICS", heur+" (реком. disabled)", true)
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
										return SingleLineSans(gtx, th, unit.Sp(14), font.Bold, p.Text, "Быстрый переключатель DNS и DNS-бенчмарк")
									}),
									layout.Rigid(layout.Spacer{Height: unit.Dp(2)}.Layout),
									layout.Rigid(func(gtx C) D {
										return SingleLineMono(gtx, th, unit.Sp(11.5), font.Normal, p.TextMuted,
											fmt.Sprintf("Адаптер: %s  ·  Текущие DNS: %s", adapterLabel, curDNS))
									}),
								)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
							layout.Flexed(1, func(gtx C) D { return D{} }),
							layout.Rigid(func(gtx C) D {
								lbl := "Замерить пинг DNS"
								if benching {
									lbl = "Замер..."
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
					rows = append(rows, layout.Rigid(func(gtx C) D {
						ipPair := "DHCP (от роутера)"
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
								pingTxt = "Таймаут"
								pingCol = p.Red
							}
						}
						macro := op.Record(gtx.Ops)
						d := layout.Inset{Top: unit.Dp(6), Bottom: unit.Dp(6), Left: unit.Dp(6), Right: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
							return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
								layout.Rigid(func(gtx C) D {
									return ClippedFixed(gtx, 175, func(gtx C) D {
										return SingleLineSans(gtx, th, unit.Sp(12.5), font.Medium, p.Text, preset.Name)
									})
								}),
								layout.Rigid(func(gtx C) D {
									return ClippedFixed(gtx, 200, func(gtx C) D {
										return SingleLineMono(gtx, th, unit.Sp(11.5), font.Normal, p.TextMuted, ipPair)
									})
								}),
								layout.Flexed(1, func(gtx C) D {
									return ClippedFlex(gtx, func(gtx C) D {
										return SingleLineSans(gtx, th, unit.Sp(11.5), font.Normal, p.TextDim, preset.Desc)
									})
								}),
								layout.Rigid(func(gtx C) D {
									return ClippedFixed(gtx, 78, func(gtx C) D {
										return SingleLineMono(gtx, th, unit.Sp(11.5), font.Bold, pingCol, pingTxt)
									})
								}),
								layout.Rigid(func(gtx C) D {
									return CompactButton(gtx, th, &t.dnsBtns[idx], "Применить", BtnSecondary)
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
						hostLines = append(hostLines, fmt.Sprintf("... ещё %d записей", len(hosts)-i))
						break
					}
					hostLines = append(hostLines, fmt.Sprintf("%-16s -> %s", h.IP, h.Host))
				}
				hostsText := "Пользовательских записей в файле hosts нет."
				if len(hostLines) > 0 {
					hostsText = strings.Join(hostLines, "\n")
				}
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return SingleLineSans(gtx, th, unit.Sp(14), font.Bold, p.Text, "Обслуживание сети («Скорая помощь») и файл hosts")
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
					layout.Rigid(func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								return CompactButton(gtx, th, &t.flushDNSBtn, "Очистить кэш DNS", BtnSecondary)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
							layout.Rigid(func(gtx C) D {
								return CompactButton(gtx, th, &t.clearARPBtn, "Очистить ARP-таблицу", BtnSecondary)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
							layout.Rigid(func(gtx C) D {
								return CompactButton(gtx, th, &t.renewDHCPBtn, "Обновить IP (DHCP Renew)", BtnSecondary)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
							layout.Rigid(func(gtx C) D {
								hostsLbl := "Открыть hosts в Блокноте"
								if platform.IsMacOS() {
									hostsLbl = "Открыть файл hosts"
								}
								return CompactButton(gtx, th, &t.openHostsBtn, hostsLbl, BtnSecondary)
							}),
						)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
					layout.Rigid(func(gtx C) D { return HDivider(gtx, p.Divider) }),
					layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
					layout.Rigid(func(gtx C) D {
						return InspectorField(gtx, th, fmt.Sprintf("АКТИВНЫЕ ЗАПИСИ %s (%d)", netcore.HostsFilePath(), len(hosts)), hostsText, true)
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

var _ = color.NRGBA{}
