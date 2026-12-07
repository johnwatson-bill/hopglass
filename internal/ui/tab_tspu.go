package ui

import (
	"context"
	"fmt"
	"image/color"
	"strconv"
	"strings"
	"sync"
	"time"

	"gioui.org/font"
	"gioui.org/layout"
	"gioui.org/unit"
	"gioui.org/widget"
	"gioui.org/widget/material"

	"hopglass/internal/i18n"
	"hopglass/internal/netcore"
	"hopglass/internal/platform"
)

type tspuTab struct {
	mu           sync.Mutex
	running      bool
	gen          uint64
	cancel       context.CancelFunc
	result       *netcore.TSPUCheckResult
	onInvalidate func()

	targetEd widget.Editor
	portEd   widget.Editor

	modeIdx    int // 0 HTTPS, 1 HTTP, 2 SSH, 3 TCP
	modeClicks [4]widget.Clickable

	useExternal widget.Bool

	// Secondary interface comparison selector ("Нет" + up to 6 active adapters)
	compareIdx    int // 0 = disabled, 1..N = compareIfaces[i-1]
	compareClicks [8]widget.Clickable
	compareNames  []string
	compareIfaces []netcore.InterfaceInfo

	runBtn     widget.Clickable
	copyBtn    widget.Clickable
	openExtBtn widget.Clickable
	copied     bool

	scrollList widget.List
}

func newTSPUTab(onInvalidate func()) *tspuTab {
	t := &tspuTab{
		onInvalidate: onInvalidate,
	}
	t.targetEd.SingleLine = true
	t.targetEd.Submit = true
	t.targetEd.SetText("discord.com")

	t.portEd.SingleLine = true
	t.portEd.Submit = true

	t.useExternal.Value = true
	t.scrollList.Axis = layout.Vertical
	return t
}

func (t *tspuTab) stop() {
	t.mu.Lock()
	t.gen++
	if t.cancel != nil {
		t.cancel()
		t.cancel = nil
	}
	t.running = false
	t.mu.Unlock()
}

func (t *tspuTab) syncCompareInterfaces(a *App) {
	a.mu.Lock()
	ifaces := append([]netcore.InterfaceInfo(nil), a.ifaces...)
	selIdx := a.selectedIfIndex
	a.mu.Unlock()

	var selectedIf uint32
	if selIdx >= 0 && selIdx < len(ifaces) {
		selectedIf = ifaces[selIdx].Index
	}

	var opts []netcore.InterfaceInfo
	names := []string{i18n.T("Нет", "None")}
	for _, inf := range ifaces {
		if !inf.IsUp || inf.IPv4Addr == "" {
			continue
		}
		if selectedIf != 0 && inf.Index == selectedIf {
			continue
		}
		if len(names) >= len(t.compareClicks) {
			break
		}
		opts = append(opts, inf)
		names = append(names, inf.Name)
	}

	// Preserve selected compare adapter by name when possible
	prevName := ""
	if t.compareIdx > 0 && t.compareIdx-1 < len(t.compareIfaces) {
		prevName = t.compareIfaces[t.compareIdx-1].Name
	}
	newIdx := 0
	if prevName != "" {
		for i, inf := range opts {
			if inf.Name == prevName {
				newIdx = i + 1
				break
			}
		}
	}
	t.compareIfaces = opts
	t.compareNames = names
	t.compareIdx = newIdx
}

func (t *tspuTab) runCheck(a *App) {
	modes := []netcore.TSPUServiceMode{
		netcore.TSPUModeHTTPS,
		netcore.TSPUModeHTTP,
		netcore.TSPUModeSSH,
		netcore.TSPUModeTCP,
	}
	mode := modes[t.modeIdx]

	explicitPort := 0
	if pTxt := strings.TrimSpace(t.portEd.Text()); pTxt != "" {
		if n, err := strconv.Atoi(pTxt); err == nil {
			explicitPort = n
		} else {
			explicitPort = -1 // triggers clean validation error
		}
	}

	var cmpBind *netcore.SourceBinding
	if t.compareIdx > 0 && t.compareIdx-1 < len(t.compareIfaces) {
		b := netcore.BindFromInterface(t.compareIfaces[t.compareIdx-1])
		cmpBind = &b
	}

	req := netcore.TSPUCheckRequest{
		Target:           strings.TrimSpace(t.targetEd.Text()),
		Mode:             mode,
		Port:             explicitPort,
		Binding:          a.currentBinding(),
		CompareBinding:   cmpBind,
		UseExternalCheck: t.useExternal.Value,
	}

	t.mu.Lock()
	if t.cancel != nil {
		t.cancel()
	}
	t.gen++
	myGen := t.gen
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	t.cancel = cancel
	t.running = true
	t.copied = false
	t.mu.Unlock()
	if t.onInvalidate != nil {
		t.onInvalidate()
	}

	go func() {
		defer cancel()
		finalRes := netcore.RunTSPUCheck(ctx, req, func(snap netcore.TSPUCheckResult) {
			t.mu.Lock()
			if t.gen != myGen {
				t.mu.Unlock()
				return
			}
			cp := snap
			t.result = &cp
			t.mu.Unlock()
			if t.onInvalidate != nil {
				t.onInvalidate()
			}
		})

		t.mu.Lock()
		if t.gen == myGen {
			t.running = false
			cp := finalRes
			t.result = &cp
			t.cancel = nil
		}
		t.mu.Unlock()
		if t.onInvalidate != nil {
			t.onInvalidate()
		}
	}()
}

func (t *tspuTab) layout(gtx C, a *App) D {
	th := a.theme
	p := th.Palette

	t.syncCompareInterfaces(a)

	for {
		ev, ok := t.targetEd.Update(gtx)
		if !ok {
			break
		}
		if _, submitted := ev.(widget.SubmitEvent); submitted {
			t.runCheck(a)
		}
	}
	for {
		ev, ok := t.portEd.Update(gtx)
		if !ok {
			break
		}
		if _, submitted := ev.(widget.SubmitEvent); submitted {
			t.runCheck(a)
		}
	}

	t.mu.Lock()
	running := t.running
	res := t.result
	copied := t.copied
	t.mu.Unlock()

	if t.runBtn.Clicked(gtx) {
		if running {
			t.stop()
			if t.onInvalidate != nil {
				t.onInvalidate()
			}
		} else {
			t.runCheck(a)
		}
	}
	t.useExternal.Update(gtx)

	if t.copyBtn.Clicked(gtx) && res != nil {
		report := formatTSPUReport(*res)
		if err := platform.CopyToClipboard(report); err == nil {
			t.mu.Lock()
			t.copied = true
			t.mu.Unlock()
		}
	}
	if t.openExtBtn.Clicked(gtx) && res != nil && res.ExternalLink != "" {
		go platform.OpenURL(res.ExternalLink)
	}

	portHint := i18n.T("Порт (443)", "Port (443)")
	switch t.modeIdx {
	case 1:
		portHint = i18n.T("Порт (80)", "Port (80)")
	case 2:
		portHint = i18n.T("Порт (22)", "Port (22)")
	case 3:
		portHint = i18n.T("Порт", "Port")
	}

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		// Control Card
		layout.Rigid(func(gtx C) D {
			return GlassCard(gtx, p, unit.Dp(14), func(gtx C) D {
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					// Row 1: Protocol Mode, Target Host/IP, Port, Run/Stop
					layout.Rigid(func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								d, _ := SmallSegmentedControl(gtx, th, []string{"HTTPS", "HTTP", "SSH", "TCP"}, t.modeClicks[:], &t.modeIdx)
								return d
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
							layout.Flexed(1, func(gtx C) D {
								return TextInput(gtx, th, &t.targetEd, i18n.T("Сайт, URL или IP:порт (например: discord.com или 185.10.20.30:22)", "Domain, URL or IP:port (e.g. discord.com or 185.10.20.30:22)"), true)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
							layout.Rigid(func(gtx C) D {
								cgtx := gtx
								w := cgtx.Dp(unit.Dp(98))
								cgtx.Constraints.Min.X = w
								cgtx.Constraints.Max.X = w
								return TextInput(cgtx, th, &t.portEd, portHint, true)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
							layout.Rigid(func(gtx C) D {
								if running {
									return PillButton(gtx, th, &t.runBtn, i18n.T("Остановить", "Stop"), BtnDanger)
								}
								return PillButton(gtx, th, &t.runBtn, i18n.T("Проверить ТСПУ", "Check DPI"), BtnPrimary)
							}),
						)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
					// Row 2: External foreign check + Compare adapter + Copy report
					layout.Rigid(func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								return ToggleSwitch(gtx, th, &t.useExternal, i18n.T("Внешняя проверка (Европа/США)", "External probes (EU/US)"))
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(16)}.Layout),
							layout.Rigid(func(gtx C) D {
								if len(t.compareNames) <= 1 {
									return D{}
								}
								return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
									layout.Rigid(func(gtx C) D {
										return SingleLineSans(gtx, th, unit.Sp(11.5), font.Normal, p.TextMuted, i18n.T("Сравнить с:", "Compare:"))
									}),
									layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
									layout.Rigid(func(gtx C) D {
										n := len(t.compareNames)
										d, _ := SmallSegmentedControl(gtx, th, t.compareNames, t.compareClicks[:n], &t.compareIdx)
										return d
									}),
								)
							}),
							layout.Flexed(1, func(gtx C) D { return D{} }),
							layout.Rigid(func(gtx C) D {
								if res == nil || !res.Done {
									return D{}
								}
								lbl := i18n.T("Копировать отчёт", "Copy Report")
								if copied {
									lbl = i18n.T("Отчёт скопирован!", "Report copied!")
								}
								return CompactButton(gtx, th, &t.copyBtn, lbl, BtnSecondary)
							}),
						)
					}),
				)
			})
		}),

		layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),

		// Results Area
		layout.Flexed(1, func(gtx C) D {
			if res == nil {
				return t.layoutEmptyState(gtx, th)
			}

			var sections []layout.Widget
			sections = append(sections, func(gtx C) D { return t.layoutVerdictCard(gtx, th, res, running) })
			if len(res.Stages) > 0 {
				sections = append(sections, func(gtx C) D { return t.layoutStagesCard(gtx, th, res) })
			}
			if len(res.ExternalNodes) > 0 {
				sections = append(sections, func(gtx C) D { return t.layoutExternalNodesCard(gtx, th, res) })
			}

			return material.List(th.Mat, &t.scrollList).Layout(gtx, len(sections), func(gtx C, i int) D {
				return layout.Inset{Bottom: unit.Dp(10)}.Layout(gtx, sections[i])
			})
		}),
	)
}

func (t *tspuTab) layoutEmptyState(gtx C, th *Theme) D {
	p := th.Palette
	return GlassCard(gtx, p, unit.Dp(18), func(gtx C) D {
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			layout.Rigid(func(gtx C) D {
				return Label(gtx, th, unit.Sp(14), font.Bold, p.Text, i18n.T("Проверка блокировок ТСПУ / DPI — сайт, IP или SSH", "DPI / Block Check — Domain, IP, or SSH"))
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
			layout.Rigid(func(gtx C) D {
				return Label(gtx, th, unit.Sp(12.5), font.Normal, p.TextMuted,
					i18n.T(
						"Выберите прямой адаптер (Wi-Fi / Ethernet) в шапке окна, введите проблемный сайт или IP:порт и нажмите «Проверить ТСПУ»:",
						"Select a direct adapter (Wi-Fi / Ethernet) in the top bar, enter a target domain or IP:port, and click Check DPI:",
					))
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
			layout.Rigid(func(gtx C) D {
				return Label(gtx, th, unit.Sp(12), font.Normal, p.TextDim,
					i18n.T(
						"1. Сайты (HTTPS / HTTP): сверка DNS с шифрованным DoH, контрольный SNI-тест на том же IP, детектор зависания на 16 КБ и страниц-заглушек.",
						"1. Websites (HTTPS / HTTP): compares DNS against encrypted DoH, runs a control SNI probe on the same IP, detects 16 KB stalls and block pages.",
					))
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(4)}.Layout),
			layout.Rigid(func(gtx C) D {
				return Label(gtx, th, unit.Sp(12), font.Normal, p.TextDim,
					i18n.T(
						"2. Голый IP / SSH / TCP-сервис: пинг, подключение к порту, проверка SSH-баннера и удержания TCP-канала.",
						"2. Raw IP / SSH / TCP service: ping, TCP port connect, SSH banner verification, and TCP stream stability check.",
					))
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(4)}.Layout),
			layout.Rigid(func(gtx C) D {
				return Label(gtx, th, unit.Sp(12), font.Normal, p.TextDim,
					i18n.T(
						"3. Точный вердикт (ТСПУ vs упавший сервер): независимая проверка с узлов в Европе/США и сравнение со вторым адаптером (например, VPN).",
						"3. Accurate verdict (DPI block vs server outage): independent checks from EU/US nodes and comparison against a second adapter (e.g. VPN).",
					))
			}),
		)
	})
}

func verdictPalette(p Palette, code netcore.TSPUVerdictCode) (badgeText string, bg, fg, cardBg, cardBorder color.NRGBA) {
	switch code {
	case netcore.VerdictAccessible:
		return i18n.T("ДОСТУПНО", "ACCESSIBLE"), p.GreenSoft, p.Green, p.Card, p.Green
	case netcore.VerdictTSPUBlocked:
		return i18n.T("БЛОКИРОВКА ТСПУ", "DPI BLOCKED"), p.RedSoft, p.Red, p.Card, p.Red
	case netcore.VerdictTargetDown:
		return i18n.T("СЕРВЕР НЕ РАБОТАЕТ", "SERVER DOWN"), p.AmberSoft, p.Amber, p.Card, p.Amber
	case netcore.VerdictRunning:
		return i18n.T("ДИАГНОСТИКА...", "CHECKING..."), p.AccentSoft, p.Accent, p.Card, p.Accent
	default:
		return i18n.T("НУЖНЫ ДАННЫЕ", "INCONCLUSIVE"), p.AmberSoft, p.Amber, p.Card, p.Border
	}
}

func (t *tspuTab) layoutVerdictCard(gtx C, th *Theme, res *netcore.TSPUCheckResult, running bool) D {
	p := th.Palette
	badgeLbl, badgeBg, badgeFg, cardBg, cardBorder := verdictPalette(p, res.Verdict.Code)
	elapsed := time.Since(res.StartedAt)
	if res.Done && !res.FinishedAt.IsZero() {
		elapsed = res.FinishedAt.Sub(res.StartedAt)
	}

	return GlassCardColored(gtx, cardBg, cardBorder, p.TopSpecular, unit.Dp(14), unit.Dp(14), func(gtx C) D {
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			layout.Rigid(func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D { return Badge(gtx, th, badgeLbl, badgeBg, badgeFg) }),
					layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
					layout.Flexed(1, func(gtx C) D {
						return Label(gtx, th, unit.Sp(15), font.Bold, p.Text, res.Verdict.Title)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
					layout.Rigid(func(gtx C) D {
						if res.Verdict.Confidence == "" || running {
							return D{}
						}
						return Badge(gtx, th, i18n.T("Уверенность: ", "Confidence: ")+res.Verdict.Confidence, p.SegmentBg, p.TextMuted)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
					layout.Rigid(func(gtx C) D {
						return SingleLineMono(gtx, th, unit.Sp(12), font.Medium, p.TextMuted, i18n.Tf("%.1f с", "%.1f s", elapsed.Seconds()))
					}),
				)
			}),
			layout.Rigid(func(gtx C) D {
				if res.Verdict.Explanation == "" {
					return D{}
				}
				return layout.Inset{Top: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
					return Label(gtx, th, unit.Sp(12.5), font.Normal, p.Text, res.Verdict.Explanation)
				})
			}),
			layout.Rigid(func(gtx C) D {
				if res.Verdict.Hint == "" {
					return D{}
				}
				return layout.Inset{Top: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
					return Label(gtx, th, unit.Sp(11.5), font.Normal, p.TextMuted, res.Verdict.Hint)
				})
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
			layout.Rigid(func(gtx C) D { return HDivider(gtx, p.Divider) }),
			layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
			layout.Rigid(func(gtx C) D {
				ipDisp := res.ResolvedIP
				if ipDisp == "" {
					ipDisp = "—"
				}
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Flexed(1, func(gtx C) D { return InspectorField(gtx, th, i18n.T("ЦЕЛЬ", "TARGET"), res.Host, true) }),
					layout.Flexed(1, func(gtx C) D { return InspectorField(gtx, th, i18n.T("IP-АДРЕС", "IP ADDRESS"), ipDisp, true) }),
					layout.Flexed(0.7, func(gtx C) D {
						return InspectorField(gtx, th, i18n.T("РЕЖИМ / ПОРТ", "MODE / PORT"), fmt.Sprintf("%s : %d", strings.ToUpper(string(res.Mode)), res.Port), true)
					}),
					layout.Flexed(1, func(gtx C) D {
						return InspectorField(gtx, th, i18n.T("ОСНОВНОЙ АДАПТЕР", "PRIMARY ADAPTER"), res.Signals.LocalInterfaceLabel, false)
					}),
				)
			}),
		)
	})
}

func stageBadgeStyle(p Palette, st netcore.TSPUStageStatus) (lbl string, bg, fg color.NRGBA) {
	switch st {
	case netcore.TSPUStageOK:
		return "OK", p.GreenSoft, p.Green
	case netcore.TSPUStageBlocked:
		return i18n.T("ТСПУ", "DPI"), p.RedSoft, p.Red
	case netcore.TSPUStageError:
		return i18n.T("ОШИБКА", "ERROR"), p.RedSoft, p.Red
	case netcore.TSPUStageWarn:
		return i18n.T("ВНИМАНИЕ", "WARN"), p.AmberSoft, p.Amber
	case netcore.TSPUStageRunning:
		return i18n.T("ИДЁТ...", "RUNNING"), p.AccentSoft, p.Accent
	case netcore.TSPUStageSkipped:
		return i18n.T("ПРОПУСК", "SKIPPED"), p.SegmentBg, p.TextDim
	default:
		return i18n.T("ЖДЁТ", "PENDING"), p.SegmentBg, p.TextDim
	}
}

func (t *tspuTab) layoutStagesCard(gtx C, th *Theme, res *netcore.TSPUCheckResult) D {
	p := th.Palette
	return GlassCard(gtx, p, unit.Dp(14), func(gtx C) D {
		var rows []layout.FlexChild
		rows = append(rows,
			layout.Rigid(func(gtx C) D {
				return SingleLineSans(gtx, th, unit.Sp(13), font.Bold, p.Text, i18n.T("Этапы диагностики", "Diagnostic Stages"))
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
		)

		for i, st := range res.Stages {
			stage := st
			idx := i
			rows = append(rows, layout.Rigid(func(gtx C) D {
				lbl, bg, fg := stageBadgeStyle(p, stage.Status)
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						if idx == 0 {
							return D{}
						}
						return layout.Inset{Top: unit.Dp(6), Bottom: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
							return HDivider(gtx, p.Divider)
						})
					}),
					layout.Rigid(func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								return ClippedFixed(gtx, unit.Dp(92), func(gtx C) D {
									return Badge(gtx, th, lbl, bg, fg)
								})
							}),
							layout.Rigid(func(gtx C) D {
								return ClippedFixed(gtx, unit.Dp(245), func(gtx C) D {
									return SingleLineSans(gtx, th, unit.Sp(12.5), font.Medium, p.Text, stage.Name)
								})
							}),
							layout.Flexed(1, func(gtx C) D {
								return Label(gtx, th, unit.Sp(12.5), font.Normal, p.Text, stage.Summary)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
							layout.Rigid(func(gtx C) D {
								if stage.DurationMs <= 0 {
									return D{}
								}
								return SingleLineMono(gtx, th, unit.Sp(11.5), font.Normal, p.TextDim, i18n.Tf("%.0f мс", "%.0f ms", stage.DurationMs))
							}),
						)
					}),
					layout.Rigid(func(gtx C) D {
						if stage.Detail == "" {
							return D{}
						}
						return layout.Inset{Left: unit.Dp(92), Top: unit.Dp(3)}.Layout(gtx, func(gtx C) D {
							return Label(gtx, th, unit.Sp(11.5), font.Normal, p.TextMuted, stage.Detail)
						})
					}),
				)
			}))
		}

		return layout.Flex{Axis: layout.Vertical}.Layout(gtx, rows...)
	})
}

func (t *tspuTab) layoutExternalNodesCard(gtx C, th *Theme, res *netcore.TSPUCheckResult) D {
	p := th.Palette
	return GlassCard(gtx, p, unit.Dp(14), func(gtx C) D {
		var rows []layout.FlexChild
		rows = append(rows,
			layout.Rigid(func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Flexed(1, func(gtx C) D {
						return SingleLineSans(gtx, th, unit.Sp(13), font.Bold, p.Text, i18n.T("Внешняя проверка из-за рубежа (check-host.net)", "External Check Abroad (check-host.net)"))
					}),
					layout.Rigid(func(gtx C) D {
						if res.ExternalLink == "" {
							return D{}
						}
						return CompactButton(gtx, th, &t.openExtBtn, i18n.T("Открыть отчёт в браузере", "Open in Browser"), BtnSecondary)
					}),
				)
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
		)

		for i, nr := range res.ExternalNodes {
			node := nr
			idx := i
			rows = append(rows, layout.Rigid(func(gtx C) D {
				lbl, bg, fg := i18n.T("НЕТ ОТВЕТА", "NO REPLY"), p.RedSoft, p.Red
				if node.OK {
					lbl, bg, fg = i18n.T("ДОСТУПНО", "REACHABLE"), p.GreenSoft, p.Green
				}
				loc := node.Country
				if node.City != "" {
					loc = node.Country + " — " + node.City
				}
				timeTxt := "—"
				if node.TimeMs > 0 {
					timeTxt = i18n.Tf("%.0f мс", "%.0f ms", node.TimeMs)
				}
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						if idx == 0 {
							return D{}
						}
						return layout.Inset{Top: unit.Dp(5), Bottom: unit.Dp(5)}.Layout(gtx, func(gtx C) D {
							return HDivider(gtx, p.Divider)
						})
					}),
					layout.Rigid(func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								return ClippedFixed(gtx, unit.Dp(104), func(gtx C) D {
									return Badge(gtx, th, lbl, bg, fg)
								})
							}),
							layout.Rigid(func(gtx C) D {
								return ClippedFixed(gtx, unit.Dp(170), func(gtx C) D {
									return SingleLineSans(gtx, th, unit.Sp(12), font.Medium, p.Text, loc)
								})
							}),
							layout.Flexed(1, func(gtx C) D {
								return SingleLineMono(gtx, th, unit.Sp(12), font.Normal, p.TextMuted, node.Detail)
							}),
							layout.Rigid(func(gtx C) D {
								return SingleLineMono(gtx, th, unit.Sp(12), font.Medium, p.Text, timeTxt)
							}),
						)
					}),
				)
			}))
		}

		return layout.Flex{Axis: layout.Vertical}.Layout(gtx, rows...)
	})
}

func formatTSPUReport(res netcore.TSPUCheckResult) string {
	var b strings.Builder
	b.WriteString(i18n.T("=== HopGlass: Проверка ТСПУ / DPI ===\n", "=== HopGlass: DPI / Block Check ===\n"))
	b.WriteString(i18n.Tf(
		"Цель: %s (IP: %s, режим: %s, порт: %d)\n",
		"Target: %s (IP: %s, mode: %s, port: %d)\n",
		res.Host, res.ResolvedIP, strings.ToUpper(string(res.Mode)), res.Port,
	))
	b.WriteString(i18n.Tf("Основной адаптер: %s\n", "Primary adapter: %s\n", res.Signals.LocalInterfaceLabel))
	b.WriteString(i18n.Tf("Вердикт: %s (уверенность: %s)\n", "Verdict: %s (confidence: %s)\n", res.Verdict.Title, res.Verdict.Confidence))
	if res.Verdict.Explanation != "" {
		b.WriteString(i18n.Tf("Пояснение: %s\n", "Details: %s\n", res.Verdict.Explanation))
	}
	b.WriteString(i18n.T("\nЭтапы:\n", "\nStages:\n"))
	for _, st := range res.Stages {
		b.WriteString(i18n.Tf("  [%s] %s — %s (%.0f мс)\n", "  [%s] %s — %s (%.0f ms)\n", strings.ToUpper(string(st.Status)), st.Name, st.Summary, st.DurationMs))
		if st.Detail != "" {
			fmt.Fprintf(&b, "       %s\n", st.Detail)
		}
	}
	if len(res.ExternalNodes) > 0 {
		b.WriteString(i18n.T("\nВнешняя проверка (check-host.net):\n", "\nExternal check (check-host.net):\n"))
		for _, nr := range res.ExternalNodes {
			status := "FAIL"
			if nr.OK {
				status = "OK"
			}
			b.WriteString(i18n.Tf("  [%s] %s (%s): %s (%.0f мс)\n", "  [%s] %s (%s): %s (%.0f ms)\n", status, nr.Country, nr.City, nr.Detail, nr.TimeMs))
		}
		if res.ExternalLink != "" {
			b.WriteString(i18n.Tf("Отчёт: %s\n", "Report: %s\n", res.ExternalLink))
		}
	}
	return b.String()
}
