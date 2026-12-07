package ui

import (
	"fmt"
	"image"
	"image/color"
	"strings"
	"time"

	"gioui.org/font"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/unit"
	"gioui.org/widget"
	"gioui.org/widget/material"

	"hopglass/internal/i18n"
	"hopglass/internal/netcore"
)

type pingTab struct {
	session *netcore.MultiPingSession

	addEd        widget.Editor
	addBtn       widget.Clickable
	addGwBtn     widget.Clickable
	startStopBtn widget.Clickable
	resetBtn     widget.Clickable
	removeBtns   []widget.Clickable

	list widget.List
}

func newPingTab(initialTargets []string, onUpdate func()) *pingTab {
	t := &pingTab{
		session: netcore.NewMultiPingSession(initialTargets, onUpdate),
	}
	t.addEd.SingleLine = true
	t.addEd.Submit = true
	t.list.Axis = layout.Vertical
	return t
}

func (t *pingTab) addHost(a *App, host string) {
	host = strings.TrimSpace(host)
	if host == "" {
		return
	}
	if t.session.AddTarget(host) {
		a.savePingTargets(t.session.TargetHosts())
	}
	t.addEd.SetText("")
}

func (t *pingTab) layout(gtx C, a *App) D {
	th := a.theme
	p := th.Palette
	running, targets := t.session.Snapshot()

	for {
		ev, ok := t.addEd.Update(gtx)
		if !ok {
			break
		}
		if _, submitted := ev.(widget.SubmitEvent); submitted {
			t.addHost(a, t.addEd.Text())
		}
	}

	if t.addBtn.Clicked(gtx) {
		t.addHost(a, t.addEd.Text())
	}
	if t.addGwBtn.Clicked(gtx) {
		if gw := netcore.GatewayForBinding(a.currentBinding()); gw != "" {
			t.addHost(a, gw)
		}
	}
	if t.startStopBtn.Clicked(gtx) {
		if running {
			t.session.Stop()
		} else {
			t.session.Start(a.currentBinding(), time.Second)
		}
	}
	if t.resetBtn.Clicked(gtx) {
		t.session.Reset()
	}

	if len(t.removeBtns) < len(targets) {
		t.removeBtns = make([]widget.Clickable, len(targets)+4)
	}
	for i := range targets {
		if t.removeBtns[i].Clicked(gtx) {
			t.session.RemoveTarget(i)
			a.savePingTargets(t.session.TargetHosts())
			running, targets = t.session.Snapshot()
			break
		}
	}

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		// Control Card
		layout.Rigid(func(gtx C) D {
			return GlassCard(gtx, p, unit.Dp(14), func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Flexed(1, func(gtx C) D {
						return TextInput(gtx, th, &t.addEd, i18n.T("Добавить узел (IP или домен, например: 192.168.1.1, 1.1.1.1)", "Add target (IP or host, e.g. 192.168.1.1, 1.1.1.1)"), true)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx C) D {
						return PillButton(gtx, th, &t.addBtn, i18n.T("+ Добавить", "+ Add"), BtnSecondary)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx C) D {
						return PillButton(gtx, th, &t.addGwBtn, i18n.T("+ Роутер (Шлюз)", "+ Router (GW)"), BtnSecondary)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
					layout.Rigid(func(gtx C) D {
						if running {
							return PillButton(gtx, th, &t.startStopBtn, "Stop", BtnDanger)
						}
						return PillButton(gtx, th, &t.startStopBtn, "Start", BtnPrimary)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx C) D { return PillButton(gtx, th, &t.resetBtn, "Reset", BtnSecondary) }),
				)
			})
		}),

		layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),

		// Live Line Chart Card
		layout.Rigid(func(gtx C) D {
			return GlassCard(gtx, p, unit.Dp(14), func(gtx C) D {
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								return SingleLineSans(gtx, th, unit.Sp(13), font.Medium, p.Text, i18n.T("График задержек в реальном времени (RTT ms)", "Live Latency Chart (RTT ms)"))
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
							layout.Flexed(1, func(gtx C) D { return D{} }),
							layout.Rigid(func(gtx C) D {
								// Legend chips
								var chips []layout.FlexChild
								for i, tgt := range targets {
									if i >= 6 {
										break
									}
									col := p.SeriesColors[i%len(p.SeriesColors)]
									name := tgt.Host
									chips = append(chips,
										layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
										layout.Rigid(func(gtx C) D {
											return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
												layout.Rigid(func(gtx C) D {
													sz := image.Pt(gtx.Dp(unit.Dp(8)), gtx.Dp(unit.Dp(8)))
													FillRoundedRect(gtx, sz, unit.Dp(4), col, color.NRGBA{})
													return D{Size: sz}
												}),
												layout.Rigid(layout.Spacer{Width: unit.Dp(5)}.Layout),
												layout.Rigid(func(gtx C) D { return SingleLineMono(gtx, th, unit.Sp(11), font.Normal, p.TextMuted, name) }),
											)
										}),
									)
								}
								return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx, chips...)
							}),
						)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawMultiPingChart(gtx, th, targets, unit.Dp(210))
					}),
				)
			})
		}),

		layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),

		// Targets Table Card
		layout.Flexed(1, func(gtx C) D {
			return GlassCard(gtx, p, unit.Dp(14), func(gtx C) D {
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						hdr := func(w unit.Dp, txt string) layout.FlexChild {
							return layout.Rigid(func(gtx C) D {
								return ClippedFixed(gtx, w, func(gtx C) D {
									return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, txt)
								})
							})
						}
						return layout.Inset{Left: unit.Dp(8), Right: unit.Dp(8), Bottom: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
							return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
								hdr(22, ""),
								layout.Flexed(1, func(gtx C) D {
									return ClippedFlex(gtx, func(gtx C) D {
										return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, i18n.T("Узел / IP", "Host / IP"))
									})
								}),
								hdr(76, i18n.T("Статус", "Status")),
								hdr(64, "Last ms"),
								hdr(64, "Avg ms"),
								hdr(60, "Best"),
								hdr(60, "Worst"),
								hdr(60, "Jitter"),
								hdr(60, "Loss %"),
								hdr(76, "Sent/Recv"),
								hdr(34, ""),
							)
						})
					}),
					layout.Rigid(func(gtx C) D { return HDivider(gtx, p.Divider) }),
					layout.Rigid(layout.Spacer{Height: unit.Dp(4)}.Layout),
					layout.Flexed(1, func(gtx C) D {
						if len(targets) == 0 {
							return layout.Center.Layout(gtx, func(gtx C) D {
								return Label(gtx, th, unit.Sp(13), font.Normal, p.TextDim, i18n.T("Добавьте узлы выше и нажмите Start", "Add hosts above and click Start"))
							})
						}
						return material.List(th.Mat, &t.list).Layout(gtx, len(targets), func(gtx C, i int) D {
							return t.layoutTargetRow(gtx, th, targets[i], i)
						})
					}),
				)
			})
		}),
	)
}

func (t *pingTab) layoutTargetRow(gtx C, th *Theme, st netcore.PingTargetStats, idx int) D {
	p := th.Palette
	seriesCol := p.SeriesColors[idx%len(p.SeriesColors)]

	fmtMs := func(v float64) string {
		if st.Recv == 0 {
			return "—"
		}
		return fmt.Sprintf("%.1f", v)
	}

	cell := func(w unit.Dp, col color.NRGBA, txt string) layout.FlexChild {
		return layout.Rigid(func(gtx C) D {
			return ClippedFixed(gtx, w, func(gtx C) D {
				return SingleLineMono(gtx, th, unit.Sp(11.5), font.Normal, col, txt)
			})
		})
	}

	statusLabel, statusBg, statusFg := "IDLE", p.SegmentBg, p.TextDim
	if st.Sent > 0 {
		if st.Online {
			statusLabel, statusBg, statusFg = "ONLINE", p.GreenSoft, p.Green
		} else {
			statusLabel, statusBg, statusFg = "LOSS", p.RedSoft, p.Red
		}
	}

	lossCol := p.TextMuted
	if st.Sent > 0 {
		if st.LossPct > 20 {
			lossCol = p.Red
		} else if st.LossPct > 5 {
			lossCol = p.Amber
		} else {
			lossCol = p.Green
		}
	}

	macro := op.Record(gtx.Ops)
	dims := layout.Inset{Left: unit.Dp(8), Right: unit.Dp(8), Top: unit.Dp(6), Bottom: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
		hostDisp := st.Host
		if st.ResolvedIP != "" && st.ResolvedIP != st.Host {
			hostDisp = fmt.Sprintf("%s (%s)", st.Host, st.ResolvedIP)
		}
		return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
			layout.Rigid(func(gtx C) D {
				return ClippedFixed(gtx, 22, func(gtx C) D {
					sz := image.Pt(gtx.Dp(unit.Dp(10)), gtx.Dp(unit.Dp(10)))
					FillRoundedRect(gtx, sz, unit.Dp(5), seriesCol, color.NRGBA{})
					return D{Size: sz}
				})
			}),
			layout.Flexed(1, func(gtx C) D {
				return ClippedFlex(gtx, func(gtx C) D { return SingleLineMono(gtx, th, unit.Sp(12), font.Medium, p.Text, hostDisp) })
			}),
			layout.Rigid(func(gtx C) D {
				return ClippedFixed(gtx, 76, func(gtx C) D { return Badge(gtx, th, statusLabel, statusBg, statusFg) })
			}),
			cell(64, p.Text, fmtMs(st.LastMs)),
			cell(64, p.Text, fmtMs(st.AvgMs)),
			cell(60, p.TextMuted, fmtMs(st.BestMs)),
			cell(60, p.TextMuted, fmtMs(st.WorstMs)),
			cell(60, p.Accent, fmtMs(st.JitterMs)),
			cell(60, lossCol, fmt.Sprintf("%4.1f%%", st.LossPct)),
			cell(76, p.TextMuted, fmt.Sprintf("%d/%d", st.Sent, st.Recv)),
			layout.Rigid(func(gtx C) D {
				return ClippedFixed(gtx, 34, func(gtx C) D { return CompactButton(gtx, th, &t.removeBtns[idx], "×", BtnGhost) })
			}),
		)
	})
	call := macro.Stop()

	if idx%2 == 1 {
		FillRoundedRect(gtx, dims.Size, unit.Dp(6), p.RowAltBg, color.NRGBA{})
	}
	call.Add(gtx.Ops)
	return dims
}
