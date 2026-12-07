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
)

type portMTUTab struct {
	mu sync.Mutex

	// Port Checker state
	portHostEd   widget.Editor
	portsSpecEd  widget.Editor
	scanBtn      widget.Clickable
	scanning     bool
	scanCancel   context.CancelFunc
	scanResolved string
	scanErr      string
	portResults  []netcore.PortResult
	portList     widget.List

	// Path MTU state
	mtuHostEd  widget.Editor
	mtuBtn     widget.Clickable
	mtuRunning bool
	mtuCancel  context.CancelFunc
	mtuRes     *netcore.MTUResult
	mtuList    widget.List
}

func newPortMTUTab() *portMTUTab {
	t := &portMTUTab{}
	t.portHostEd.SingleLine = true
	t.portHostEd.Submit = true
	t.portHostEd.SetText("1.1.1.1")

	t.portsSpecEd.SingleLine = true
	t.portsSpecEd.Submit = true
	t.portsSpecEd.SetText("53, 80, 443, 22, 3389, 8080")

	t.mtuHostEd.SingleLine = true
	t.mtuHostEd.Submit = true
	t.mtuHostEd.SetText("1.1.1.1")

	t.portList.Axis = layout.Vertical
	t.mtuList.Axis = layout.Vertical
	return t
}

func (t *portMTUTab) startPortScan(a *App) {
	ports, err := netcore.ParsePorts(t.portsSpecEd.Text())
	if err != nil {
		t.mu.Lock()
		t.scanErr = err.Error()
		t.mu.Unlock()
		return
	}
	host := strings.TrimSpace(t.portHostEd.Text())
	if host == "" {
		t.mu.Lock()
		t.scanErr = i18n.T("Введите хост или IP-адрес", "Enter a host or IP address")
		t.mu.Unlock()
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	t.mu.Lock()
	if t.scanCancel != nil {
		t.scanCancel()
	}
	t.scanCancel = cancel
	t.scanning = true
	t.scanErr = ""
	t.scanResolved = ""
	t.portResults = nil
	t.mu.Unlock()
	a.invalidate()

	bind := a.currentBinding()
	go func() {
		res, resolvedIP, sErr := netcore.ScanTCPPorts(ctx, host, ports, bind, 1500*time.Millisecond, func(prog []netcore.PortResult) {
			t.mu.Lock()
			t.portResults = prog
			t.mu.Unlock()
			a.invalidate()
		})
		t.mu.Lock()
		t.scanning = false
		if sErr != nil {
			t.scanErr = sErr.Error()
		} else {
			t.scanResolved = resolvedIP
			t.portResults = res
		}
		t.mu.Unlock()
		a.invalidate()
	}()
}

func (t *portMTUTab) stopPortScan() {
	t.mu.Lock()
	if t.scanCancel != nil {
		t.scanCancel()
		t.scanCancel = nil
	}
	t.scanning = false
	t.mu.Unlock()
}

func (t *portMTUTab) startMTU(a *App) {
	host := strings.TrimSpace(t.mtuHostEd.Text())
	ctx, cancel := context.WithCancel(context.Background())
	t.mu.Lock()
	if t.mtuCancel != nil {
		t.mtuCancel()
	}
	t.mtuCancel = cancel
	t.mtuRunning = true
	t.mtuRes = &netcore.MTUResult{Target: host}
	t.mu.Unlock()
	a.invalidate()

	bind := a.currentBinding()
	go func() {
		final := netcore.DiscoverPathMTU(ctx, host, bind, func(step netcore.MTUResult) {
			cp := step
			t.mu.Lock()
			t.mtuRes = &cp
			t.mu.Unlock()
			a.invalidate()
		})
		t.mu.Lock()
		t.mtuRunning = false
		t.mtuRes = &final
		t.mu.Unlock()
		a.invalidate()
	}()
}

func (t *portMTUTab) layout(gtx C, a *App) D {
	th := a.theme
	p := th.Palette

	for {
		ev, ok := t.portHostEd.Update(gtx)
		if !ok {
			break
		}
		if _, sub := ev.(widget.SubmitEvent); sub {
			t.startPortScan(a)
		}
	}
	for {
		ev, ok := t.portsSpecEd.Update(gtx)
		if !ok {
			break
		}
		if _, sub := ev.(widget.SubmitEvent); sub {
			t.startPortScan(a)
		}
	}
	for {
		ev, ok := t.mtuHostEd.Update(gtx)
		if !ok {
			break
		}
		if _, sub := ev.(widget.SubmitEvent); sub {
			t.startMTU(a)
		}
	}

	t.mu.Lock()
	scanning := t.scanning
	scanErr := t.scanErr
	scanResolved := t.scanResolved
	portResults := append([]netcore.PortResult(nil), t.portResults...)
	mtuRunning := t.mtuRunning
	mtuRes := t.mtuRes
	t.mu.Unlock()

	if t.scanBtn.Clicked(gtx) {
		if scanning {
			t.stopPortScan()
		} else {
			t.startPortScan(a)
		}
	}
	if t.mtuBtn.Clicked(gtx) && !mtuRunning {
		t.startMTU(a)
	}

	return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
		// Left Column: TCP Port Checker
		layout.Flexed(0.52, func(gtx C) D {
			return GlassCard(gtx, p, unit.Dp(14), func(gtx C) D {
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D { return SingleLineSans(gtx, th, unit.Sp(14), font.Medium, p.Text, "TCP Port Checker") }),
							layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
							layout.Flexed(1, func(gtx C) D { return D{} }),
							layout.Rigid(func(gtx C) D {
								if scanResolved != "" {
									return Badge(gtx, th, "IP "+scanResolved, p.SegmentBg, p.TextMuted)
								}
								return D{}
							}),
						)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
					layout.Rigid(func(gtx C) D {
						return TextInput(gtx, th, &t.portHostEd, i18n.T("Хост или IP (например: 1.1.1.1)", "Host or IP (e.g. 1.1.1.1)"), true)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
					layout.Rigid(func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Flexed(1, func(gtx C) D {
								return TextInput(gtx, th, &t.portsSpecEd, i18n.T("Порты: 80, 443, 22, 3389, 8000-8010", "Ports: 80, 443, 22, 3389, 8000-8010"), true)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
							layout.Rigid(func(gtx C) D {
								if scanning {
									return PillButton(gtx, th, &t.scanBtn, "Stop", BtnDanger)
								}
								return PillButton(gtx, th, &t.scanBtn, i18n.T("Проверить", "Check"), BtnPrimary)
							}),
						)
					}),
					layout.Rigid(func(gtx C) D {
						if scanErr == "" {
							return D{}
						}
						return layout.Inset{Top: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
							return Label(gtx, th, unit.Sp(12), font.Normal, p.Red, scanErr)
						})
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(12)}.Layout),
					// Table Header
					layout.Rigid(func(gtx C) D {
						hdr := func(w unit.Dp, txt string) layout.FlexChild {
							return layout.Rigid(func(gtx C) D {
								gtx.Constraints.Min.X = gtx.Dp(w)
								gtx.Constraints.Max.X = gtx.Dp(w)
								return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, txt)
							})
						}
						return layout.Inset{Left: unit.Dp(6), Right: unit.Dp(6), Bottom: unit.Dp(5)}.Layout(gtx, func(gtx C) D {
							return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
								hdr(64, "Port"),
								hdr(82, "Service"),
								hdr(88, "State"),
								hdr(82, "Handshake"),
								layout.Flexed(1, func(gtx C) D { return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, "Detail") }),
							)
						})
					}),
					layout.Rigid(func(gtx C) D { return HDivider(gtx, p.Divider) }),
					layout.Rigid(layout.Spacer{Height: unit.Dp(4)}.Layout),
					layout.Flexed(1, func(gtx C) D {
						if len(portResults) == 0 {
							return layout.Center.Layout(gtx, func(gtx C) D {
								return Label(gtx, th, unit.Sp(12.5), font.Normal, p.TextDim, i18n.T("Укажите порты или диапазон (8000-8010) и нажмите «Проверить»", "Enter ports or a range (8000-8010) and click Check"))
							})
						}
						return material.List(th.Mat, &t.portList).Layout(gtx, len(portResults), func(gtx C, i int) D {
							return t.layoutPortRow(gtx, th, portResults[i], i)
						})
					}),
				)
			})
		}),

		layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),

		// Right Column: Path MTU Discovery
		layout.Flexed(0.48, func(gtx C) D {
			return GlassCard(gtx, p, unit.Dp(14), func(gtx C) D {
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return SingleLineSans(gtx, th, unit.Sp(14), font.Medium, p.Text, i18n.T("Path MTU Discovery (флаг DF)", "Path MTU Discovery (DF Flag)"))
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(4)}.Layout),
					layout.Rigid(func(gtx C) D {
						return Label(gtx, th, unit.Sp(11.5), font.Normal, p.TextMuted,
							i18n.T("Определение максимального размера пакета без фрагментации (критично для WireGuard / VPN / PPPoE)", "Finds maximum unfragmented packet size (critical for WireGuard / VPN / PPPoE)"))
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
					layout.Rigid(func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Flexed(1, func(gtx C) D {
								return TextInput(gtx, th, &t.mtuHostEd, i18n.T("Целевой хост или IP (например: 1.1.1.1)", "Target host or IP (e.g. 1.1.1.1)"), true)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
							layout.Rigid(func(gtx C) D {
								lbl := i18n.T("Определить MTU", "Discover MTU")
								if mtuRunning {
									lbl = i18n.T("Поиск...", "Probing...")
								}
								return PillButton(gtx, th, &t.mtuBtn, lbl, BtnPrimary)
							}),
						)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),

					// Optimal MTU Result Banner
					layout.Rigid(func(gtx C) D {
						if mtuRes == nil {
							return D{}
						}
						if mtuRes.Error != "" {
							return GlassCardColored(gtx, p.RedSoft, p.Red, color.NRGBA{}, unit.Dp(10), unit.Dp(12), func(gtx C) D {
								return Label(gtx, th, unit.Sp(12), font.Normal, p.Red, mtuRes.Error)
							})
						}
						if mtuRes.OptimalMTU > 0 {
							return GlassCardColored(gtx, p.GreenSoft, color.NRGBA{R: p.Green.R, G: p.Green.G, B: p.Green.B, A: 0x55}, color.NRGBA{}, unit.Dp(10), unit.Dp(12), func(gtx C) D {
								return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
									layout.Rigid(func(gtx C) D {
										return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
											layout.Rigid(func(gtx C) D {
												return SingleLineMono(gtx, th, unit.Sp(22), font.Bold, p.Green, i18n.Tf("%d байт", "%d bytes", mtuRes.OptimalMTU))
											}),
											layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
											layout.Rigid(func(gtx C) D {
												return Badge(gtx, th, fmt.Sprintf("Payload %d B", mtuRes.MaxPayload), p.CardElevated, p.Text)
											}),
										)
									}),
									layout.Rigid(layout.Spacer{Height: unit.Dp(4)}.Layout),
									layout.Rigid(func(gtx C) D {
										return Label(gtx, th, unit.Sp(12), font.Normal, p.Text, mtuRes.SummaryNote)
									}),
								)
							})
						}
						return D{}
					}),

					layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),

					// Steps Header
					layout.Rigid(func(gtx C) D {
						hdr := func(w unit.Dp, txt string) layout.FlexChild {
							return layout.Rigid(func(gtx C) D {
								gtx.Constraints.Min.X = gtx.Dp(w)
								gtx.Constraints.Max.X = gtx.Dp(w)
								return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, txt)
							})
						}
						return layout.Inset{Left: unit.Dp(6), Right: unit.Dp(6), Bottom: unit.Dp(5)}.Layout(gtx, func(gtx C) D {
							return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
								hdr(72, "MTU (B)"),
								hdr(82, "Payload"),
								layout.Flexed(1, func(gtx C) D {
									return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, i18n.T("Результат", "Result"))
								}),
								hdr(72, "RTT ms"),
							)
						})
					}),
					layout.Rigid(func(gtx C) D { return HDivider(gtx, p.Divider) }),
					layout.Rigid(layout.Spacer{Height: unit.Dp(4)}.Layout),

					// Steps list
					layout.Flexed(1, func(gtx C) D {
						if mtuRes == nil || len(mtuRes.Steps) == 0 {
							return layout.Center.Layout(gtx, func(gtx C) D {
								return Label(gtx, th, unit.Sp(12.5), font.Normal, p.TextDim, i18n.T("Нажмите «Определить MTU» для запуска бинарного поиска", "Click Discover MTU to start binary search"))
							})
						}
						return material.List(th.Mat, &t.mtuList).Layout(gtx, len(mtuRes.Steps), func(gtx C, i int) D {
							return t.layoutMTUStepRow(gtx, th, mtuRes.Steps[i], i)
						})
					}),
				)
			})
		}),
	)
}

func (t *portMTUTab) layoutPortRow(gtx C, th *Theme, r netcore.PortResult, idx int) D {
	p := th.Palette
	bg, fg := p.SegmentBg, p.TextMuted
	switch r.State {
	case "Open":
		bg, fg = p.GreenSoft, p.Green
	case "Closed":
		bg, fg = p.RedSoft, p.Red
	case "Filtered":
		bg, fg = p.AmberSoft, p.Amber
	}
	macro := op.Record(gtx.Ops)
	dims := layout.Inset{Left: unit.Dp(6), Right: unit.Dp(6), Top: unit.Dp(5), Bottom: unit.Dp(5)}.Layout(gtx, func(gtx C) D {
		return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
			layout.Rigid(func(gtx C) D {
				gtx.Constraints.Min.X = gtx.Dp(unit.Dp(64))
				gtx.Constraints.Max.X = gtx.Dp(unit.Dp(64))
				return SingleLineMono(gtx, th, unit.Sp(12), font.Bold, p.Text, fmt.Sprintf("%d", r.Port))
			}),
			layout.Rigid(func(gtx C) D {
				gtx.Constraints.Min.X = gtx.Dp(unit.Dp(82))
				gtx.Constraints.Max.X = gtx.Dp(unit.Dp(82))
				return SingleLineMono(gtx, th, unit.Sp(11.5), font.Normal, p.TextMuted, r.Service)
			}),
			layout.Rigid(func(gtx C) D {
				gtx.Constraints.Min.X = gtx.Dp(unit.Dp(88))
				return Badge(gtx, th, r.State, bg, fg)
			}),
			layout.Rigid(func(gtx C) D {
				gtx.Constraints.Min.X = gtx.Dp(unit.Dp(82))
				gtx.Constraints.Max.X = gtx.Dp(unit.Dp(82))
				ms := "—"
				if r.State != "Pending" {
					ms = fmt.Sprintf("%.1f ms", r.LatencyMs)
				}
				return SingleLineMono(gtx, th, unit.Sp(11.5), font.Normal, p.Text, ms)
			}),
			layout.Flexed(1, func(gtx C) D {
				return SingleLineMono(gtx, th, unit.Sp(11), font.Normal, p.TextDim, r.Detail)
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

func (t *portMTUTab) layoutMTUStepRow(gtx C, th *Theme, st netcore.MTUStep, idx int) D {
	p := th.Palette
	bg, fg := p.AmberSoft, p.Amber
	if st.Status == "OK" {
		bg, fg = p.GreenSoft, p.Green
	} else if strings.Contains(st.Status, "Fragmented") {
		bg, fg = p.RedSoft, p.Red
	}
	macro := op.Record(gtx.Ops)
	dims := layout.Inset{Left: unit.Dp(6), Right: unit.Dp(6), Top: unit.Dp(5), Bottom: unit.Dp(5)}.Layout(gtx, func(gtx C) D {
		return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
			layout.Rigid(func(gtx C) D {
				gtx.Constraints.Min.X = gtx.Dp(unit.Dp(72))
				gtx.Constraints.Max.X = gtx.Dp(unit.Dp(72))
				return SingleLineMono(gtx, th, unit.Sp(12), font.Bold, p.Text, fmt.Sprintf("%d", st.MTU))
			}),
			layout.Rigid(func(gtx C) D {
				gtx.Constraints.Min.X = gtx.Dp(unit.Dp(82))
				gtx.Constraints.Max.X = gtx.Dp(unit.Dp(82))
				return SingleLineMono(gtx, th, unit.Sp(11.5), font.Normal, p.TextMuted, fmt.Sprintf("%d B", st.Payload))
			}),
			layout.Flexed(1, func(gtx C) D {
				return Badge(gtx, th, st.Status, bg, fg)
			}),
			layout.Rigid(func(gtx C) D {
				gtx.Constraints.Min.X = gtx.Dp(unit.Dp(72))
				gtx.Constraints.Max.X = gtx.Dp(unit.Dp(72))
				return SingleLineMono(gtx, th, unit.Sp(11.5), font.Normal, p.TextMuted, fmt.Sprintf("%.1f ms", st.RTTMs))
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
