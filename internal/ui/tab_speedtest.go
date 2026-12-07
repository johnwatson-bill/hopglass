package ui

import (
	"fmt"
	"image"
	"image/color"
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
	"hopglass/internal/settings"
)

type speedtestTab struct {
	runner         *netcore.SpeedTestRunner
	providerIdx    int // 0 = Яндекс Интернетометр, 1 = Cloudflare CDN
	providerClicks [2]widget.Clickable
	startStopBtn   widget.Clickable
	copyBtn        widget.Clickable
	clearHistBtn   widget.Clickable
	copyUntil      time.Time
	histList       widget.List
}

func newSpeedtestTab(initial []settings.SpeedHistoryEntry, onSave func(netcore.SpeedHistoryItem), onUpdate func()) *speedtestTab {
	r := netcore.NewSpeedTestRunner(onUpdate)
	if len(initial) > 0 {
		items := make([]netcore.SpeedHistoryItem, 0, len(initial))
		for _, e := range initial {
			items = append(items, netcore.SpeedHistoryItem{
				Timestamp:    e.Timestamp,
				ProviderName: e.ProviderName,
				ServerHost:   e.ServerHost,
				ClientIP:     e.ClientIP,
				DownloadMbps: e.DownloadMbps,
				UploadMbps:   e.UploadMbps,
				PingMs:       e.PingMs,
				JitterMs:     e.JitterMs,
				TotalBytes:   e.TotalBytes,
			})
		}
		r.SetHistory(items)
	}
	if onSave != nil {
		r.SetOnComplete(onSave)
	}
	t := &speedtestTab{runner: r}
	t.histList.Axis = layout.Vertical
	return t
}

func (t *speedtestTab) stop() {
	t.runner.Stop()
}

func (t *speedtestTab) layout(gtx C, a *App) D {
	th := a.theme
	p := th.Palette

	snap, history := t.runner.Snapshot()

	if t.startStopBtn.Clicked(gtx) {
		if snap.Running {
			t.runner.Stop()
		} else {
			prov := netcore.SpeedProviderYandex
			if t.providerIdx == 1 {
				prov = netcore.SpeedProviderCloudflare
			}
			t.runner.Start(prov, a.currentBinding())
		}
	}

	if t.clearHistBtn.Clicked(gtx) {
		t.runner.ClearHistory()
		a.clearSpeedHistory()
	}

	if t.copyBtn.Clicked(gtx) && (snap.DownloadMbps > 0 || snap.UploadMbps > 0) {
		summary := i18n.Tf(
			"HopGlass Speedtest (%s — %s | IP: %s)\nПриём: %.2f Mbps (пик %.2f) | Отдача: %.2f Mbps (пик %.2f) | Пинг: %.1f ms | Джиттер: %.1f ms",
			"HopGlass Speedtest (%s — %s | IP: %s)\nDownload: %.2f Mbps (peak %.2f) | Upload: %.2f Mbps (peak %.2f) | Ping: %.1f ms | Jitter: %.1f ms",
			snap.ProviderName, snap.ServerHost, fallbackDash(snap.ClientIP),
			snap.DownloadMbps, snap.PeakDownMbps,
			snap.UploadMbps, snap.PeakUpMbps,
			snap.PingMs, snap.JitterMs)
		if err := platform.CopyToClipboard(summary); err == nil {
			t.copyUntil = time.Now().Add(1500 * time.Millisecond)
		}
	}
	copied := time.Now().Before(t.copyUntil)
	if copied {
		gtx.Execute(op.InvalidateCmd{At: t.copyUntil})
	}

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		// Row 1: Control & Progress Card
		layout.Rigid(func(gtx C) D {
			return GlassCard(gtx, p, unit.Dp(16), func(gtx C) D {
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								return SingleLineSans(gtx, th, unit.Sp(12), font.Medium, p.TextMuted, i18n.T("Сервер замера:", "Test Server:"))
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
							layout.Rigid(func(gtx C) D {
								d, _ := SmallSegmentedControl(gtx, th, []string{i18n.T("Яндекс Интернетометр", "Yandex Internetometer"), "Cloudflare CDN"}, t.providerClicks[:], &t.providerIdx)
								return d
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
							layout.Rigid(func(gtx C) D {
								if snap.ServerHost == "" {
									return D{}
								}
								return Badge(gtx, th, snap.ServerHost, p.AccentSoft, p.Accent)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
							layout.Rigid(func(gtx C) D {
								if snap.ClientIP == "" {
									return D{}
								}
								return Badge(gtx, th, "IP: "+snap.ClientIP, p.GreenSoft, p.Green)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
							layout.Flexed(1, func(gtx C) D { return D{} }),
							layout.Rigid(func(gtx C) D {
								if snap.DownloadMbps <= 0 && snap.UploadMbps <= 0 {
									return D{}
								}
								lbl := i18n.T("Копировать", "Copy")
								st := BtnSecondary
								if copied {
									lbl = i18n.T("Скопировано", "Copied")
									st = BtnPrimary
								}
								return CompactButton(gtx, th, &t.copyBtn, lbl, st)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
							layout.Rigid(func(gtx C) D {
								if snap.Running {
									return PillButton(gtx, th, &t.startStopBtn, i18n.T("Остановить", "Stop"), BtnDanger)
								}
								return PillButton(gtx, th, &t.startStopBtn, i18n.T("Начать тест", "Start Test"), BtnPrimary)
							}),
						)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
					// Status text + linear Liquid Glass progress bar
					layout.Rigid(func(gtx C) D {
						stCol := p.TextMuted
						if snap.Phase == SpeedErrorVal() {
							stCol = p.Red
						} else if snap.Phase == netcore.SpeedDone {
							stCol = p.Green
						} else if snap.Running {
							stCol = p.Accent
						}
						msg := snap.PhaseText
						if snap.Error != "" {
							msg = snap.Error
						} else if !snap.Running && snap.Phase == netcore.SpeedIdle {
							msg = i18n.T("Готов к замеру скорости", "Ready to run speedtest")
						} else if snap.Running && snap.CurrentMbps > 0 {
							msg = i18n.Tf("%s  (текущая: %.1f Mbps)", "%s  (current: %.1f Mbps)", snap.PhaseText, snap.CurrentMbps)
						}
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Flexed(1, func(gtx C) D {
								return SingleLineSans(gtx, th, unit.Sp(12), font.Medium, stCol, msg)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
							layout.Rigid(func(gtx C) D {
								if snap.FallbackNote == "" {
									return D{}
								}
								return SingleLineSans(gtx, th, unit.Sp(11), font.Normal, p.Amber, snap.FallbackNote)
							}),
						)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx C) D {
						barH := gtx.Dp(unit.Dp(6))
						fullW := gtx.Constraints.Max.X
						FillRoundedRect(gtx, image.Pt(fullW, barH), unit.Dp(3), p.SegmentBg, color.NRGBA{})
						fillW := int(float32(fullW) * snap.Progress)
						if fillW > 0 {
							barCol := p.Accent
							if snap.Phase == netcore.SpeedUpload {
								barCol = p.Green
							} else if snap.Phase == netcore.SpeedDone {
								barCol = p.Green
							} else if snap.Phase == netcore.SpeedError {
								barCol = p.Red
							}
							FillRoundedRect(gtx, image.Pt(fillW, barH), unit.Dp(3), barCol, color.NRGBA{})
						}
						return D{Size: image.Pt(fullW, barH)}
					}),
				)
			})
		}),

		layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),

		// Row 2: 4 KPI Tiles (Download, Upload, Ping, Jitter)
		layout.Rigid(func(gtx C) D {
			dlVal := "—"
			dlSub := i18n.T("4 параллельных потока", "4 parallel streams")
			if snap.DownloadMbps > 0 {
				dlVal = fmt.Sprintf("%.1f Mbps", snap.DownloadMbps)
				dlSub = i18n.Tf("Пик: %.1f Mbps · %s", "Peak: %.1f Mbps · %s", snap.PeakDownMbps, netcore.FormatBytes(snap.DownloadedBytes))
			}
			ulVal := "—"
			ulSub := i18n.T("4 параллельных потока", "4 parallel streams")
			if snap.UploadMbps > 0 {
				ulVal = fmt.Sprintf("%.1f Mbps", snap.UploadMbps)
				ulSub = i18n.Tf("Пик: %.1f Mbps · %s", "Peak: %.1f Mbps · %s", snap.PeakUpMbps, netcore.FormatBytes(snap.UploadedBytes))
			}
			pingVal := "—"
			pingSub := i18n.T("HTTPS RTT до узла CDN", "HTTPS RTT to CDN node")
			if snap.PingMs > 0 {
				pingVal = fmt.Sprintf("%.1f ms", snap.PingMs)
				pingSub = i18n.T("Медиана по 8 замерам", "Median of 8 samples")
			}
			jitVal := "—"
			jitSub := i18n.T("Стабильность канала", "Link stability")
			if snap.PingMs > 0 {
				jitVal = fmt.Sprintf("%.1f ms", snap.JitterMs)
				if snap.JitterMs < 5 {
					jitSub = i18n.T("Отличная стабильность", "Excellent stability")
				} else if snap.JitterMs < 15 {
					jitSub = i18n.T("Хорошая стабильность", "Good stability")
				} else {
					jitSub = i18n.T("Повышенный разброс", "Elevated jitter")
				}
			}

			return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
				layout.Flexed(1, func(gtx C) D {
					return MetricTile(gtx, th, i18n.T("Приём (Download)", "Download"), dlVal, dlSub, p.Accent)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
				layout.Flexed(1, func(gtx C) D {
					return MetricTile(gtx, th, i18n.T("Отдача (Upload)", "Upload"), ulVal, ulSub, p.Green)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
				layout.Flexed(1, func(gtx C) D {
					return MetricTile(gtx, th, i18n.T("Пинг (Ping)", "Ping"), pingVal, pingSub, p.Text)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
				layout.Flexed(1, func(gtx C) D {
					jCol := p.Green
					if snap.JitterMs >= 15 {
						jCol = p.Amber
					}
					return MetricTile(gtx, th, i18n.T("Джиттер (Jitter)", "Jitter"), jitVal, jitSub, jCol)
				}),
			)
		}),

		layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),

		// Row 3: Live Speed Graph Card
		layout.Rigid(func(gtx C) D {
			return GlassCard(gtx, p, unit.Dp(16), func(gtx C) D {
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								return SingleLineSans(gtx, th, unit.Sp(13), font.Medium, p.Text, i18n.T("График замера скорости (Mbps)", "Speed Test Graph (Mbps)"))
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
							layout.Flexed(1, func(gtx C) D { return D{} }),
							layout.Rigid(func(gtx C) D {
								return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
									layout.Rigid(func(gtx C) D {
										sz := image.Pt(gtx.Dp(unit.Dp(8)), gtx.Dp(unit.Dp(8)))
										FillRoundedRect(gtx, sz, unit.Dp(4), p.Accent, color.NRGBA{})
										return D{Size: sz}
									}),
									layout.Rigid(layout.Spacer{Width: unit.Dp(5)}.Layout),
									layout.Rigid(func(gtx C) D {
										return SingleLineSans(gtx, th, unit.Sp(11.5), font.Normal, p.TextMuted, i18n.T("Приём (Download)", "Download"))
									}),
									layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
									layout.Rigid(func(gtx C) D {
										sz := image.Pt(gtx.Dp(unit.Dp(8)), gtx.Dp(unit.Dp(8)))
										FillRoundedRect(gtx, sz, unit.Dp(4), p.Green, color.NRGBA{})
										return D{Size: sz}
									}),
									layout.Rigid(layout.Spacer{Width: unit.Dp(5)}.Layout),
									layout.Rigid(func(gtx C) D {
										return SingleLineSans(gtx, th, unit.Sp(11.5), font.Normal, p.TextMuted, i18n.T("Отдача (Upload)", "Upload"))
									}),
								)
							}),
						)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawThroughputChart(gtx, th, snap.DownHistory, snap.UpHistory, unit.Dp(170))
					}),
				)
			})
		}),

		layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),

		// Row 4: Persistent All-Time Speedtest History Table
		layout.Flexed(1, func(gtx C) D {
			return GlassCard(gtx, p, unit.Dp(16), func(gtx C) D {
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								return SingleLineSans(gtx, th, unit.Sp(13.5), font.Medium, p.Text,
									i18n.Tf("История замеров за всё время (%d)", "All-Time Speedtest History (%d)", len(history)))
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
							layout.Flexed(1, func(gtx C) D { return D{} }),
							layout.Rigid(func(gtx C) D {
								if len(history) == 0 {
									return D{}
								}
								return CompactButton(gtx, th, &t.clearHistBtn, i18n.T("Очистить историю", "Clear History"), BtnDanger)
							}),
						)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
					layout.Rigid(func(gtx C) D {
						return layout.Inset{Left: unit.Dp(6), Right: unit.Dp(6), Bottom: unit.Dp(4)}.Layout(gtx, func(gtx C) D {
							return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
								layout.Rigid(func(gtx C) D {
									return ClippedFixed(gtx, 112, func(gtx C) D {
										return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, i18n.T("Дата и время", "Date & Time"))
									})
								}),
								layout.Rigid(func(gtx C) D {
									return ClippedFixed(gtx, 128, func(gtx C) D {
										return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, i18n.T("IP замера", "Client IP"))
									})
								}),
								layout.Rigid(func(gtx C) D {
									return ClippedFixed(gtx, 140, func(gtx C) D {
										return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, i18n.T("Провайдер", "Provider"))
									})
								}),
								layout.Flexed(1, func(gtx C) D {
									return ClippedFlex(gtx, func(gtx C) D {
										return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, i18n.T("Узел CDN", "CDN Node"))
									})
								}),
								layout.Rigid(func(gtx C) D {
									return ClippedFixed(gtx, 95, func(gtx C) D {
										return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, i18n.T("Приём", "Download"))
									})
								}),
								layout.Rigid(func(gtx C) D {
									return ClippedFixed(gtx, 95, func(gtx C) D {
										return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, i18n.T("Отдача", "Upload"))
									})
								}),
								layout.Rigid(func(gtx C) D {
									return ClippedFixed(gtx, 68, func(gtx C) D {
										return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, i18n.T("Пинг", "Ping"))
									})
								}),
								layout.Rigid(func(gtx C) D {
									return ClippedFixed(gtx, 68, func(gtx C) D {
										return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, i18n.T("Джиттер", "Jitter"))
									})
								}),
							)
						})
					}),
					layout.Rigid(func(gtx C) D { return HDivider(gtx, p.Divider) }),
					layout.Rigid(layout.Spacer{Height: unit.Dp(4)}.Layout),
					layout.Flexed(1, func(gtx C) D {
						if len(history) == 0 {
							return layout.Center.Layout(gtx, func(gtx C) D {
								return SingleLineSans(gtx, th, unit.Sp(12.5), font.Normal, p.TextDim,
									i18n.T("Нажмите «Начать тест» — замер сохранится в постоянную историю вместе с тем IP, который видит сервер замера.", "Click \"Start Test\" — results and observed IP are saved to history."))
							})
						}
						return material.List(th.Mat, &t.histList).Layout(gtx, len(history), func(gtx C, i int) D {
							h := history[i]
							ipStr := fallbackDash(h.ClientIP)
							macro := op.Record(gtx.Ops)
							d := layout.Inset{Left: unit.Dp(6), Right: unit.Dp(6), Top: unit.Dp(5), Bottom: unit.Dp(5)}.Layout(gtx, func(gtx C) D {
								return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
									layout.Rigid(func(gtx C) D {
										return ClippedFixed(gtx, 112, func(gtx C) D {
											return SingleLineMono(gtx, th, unit.Sp(11), font.Normal, p.TextDim, h.Timestamp.Format("02.01 15:04:05"))
										})
									}),
									layout.Rigid(func(gtx C) D {
										return ClippedFixed(gtx, 128, func(gtx C) D { return SingleLineMono(gtx, th, unit.Sp(11.5), font.Medium, p.Text, ipStr) })
									}),
									layout.Rigid(func(gtx C) D {
										return ClippedFixed(gtx, 140, func(gtx C) D { return SingleLineSans(gtx, th, unit.Sp(11.5), font.Medium, p.TextMuted, h.ProviderName) })
									}),
									layout.Flexed(1, func(gtx C) D {
										return ClippedFlex(gtx, func(gtx C) D { return SingleLineMono(gtx, th, unit.Sp(11), font.Normal, p.TextDim, h.ServerHost) })
									}),
									layout.Rigid(func(gtx C) D {
										return ClippedFixed(gtx, 95, func(gtx C) D {
											return SingleLineMono(gtx, th, unit.Sp(11.5), font.Bold, p.Accent, fmt.Sprintf("%.1f Mbps", h.DownloadMbps))
										})
									}),
									layout.Rigid(func(gtx C) D {
										return ClippedFixed(gtx, 95, func(gtx C) D {
											return SingleLineMono(gtx, th, unit.Sp(11.5), font.Bold, p.Green, fmt.Sprintf("%.1f Mbps", h.UploadMbps))
										})
									}),
									layout.Rigid(func(gtx C) D {
										return ClippedFixed(gtx, 68, func(gtx C) D {
											return SingleLineMono(gtx, th, unit.Sp(11.5), font.Normal, p.Text, fmt.Sprintf("%.1f ms", h.PingMs))
										})
									}),
									layout.Rigid(func(gtx C) D {
										return ClippedFixed(gtx, 68, func(gtx C) D {
											return SingleLineMono(gtx, th, unit.Sp(11.5), font.Normal, p.TextMuted, fmt.Sprintf("%.1f ms", h.JitterMs))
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
		}),
	)
}

func SpeedErrorVal() netcore.SpeedPhase { return netcore.SpeedError }
