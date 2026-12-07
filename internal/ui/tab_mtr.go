package ui

import (
	"fmt"
	"image/color"
	"os"
	"strconv"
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

const (
	mtrViewSplit = 0 // Map + Table (default)
	mtrViewMap   = 1 // Map only
	mtrViewTable = 2 // Table only
)

type mtrTab struct {
	session *netcore.MTRSession
	mapView *mtrMapWidget

	hostEd     widget.Editor
	portEd     widget.Editor
	intervalEd widget.Editor
	sizeEd     widget.Editor

	modeSelected int // 0 = ICMP, 1 = TCP SYN
	modeClicks   [2]widget.Clickable

	viewMode   int // 0 = Карта + Таблица, 1 = Карта, 2 = Таблица
	viewClicks [3]widget.Clickable

	resolveDNS  widget.Bool
	privacyMode widget.Bool

	startStopBtn widget.Clickable
	resetBtn     widget.Clickable
	historyBtn   widget.Clickable
	showHistory  bool
	histClicks   []widget.Clickable

	exportTXTBtn  widget.Clickable
	exportCSVBtn  widget.Clickable
	exportJSONBtn widget.Clickable
	ispReportBtn  widget.Clickable
	ispCopyUntil  time.Time

	tableList widget.List
	rowClicks []widget.Clickable
	statusMu  sync.Mutex
	statusMsg string
}

func (t *mtrTab) setStatus(msg string) {
	t.statusMu.Lock()
	t.statusMsg = msg
	t.statusMu.Unlock()
}

func (t *mtrTab) getStatus() string {
	t.statusMu.Lock()
	defer t.statusMu.Unlock()
	return t.statusMsg
}

func newMTRTab(onUpdate func(), initialHost string) *mtrTab {
	t := &mtrTab{
		session:  netcore.NewMTRSession(onUpdate),
		mapView:  newMTRMapWidget(),
		viewMode: mtrViewSplit,
	}
	t.hostEd.SingleLine = true
	t.hostEd.Submit = true
	if initialHost == "" {
		initialHost = "1.1.1.1"
	}
	t.hostEd.SetText(initialHost)

	t.portEd.SingleLine = true
	t.portEd.SetText("443")

	t.intervalEd.SingleLine = true
	t.intervalEd.SetText("1.0")

	t.sizeEd.SingleLine = true
	t.sizeEd.SetText("64")

	t.resolveDNS.Value = true
	t.tableList.Axis = layout.Vertical
	return t
}

func (t *mtrTab) startTrace(a *App) {
	host := netcore.CleanHostInput(t.hostEd.Text())
	if host == "" {
		t.setStatus(i18n.T("Введите хост или IP-адрес", "Enter a host or IP address"))
		return
	}
	port, err := strconv.Atoi(strings.TrimSpace(t.portEd.Text()))
	if err != nil || port < 1 || port > 65535 {
		port = 443
		t.portEd.SetText("443")
	}
	intervalSec, err := strconv.ParseFloat(strings.ReplaceAll(strings.TrimSpace(t.intervalEd.Text()), ",", "."), 64)
	if err != nil || intervalSec < 0.2 || intervalSec > 30 {
		intervalSec = 1.0
		t.intervalEd.SetText("1.0")
	}
	pktSize, err := strconv.Atoi(strings.TrimSpace(t.sizeEd.Text()))
	if err != nil || pktSize < 28 || pktSize > 1400 {
		pktSize = 64
		t.sizeEd.SetText("64")
	}

	mode := netcore.MTRModeICMP
	if t.modeSelected == 1 {
		mode = netcore.MTRModeTCP
	}

	if a != nil && a.monitor != nil {
		if loc, ok := a.monitor.currentHomeLocation(); ok {
			t.session.SetHomeLocation(loc)
		}
	}

	a.addMTRHistory(host)
	t.setStatus("")
	t.showHistory = false
	t.mapView.resetView()
	t.session.Start(netcore.MTRConfig{
		Target:     host,
		Mode:       mode,
		TCPPort:    port,
		Interval:   time.Duration(intervalSec * float64(time.Second)),
		PacketSize: pktSize,
		ResolveDNS: t.resolveDNS.Value,
		MaxHops:    30,
		Binding:    a.currentBinding(),
	})
}

func (t *mtrTab) exportSnapshot(a *App, snap netcore.MTRSnapshot, kind string) {
	if len(snap.Hops) == 0 {
		t.setStatus(i18n.T("Нет данных для экспорта — сначала запустите трассировку", "Nothing to export — start a trace first"))
		return
	}
	var content, defName, defExt string
	var filters []string
	safeHost := strings.NewReplacer(":", "_", "/", "_", " ", "_").Replace(snap.Target)
	if safeHost == "" {
		safeHost = "trace"
	}
	stamp := time.Now().Format("20060102-150405")

	switch kind {
	case "txt":
		content = snap.ExportTXT()
		defName = fmt.Sprintf("mtr-%s-%s.txt", safeHost, stamp)
		defExt = "txt"
		filters = []string{i18n.T("Текстовый отчёт (*.txt)", "Text Report (*.txt)"), "*.txt", i18n.T("Все файлы (*.*)", "All Files (*.*)"), "*.*"}
	case "csv":
		content = snap.ExportCSV()
		defName = fmt.Sprintf("mtr-%s-%s.csv", safeHost, stamp)
		defExt = "csv"
		filters = []string{i18n.T("Таблица CSV (*.csv)", "CSV Table (*.csv)"), "*.csv", i18n.T("Все файлы (*.*)", "All Files (*.*)"), "*.*"}
	case "json":
		content = snap.ExportJSON()
		defName = fmt.Sprintf("mtr-%s-%s.json", safeHost, stamp)
		defExt = "json"
		filters = []string{i18n.T("Отчёт JSON (*.json)", "JSON Report (*.json)"), "*.json", i18n.T("Все файлы (*.*)", "All Files (*.*)"), "*.*"}
	}

	title := i18n.T("Экспорт результатов MTR", "Export MTR Results")
	saveErrPrefix := i18n.T("Ошибка сохранения: ", "Save error: ")
	savedPrefix := i18n.T("Сохранено: ", "Saved: ")

	go func() {
		path, ok := platform.SaveFileDialog(a.hwnd, title, defName, defExt, filters...)
		if !ok || path == "" {
			return
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			a.setMTRStatus(saveErrPrefix + err.Error())
		} else {
			a.setMTRStatus(savedPrefix + path)
		}
	}()
}

func (t *mtrTab) layout(gtx C, a *App) D {
	// Keep Home origin synchronized with monitorTab's detected external IP geolocation
	if a != nil && a.monitor != nil {
		if loc, ok := a.monitor.currentHomeLocation(); ok {
			t.session.SetHomeLocation(loc)
		}
	}
	return t.layoutWithSnapshot(gtx, a, t.session.Snapshot())
}

func (t *mtrTab) layoutWithSnapshot(gtx C, a *App, snap netcore.MTRSnapshot) D {
	th := a.theme
	p := th.Palette

	// Handle Enter key in host editor
	for {
		ev, ok := t.hostEd.Update(gtx)
		if !ok {
			break
		}
		if _, submitted := ev.(widget.SubmitEvent); submitted {
			t.startTrace(a)
		}
	}

	if t.startStopBtn.Clicked(gtx) {
		if snap.Running {
			t.session.Stop()
		} else {
			t.startTrace(a)
		}
	}
	if t.resetBtn.Clicked(gtx) {
		t.session.Reset()
		t.mapView.resetView()
		t.setStatus("")
	}
	if t.historyBtn.Clicked(gtx) {
		t.showHistory = !t.showHistory
	}
	if t.resolveDNS.Update(gtx) {
		t.session.SetResolveDNS(t.resolveDNS.Value)
	}
	_ = t.privacyMode.Update(gtx)
	if t.exportTXTBtn.Clicked(gtx) {
		t.exportSnapshot(a, snap, "txt")
	}
	if t.exportCSVBtn.Clicked(gtx) {
		t.exportSnapshot(a, snap, "csv")
	}
	if t.exportJSONBtn.Clicked(gtx) {
		t.exportSnapshot(a, snap, "json")
	}
	if t.ispReportBtn.Clicked(gtx) {
		if len(snap.Hops) == 0 {
			t.setStatus(i18n.T("Нет данных — сначала запустите трассировку", "No data — start a trace first"))
		} else {
			rep := netcore.FormatISPReport(snap, t.privacyMode.Value)
			if err := platform.CopyToClipboard(rep); err == nil {
				t.ispCopyUntil = time.Now().Add(1800 * time.Millisecond)
				t.setStatus(i18n.T("Отчёт для провайдера скопирован", "ISP report copied"))
			} else {
				t.setStatus(i18n.T("Ошибка буфера обмена: ", "Clipboard error: ") + err.Error())
			}
		}
	}
	ispCopied := time.Now().Before(t.ispCopyUntil)
	if ispCopied {
		gtx.Execute(op.InvalidateCmd{At: t.ispCopyUntil})
	}

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		// Control Card
		layout.Rigid(func(gtx C) D {
			return GlassCard(gtx, p, unit.Dp(12), func(gtx C) D {
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					// Row 1: Target, History, Mode, Port, Start/Stop, Reset
					layout.Rigid(func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Flexed(1, func(gtx C) D {
								return TextInput(gtx, th, &t.hostEd, i18n.T("Хост или IP (например: 1.1.1.1, cloudflare.com)", "Host or IP (e.g. 1.1.1.1, cloudflare.com)"), true)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
							layout.Rigid(func(gtx C) D {
								lbl := i18n.T("История", "History")
								if t.showHistory {
									lbl = i18n.T("Скрыть", "Hide")
								}
								return PillButton(gtx, th, &t.historyBtn, lbl, BtnSecondary)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
							layout.Rigid(func(gtx C) D {
								d, _ := SmallSegmentedControl(gtx, th, []string{"ICMP", "TCP SYN"}, t.modeClicks[:], &t.modeSelected)
								return d
							}),
							layout.Rigid(func(gtx C) D {
								if t.modeSelected != 1 {
									return D{}
								}
								return layout.Inset{Left: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
									return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
										layout.Rigid(func(gtx C) D {
											return SingleLineSans(gtx, th, unit.Sp(12), font.Normal, p.TextMuted, i18n.T("Порт:", "Port:"))
										}),
										layout.Rigid(layout.Spacer{Width: unit.Dp(5)}.Layout),
										layout.Rigid(func(gtx C) D {
											gtx.Constraints.Max.X = gtx.Dp(unit.Dp(64))
											gtx.Constraints.Min.X = gtx.Dp(unit.Dp(64))
											return TextInput(gtx, th, &t.portEd, "443", true)
										}),
									)
								})
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
							layout.Rigid(func(gtx C) D {
								if snap.Running {
									return PillButton(gtx, th, &t.startStopBtn, "Stop", BtnDanger)
								}
								return PillButton(gtx, th, &t.startStopBtn, "Start", BtnPrimary)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
							layout.Rigid(func(gtx C) D {
								return PillButton(gtx, th, &t.resetBtn, "Reset", BtnSecondary)
							}),
						)
					}),

					// Optional History Bar when expanded
					layout.Rigid(func(gtx C) D {
						if !t.showHistory || len(a.cfg.MTRHistory) == 0 {
							return D{}
						}
						if len(t.histClicks) < len(a.cfg.MTRHistory) {
							t.histClicks = make([]widget.Clickable, len(a.cfg.MTRHistory))
						}
						return layout.Inset{Top: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
							var chips []layout.FlexChild
							chips = append(chips, layout.Rigid(func(gtx C) D {
								return SingleLineSans(gtx, th, unit.Sp(11.5), font.Normal, p.TextDim, i18n.T("Последние:", "Recent:"))
							}))
							for i, h := range a.cfg.MTRHistory {
								idx := i
								host := h
								if t.histClicks[idx].Clicked(gtx) {
									t.hostEd.SetText(host)
									t.showHistory = false
								}
								if idx >= 8 {
									break
								}
								chips = append(chips,
									layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
									layout.Rigid(func(gtx C) D {
										return CompactButton(gtx, th, &t.histClicks[idx], host, BtnSecondary)
									}),
								)
							}
							return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx, chips...)
						})
					}),

					layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),

					// Row 2: Interval, Packet Size, PTR Toggle, Privacy Toggle, Export Buttons
					layout.Rigid(func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								return SingleLineSans(gtx, th, unit.Sp(11.5), font.Normal, p.TextMuted, i18n.T("Интервал (с):", "Interval (s):"))
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(5)}.Layout),
							layout.Rigid(func(gtx C) D {
								gtx.Constraints.Max.X = gtx.Dp(unit.Dp(52))
								gtx.Constraints.Min.X = gtx.Dp(unit.Dp(52))
								return TextInput(gtx, th, &t.intervalEd, "1.0", true)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
							layout.Rigid(func(gtx C) D {
								return SingleLineSans(gtx, th, unit.Sp(11.5), font.Normal, p.TextMuted, i18n.T("Пакет:", "Packet:"))
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(5)}.Layout),
							layout.Rigid(func(gtx C) D {
								gtx.Constraints.Max.X = gtx.Dp(unit.Dp(56))
								gtx.Constraints.Min.X = gtx.Dp(unit.Dp(56))
								return TextInput(gtx, th, &t.sizeEd, "64", true)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
							layout.Rigid(func(gtx C) D {
								return ToggleSwitch(gtx, th, &t.resolveDNS, "DNS")
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
							layout.Rigid(func(gtx C) D {
								return ToggleSwitch(gtx, th, &t.privacyMode, i18n.T("Приватность", "Privacy"))
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
							layout.Flexed(1, func(gtx C) D { return D{} }),
							layout.Rigid(func(gtx C) D {
								lbl := i18n.T("Отчёт ISP", "ISP Report")
								st := BtnSecondary
								if ispCopied {
									lbl = i18n.T("Скопировано", "Copied")
									st = BtnPrimary
								}
								return CompactButton(gtx, th, &t.ispReportBtn, lbl, st)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
							layout.Rigid(func(gtx C) D { return CompactButton(gtx, th, &t.exportTXTBtn, "TXT", BtnSecondary) }),
							layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
							layout.Rigid(func(gtx C) D { return CompactButton(gtx, th, &t.exportCSVBtn, "CSV", BtnSecondary) }),
							layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
							layout.Rigid(func(gtx C) D { return CompactButton(gtx, th, &t.exportJSONBtn, "JSON", BtnSecondary) }),
						)
					}),
				)
			})
		}),

		layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),

		// Results Card: Status Strip + View Switcher + Map / Table
		layout.Flexed(1, func(gtx C) D {
			return GlassCard(gtx, p, unit.Dp(12), func(gtx C) D {
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					// Status Strip + 3-mode view selector
					layout.Rigid(func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Flexed(1, func(gtx C) D {
								title := i18n.T("Трассировка маршрута (Visual MTR)", "Route Trace (Visual MTR)")
								if snap.Target != "" {
									if snap.ResolvedIP != "" {
										title = i18n.Tf("%s (%s) · %s · Раундов: %d", "%s (%s) · %s · Rounds: %d", snap.Target, snap.ResolvedIP, snap.Mode, snap.Rounds)
									} else {
										title = fmt.Sprintf("%s · %s", snap.Target, snap.Mode)
									}
								}
								return ClippedFlex(gtx, func(gtx C) D {
									return SingleLineSans(gtx, th, unit.Sp(12.5), font.Medium, p.Text, title)
								})
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
							layout.Rigid(func(gtx C) D {
								d, _ := SmallSegmentedControl(gtx, th, []string{
									i18n.T("Карта + Таблица", "Map + Table"),
									i18n.T("Карта", "Map"),
									i18n.T("Таблица", "Table"),
								}, t.viewClicks[:], &t.viewMode)
								return d
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
							layout.Rigid(func(gtx C) D {
								if snap.Error != "" {
									return Badge(gtx, th, snap.Error, p.RedSoft, p.Red)
								}
								if stMsg := t.getStatus(); stMsg != "" {
									return Badge(gtx, th, stMsg, p.AccentSoft, p.Accent)
								}
								if snap.Running {
									return Badge(gtx, th, "LIVE", p.GreenSoft, p.Green)
								}
								if snap.Rounds > 0 {
									return Badge(gtx, th, "PAUSED", p.AmberSoft, p.Amber)
								}
								return Badge(gtx, th, "READY", p.SegmentBg, p.TextMuted)
							}),
						)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),

					// Automated ISP Diagnosis + Live 120-Round Timeline Strip (whilo-trace style, 0 GPU FBOs!)
					layout.Rigid(func(gtx C) D {
						if len(snap.Hops) == 0 {
							return D{}
						}
						return layout.Inset{Bottom: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
							return t.layoutDiagnosisAndTimeline(gtx, th, snap)
						})
					}),

					// Body depending on selected view mode
					layout.Flexed(1, func(gtx C) D {
						switch t.viewMode {
						case mtrViewMap:
							return t.mapView.layout(gtx, th, snap, t.privacyMode.Value)
						case mtrViewTable:
							return t.layoutTableSection(gtx, th, snap)
						default:
							return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
								layout.Flexed(0.54, func(gtx C) D {
									return t.mapView.layout(gtx, th, snap, t.privacyMode.Value)
								}),
								layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
								layout.Flexed(0.46, func(gtx C) D {
									return t.layoutTableSection(gtx, th, snap)
								}),
							)
						}
					}),
				)
			})
		}),
	)
}

func (t *mtrTab) layoutTableSection(gtx C, th *Theme, snap netcore.MTRSnapshot) D {
	p := th.Palette
	if len(t.rowClicks) < len(snap.Hops) {
		t.rowClicks = make([]widget.Clickable, len(snap.Hops))
	}

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		layout.Rigid(func(gtx C) D {
			return t.layoutHeaderRow(gtx, th)
		}),
		layout.Rigid(layout.Spacer{Height: unit.Dp(4)}.Layout),
		layout.Rigid(func(gtx C) D { return HDivider(gtx, p.Divider) }),
		layout.Rigid(layout.Spacer{Height: unit.Dp(4)}.Layout),
		layout.Flexed(1, func(gtx C) D {
			if len(snap.Hops) == 0 {
				return layout.Center.Layout(gtx, func(gtx C) D {
					return Label(gtx, th, unit.Sp(13), font.Normal, p.TextDim, i18n.T("Введите домен или IP и нажмите Start для запуска визуального MTR", "Enter a domain or IP and click Start to run Visual MTR"))
				})
			}
			return material.List(th.Mat, &t.tableList).Layout(gtx, len(snap.Hops), func(gtx C, i int) D {
				return t.layoutHopRow(gtx, th, snap.Hops[i], i)
			})
		}),
	)
}

func (t *mtrTab) layoutHeaderRow(gtx C, th *Theme) D {
	p := th.Palette
	hdr := func(w unit.Dp, txt string) layout.FlexChild {
		return layout.Rigid(func(gtx C) D {
			return ClippedFixed(gtx, w, func(gtx C) D {
				return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, txt)
			})
		})
	}
	return layout.Inset{Left: unit.Dp(8), Right: unit.Dp(8), Top: unit.Dp(2), Bottom: unit.Dp(2)}.Layout(gtx, func(gtx C) D {
		return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
			hdr(30, "Hop"),
			hdr(112, "IP Address"),
			layout.Flexed(1.05, func(gtx C) D {
				return ClippedFlex(gtx, func(gtx C) D {
					return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, i18n.T("Локация / ASN", "Location / ASN"))
				})
			}),
			layout.Flexed(0.95, func(gtx C) D {
				return ClippedFlex(gtx, func(gtx C) D {
					return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, "Hostname")
				})
			}),
			hdr(52, "Loss %"),
			hdr(48, "S / R"),
			hdr(46, "Best"),
			hdr(46, "Avg"),
			hdr(46, "Worst"),
			hdr(46, "Last"),
			hdr(44, "Jitter"),
			hdr(76, "Trend"),
		)
	})
}

func (t *mtrTab) layoutHopRow(gtx C, th *Theme, h netcore.HopStats, idx int) D {
	p := th.Palette
	click := &t.rowClicks[idx]
	if click.Clicked(gtx) {
		if t.mapView.selectedTTL == h.TTL {
			t.mapView.selectHop(-1)
		} else {
			t.mapView.selectHop(h.TTL)
		}
	}
	selected := t.mapView.selectedTTL == h.TTL

	var rowBg color.NRGBA
	var rowBorder color.NRGBA
	if selected {
		rowBg = p.AccentSoft
		rowBorder = color.NRGBA{R: p.Accent.R, G: p.Accent.G, B: p.Accent.B, A: 0x66}
	} else if h.Sent > 0 && h.LossPct > 20.0 {
		rowBg = p.RowCritBg
	} else if h.Sent > 0 && h.LossPct > 5.0 {
		rowBg = p.RowWarnBg
	} else if click.Hovered() {
		rowBg = p.CardHover
	} else if idx%2 == 1 {
		rowBg = p.RowAltBg
	}

	lossCol := p.TextMuted
	if h.Sent > 0 {
		if h.LossPct > 20.0 {
			lossCol = p.Red
		} else if h.LossPct > 5.0 {
			lossCol = p.Amber
		} else if h.Recv > 0 {
			lossCol = p.Green
		}
	}

	fmtMs := func(v float64, recv int) string {
		if recv == 0 {
			return "—"
		}
		return fmt.Sprintf("%.1f", v)
	}

	cell := func(w unit.Dp, col color.NRGBA, txt string) layout.FlexChild {
		return layout.Rigid(func(gtx C) D {
			return ClippedFixed(gtx, w, func(gtx C) D {
				return SingleLineMono(gtx, th, unit.Sp(11), font.Normal, col, txt)
			})
		})
	}

	ipDisplay := h.IP
	hostStr := h.Hostname
	if t.privacyMode.Value {
		ipDisplay = netcore.MaskIPForPrivacy(h.IP, h.Geo.Kind, h.TTL, false)
		if ipDisplay != h.IP {
			hostStr = ""
		}
	}
	if hostStr == "" {
		hostStr = "—"
	}

	locText := h.Geo.ShortLabel()
	if prov := h.Geo.ProviderShort(); prov != "" && h.Geo.Kind == netcore.GeoPublic {
		locText += " · " + prov
	}
	locCol := p.TextMuted
	if h.SpeedOfLight == netcore.SoLImpossible {
		locText = "[!] " + locText
		locCol = p.Red
	} else if h.SpeedOfLight == netcore.SoLDoubtful {
		locText = "[?] " + locText
		locCol = p.Amber
	} else if h.Geo.Kind == netcore.GeoLookupFailed {
		locCol = p.TextDim
	} else if h.Geo.HasCoords {
		locCol = p.Text
	}

	return click.Layout(gtx, func(gtx C) D {
		macro := op.Record(gtx.Ops)
		dims := layout.Inset{Left: unit.Dp(8), Right: unit.Dp(8), Top: unit.Dp(4.5), Bottom: unit.Dp(4.5)}.Layout(gtx, func(gtx C) D {
			ipCol := p.Text
			if h.IP == "*" {
				ipCol = p.TextDim
			} else if h.Reached {
				ipCol = p.Accent
			}

			return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
				cell(30, p.TextMuted, fmt.Sprintf("%2d", h.TTL)),
				cell(112, ipCol, ipDisplay),
				layout.Flexed(1.05, func(gtx C) D {
					return ClippedFlex(gtx, func(gtx C) D {
						return SingleLineSans(gtx, th, unit.Sp(11), font.Normal, locCol, locText)
					})
				}),
				layout.Flexed(0.95, func(gtx C) D {
					return ClippedFlex(gtx, func(gtx C) D {
						return SingleLineMono(gtx, th, unit.Sp(11), font.Normal, p.TextMuted, hostStr)
					})
				}),
				cell(52, lossCol, fmt.Sprintf("%5.1f%%", h.LossPct)),
				cell(48, p.TextMuted, fmt.Sprintf("%d/%d", h.Sent, h.Recv)),
				cell(46, p.Text, fmtMs(h.BestMs, h.Recv)),
				cell(46, p.Text, fmtMs(h.AvgMs, h.Recv)),
				cell(46, p.Text, fmtMs(h.WorstMs, h.Recv)),
				cell(46, p.Text, fmtMs(h.LastMs, h.Recv)),
				cell(44, p.TextMuted, fmtMs(h.JitterMs, h.Recv)),
				layout.Rigid(func(gtx C) D {
					hist := h.History
					if len(hist) > 40 {
						hist = hist[len(hist)-40:]
					}
					return DrawSparkline(gtx, p, hist, unit.Dp(74), unit.Dp(18))
				}),
			)
		})
		call := macro.Stop()

		if rowBg.A > 0 || rowBorder.A > 0 {
			FillRoundedRect(gtx, dims.Size, unit.Dp(6), rowBg, rowBorder)
		}
		call.Add(gtx.Ops)
		return dims
	})
}

func (t *mtrTab) layoutDiagnosisAndTimeline(gtx C, th *Theme, snap netcore.MTRSnapshot) D {
	p := th.Palette
	diag := netcore.DiagnoseMTRRoute(snap)

	var pillBg, pillFg color.NRGBA
	var tag string
	switch diag.Severity {
	case "crit":
		pillBg, pillFg, tag = p.RedSoft, p.Red, i18n.T("ПРОБЛЕМА", "ISSUE")
	case "warn":
		pillBg, pillFg, tag = p.AmberSoft, p.Amber, i18n.T("ВНИМАНИЕ", "WARNING")
	case "ok":
		pillBg, pillFg, tag = p.GreenSoft, p.Green, i18n.T("НОРМА", "OK")
	default:
		pillBg, pillFg, tag = p.AccentSoft, p.Accent, i18n.T("ИНФО", "INFO")
	}

	// Pick timeline source: selected hop if any, else reached destination, else last responding hop
	var tlHop *netcore.HopStats
	tlLabel := i18n.T("Цель", "Target")
	if t.mapView != nil && t.mapView.selectedTTL > 0 {
		for i := range snap.Hops {
			if snap.Hops[i].TTL == t.mapView.selectedTTL {
				tlHop = &snap.Hops[i]
				tlLabel = i18n.Tf("Хоп #%d", "Hop #%d", tlHop.TTL)
				break
			}
		}
	}
	if tlHop == nil {
		for i := range snap.Hops {
			if snap.Hops[i].Reached {
				tlHop = &snap.Hops[i]
				tlLabel = i18n.Tf("Цель (#%d)", "Target (#%d)", tlHop.TTL)
				break
			}
		}
	}
	if tlHop == nil {
		for i := len(snap.Hops) - 1; i >= 0; i-- {
			if snap.Hops[i].Recv > 0 {
				tlHop = &snap.Hops[i]
				tlLabel = i18n.Tf("Хоп #%d", "Hop #%d", tlHop.TTL)
				break
			}
		}
	}

	var samples []float64
	var p95 float64
	tlMeta := tlLabel
	if tlHop != nil {
		samples = tlHop.History
		p95 = tlHop.P95Ms
		if tlHop.Recv > 0 {
			tlMeta = i18n.Tf("%s · P95 %.1f ms · %d сэмплов", "%s · P95 %.1f ms · %d samples", tlLabel, p95, len(samples))
		}
	}

	return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
		layout.Flexed(1.15, func(gtx C) D {
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
				layout.Rigid(func(gtx C) D {
					return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
						layout.Rigid(func(gtx C) D {
							return Badge(gtx, th, tag, pillBg, pillFg)
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
						layout.Flexed(1, func(gtx C) D {
							return ClippedFlex(gtx, func(gtx C) D {
								return SingleLineSans(gtx, th, unit.Sp(11.5), font.Medium, p.Text, diag.Headline)
							})
						}),
					)
				}),
				layout.Rigid(func(gtx C) D {
					if diag.Detail == "" {
						return D{}
					}
					return layout.Inset{Top: unit.Dp(3)}.Layout(gtx, func(gtx C) D {
						return ClippedFlex(gtx, func(gtx C) D {
							return SingleLineSans(gtx, th, unit.Sp(10.5), font.Normal, p.TextMuted, diag.Detail)
						})
					})
				}),
			)
		}),
		layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
		layout.Flexed(0.85, func(gtx C) D {
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
				layout.Rigid(func(gtx C) D {
					return SingleLineMono(gtx, th, unit.Sp(10), font.Normal, p.TextDim, i18n.T("Таймлайн: ", "Timeline: ")+tlMeta)
				}),
				layout.Rigid(layout.Spacer{Height: unit.Dp(3)}.Layout),
				layout.Rigid(func(gtx C) D {
					return DrawMTRTimeline(gtx, th, samples, p95, unit.Dp(28))
				}),
			)
		}),
	)
}
