package ui

import (
	"context"
	"fmt"
	"image"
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

type monitorTab struct {
	mu          sync.Mutex
	traffic     *netcore.TrafficMonitor
	conns       []netcore.ConnectionEntry
	connLoading bool

	// Public IP & network identity card state
	ipInfo       *netcore.PublicIPInfo
	ipLoading    bool
	lastBindKey  string
	ipCopyUntil  time.Time
	ipRefreshBtn widget.Clickable
	ipCopyBtn    widget.Clickable
	ipSpeedBtn   widget.Clickable

	// Router / Gateway discovery card state
	routerInfo       *netcore.RouterInfo
	routerLoading    bool
	routerRefreshBtn widget.Clickable
	routerAdminBtn   widget.Clickable
	routerSSHBtn     widget.Clickable

	filterIdx    int // 0 All, 1 ESTABLISHED, 2 LISTEN
	filterClicks [3]widget.Clickable
	searchEd     widget.Editor
	refreshBtn   widget.Clickable
	pageList     widget.List
	connList     widget.List
}

func newMonitorTab(onUpdate func()) *monitorTab {
	t := &monitorTab{
		traffic: netcore.NewTrafficMonitor(onUpdate),
	}
	t.searchEd.SingleLine = true
	t.pageList.Axis = layout.Vertical
	t.connList.Axis = layout.Vertical
	t.traffic.Start()
	go t.reloadConnections(onUpdate)
	go t.reloadIP(netcore.SourceBinding{InterfaceName: "Auto"}, onUpdate)
	go t.reloadRouter(netcore.SourceBinding{InterfaceName: "Auto"}, onUpdate)
	return t
}

func (t *monitorTab) stop() {
	t.traffic.Stop()
}

func (t *monitorTab) currentHomeLocation() (netcore.HomeLocation, bool) {
	t.mu.Lock()
	info := t.ipInfo
	t.mu.Unlock()
	if info == nil {
		return netcore.HomeLocation{}, false
	}
	loc := netcore.HomeLocationFromPublicIP(*info)
	if !loc.HasCoords {
		return netcore.HomeLocation{}, false
	}
	return loc, true
}

func (t *monitorTab) syncTarget(bind netcore.SourceBinding, onUpdate func()) {
	if bind.IsAuto() {
		t.traffic.SetTarget(0, i18n.T("Все активные интерфейсы", "All active interfaces"))
	} else {
		t.traffic.SetTarget(bind.IfIndex, bind.InterfaceName)
	}
	key := fmt.Sprintf("%d:%s", bind.IfIndex, bind.InterfaceName)
	t.mu.Lock()
	changed := t.lastBindKey != "" && t.lastBindKey != key
	if t.lastBindKey == "" {
		t.lastBindKey = key
	} else if changed {
		t.lastBindKey = key
	}
	t.mu.Unlock()
	if changed {
		go t.reloadIP(bind, onUpdate)
		go t.reloadRouter(bind, onUpdate)
	}
}

func (t *monitorTab) reloadRouter(bind netcore.SourceBinding, onDone func()) {
	t.mu.Lock()
	if t.routerLoading {
		t.mu.Unlock()
		return
	}
	t.routerLoading = true
	t.mu.Unlock()
	if onDone != nil {
		onDone()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	r := netcore.DiscoverRouter(ctx, bind)

	t.mu.Lock()
	t.routerLoading = false
	t.routerInfo = &r
	t.mu.Unlock()
	if onDone != nil {
		onDone()
	}
}

func (t *monitorTab) reloadIP(bind netcore.SourceBinding, onDone func()) {
	t.mu.Lock()
	if t.ipLoading {
		t.mu.Unlock()
		return
	}
	t.ipLoading = true
	t.mu.Unlock()
	if onDone != nil {
		onDone()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	info := netcore.FetchPublicIPInfo(ctx, bind)

	t.mu.Lock()
	t.ipLoading = false
	t.ipInfo = &info
	t.mu.Unlock()
	if onDone != nil {
		onDone()
	}
}

func (t *monitorTab) reloadConnections(onDone func()) {
	t.mu.Lock()
	if t.connLoading {
		t.mu.Unlock()
		return
	}
	t.connLoading = true
	t.mu.Unlock()

	list, err := netcore.ListConnections()
	t.mu.Lock()
	t.connLoading = false
	if err == nil {
		t.conns = list
	}
	t.mu.Unlock()
	if onDone != nil {
		onDone()
	}
}

func (t *monitorTab) layoutIPCard(gtx C, a *App) D {
	th := a.theme
	p := th.Palette

	if t.ipRefreshBtn.Clicked(gtx) {
		go t.reloadIP(a.currentBinding(), a.invalidate)
	}
	if t.ipSpeedBtn.Clicked(gtx) {
		a.activeTab = 1 // Jump straight to Speedtest
	}

	t.mu.Lock()
	info := t.ipInfo
	loading := t.ipLoading
	t.mu.Unlock()

	if t.ipCopyBtn.Clicked(gtx) && info != nil && info.IP != "" {
		if err := platform.CopyToClipboard(info.IP); err == nil {
			t.ipCopyUntil = time.Now().Add(1500 * time.Millisecond)
		}
	}

	ipText := i18n.T("Определение внешнего IP...", "Detecting public IP...")
	ipBadge := "IPv4"
	ipCol := p.Text
	dotCol := p.TextDim
	locText := "—"
	provText := "—"
	ptrText := "—"
	coordsText := "—"
	localIPGW := "—"
	adapterMAC := "—"
	srcText := ""

	if info != nil {
		if info.LocalIP != "" {
			localIPGW = info.LocalIP
			if info.Gateway != "" {
				localIPGW += i18n.T("  ·  шлюз ", "  ·  gateway ") + info.Gateway
			}
		}
		if info.InterfaceName != "" {
			adapterMAC = info.InterfaceName
			if info.MAC != "" {
				adapterMAC += "  ·  " + info.MAC
			}
		}
		if info.Error != "" && info.IP == "" {
			ipText = info.Error
			ipCol = p.Amber
			dotCol = p.Amber
		} else if info.IP != "" {
			ipText = info.IP
			ipCol = p.Text
			dotCol = p.Green
			if info.IPType != "" {
				ipBadge = info.IPType
			}
			locText = info.LocationSummary()
			provText = info.ProviderSummary()
			if info.PTR != "" {
				ptrText = info.PTR
			}
			coordsText = info.CoordsAndTZ()
			if info.Source != "" {
				srcText = info.Source
			}
		}
	}

	copied := time.Now().Before(t.ipCopyUntil)
	if copied {
		gtx.Execute(op.InvalidateCmd{At: t.ipCopyUntil})
	}

	return GlassCard(gtx, p, unit.Dp(16), func(gtx C) D {
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			// Hero Header Row: Live Dot + Large External IP on Left, Action Buttons cleanly flush Right
			layout.Rigid(func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						sz := image.Pt(gtx.Dp(unit.Dp(8)), gtx.Dp(unit.Dp(8)))
						FillRoundedRect(gtx, sz, unit.Dp(4), dotCol, color.NRGBA{})
						return D{Size: sz}
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
					layout.Rigid(func(gtx C) D {
						return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								return SingleLineSans(gtx, th, unit.Sp(10.5), font.Medium, p.TextDim, i18n.T("ВНЕШНИЙ IP-АДРЕС", "PUBLIC IP ADDRESS"))
							}),
							layout.Rigid(layout.Spacer{Height: unit.Dp(1)}.Layout),
							layout.Rigid(func(gtx C) D {
								return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
									layout.Rigid(func(gtx C) D {
										return SingleLineMono(gtx, th, unit.Sp(20), font.Bold, ipCol, ipText)
									}),
									layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
									layout.Rigid(func(gtx C) D {
										if info == nil || info.IP == "" {
											return D{}
										}
										return Badge(gtx, th, ipBadge, p.AccentSoft, p.Accent)
									}),
									layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
									layout.Rigid(func(gtx C) D {
										if srcText == "" {
											return D{}
										}
										return SingleLineMono(gtx, th, unit.Sp(10.5), font.Normal, p.TextDim, srcText)
									}),
									layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
									layout.Rigid(func(gtx C) D {
										if info == nil || info.YandexIP == "" || info.YandexIP == info.IP {
											return D{}
										}
										return Badge(gtx, th, i18n.T("Split-VPN · Яндекс: ", "Split-VPN · Yandex: ")+info.YandexIP, p.AmberSoft, p.Amber)
									}),
								)
							}),
						)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(16)}.Layout),
					layout.Flexed(1, func(gtx C) D { return D{} }),
					layout.Rigid(func(gtx C) D {
						if info == nil || info.IP == "" {
							return D{}
						}
						lbl := i18n.T("Копировать IP", "Copy IP")
						st := BtnSecondary
						if copied {
							lbl = i18n.T("Скопировано", "Copied")
							st = BtnPrimary
						}
						return CompactButton(gtx, th, &t.ipCopyBtn, lbl, st)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
					layout.Rigid(func(gtx C) D {
						lbl := i18n.T("Обновить", "Refresh")
						if loading {
							lbl = i18n.T("Обновление...", "Refreshing...")
						}
						return CompactButton(gtx, th, &t.ipRefreshBtn, lbl, BtnSecondary)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
					layout.Rigid(func(gtx C) D {
						return CompactButton(gtx, th, &t.ipSpeedBtn, i18n.T("Спидтест →", "Speedtest →"), BtnPrimary)
					}),
				)
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(12)}.Layout),
			layout.Rigid(func(gtx C) D { return HDivider(gtx, p.Divider) }),
			layout.Rigid(layout.Spacer{Height: unit.Dp(12)}.Layout),
			// Apple Inspector Grid Row 1 (3 spacious stacked cells — zero truncation!)
			layout.Rigid(func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
					layout.Flexed(1, func(gtx C) D {
						return InspectorField(gtx, th, i18n.T("ЛОКАЦИЯ", "LOCATION"), locText, false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(18)}.Layout),
					layout.Flexed(1, func(gtx C) D {
						return InspectorField(gtx, th, i18n.T("ПРОВАЙДЕР / ASN", "ISP / ASN"), provText, false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(18)}.Layout),
					layout.Flexed(1, func(gtx C) D {
						return InspectorField(gtx, th, i18n.T("ОБРАТНЫЙ DNS (PTR)", "REVERSE DNS (PTR)"), ptrText, true)
					}),
				)
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
			// Apple Inspector Grid Row 2 (3 spacious stacked cells — full coords, local IP, adapter & MAC!)
			layout.Rigid(func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
					layout.Flexed(1, func(gtx C) D {
						return InspectorField(gtx, th, i18n.T("КООРДИНАТЫ И ЧАСОВОЙ ПОЯС", "COORDINATES & TIMEZONE"), coordsText, false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(18)}.Layout),
					layout.Flexed(1, func(gtx C) D {
						return InspectorField(gtx, th, i18n.T("ЛОКАЛЬНЫЙ IP И ШЛЮЗ", "LOCAL IP & GATEWAY"), localIPGW, true)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(18)}.Layout),
					layout.Flexed(1, func(gtx C) D {
						return InspectorField(gtx, th, i18n.T("АДАПТЕР И MAC", "ADAPTER & MAC"), adapterMAC, false)
					}),
				)
			}),
		)
	})
}

func (t *monitorTab) layoutRouterCard(gtx C, a *App) D {
	th := a.theme
	p := th.Palette

	if t.routerRefreshBtn.Clicked(gtx) {
		go t.reloadRouter(a.currentBinding(), a.invalidate)
	}

	t.mu.Lock()
	r := t.routerInfo
	loading := t.routerLoading
	t.mu.Unlock()

	if t.routerAdminBtn.Clicked(gtx) && r != nil && r.AdminURL != "" {
		_ = platform.OpenURL(r.AdminURL)
	}
	if t.routerSSHBtn.Clicked(gtx) && r != nil && r.GatewayIP != "" {
		// Jump straight to SSH tab with router IP pre-filled!
		a.remote.protoIdx = 0
		a.remote.hostEd.SetText(r.GatewayIP)
		a.remote.portEd.SetText("22")
		a.remote.showEditor = true
		a.activeTab = 12 // SSH / VNC / RDP tab
	}

	title := i18n.T("Поиск роутера и шлюза...", "Discovering router & gateway...")
	gwIP := "—"
	macStr := "—"
	pingStr := "—"
	portsStr := "—"
	fwStr := "—"
	srcBadge := ""

	if r != nil {
		if r.Error != "" && r.GatewayIP == "" {
			title = r.Error
		} else {
			title = r.DisplayTitle()
			gwIP = r.GatewayIP
			if r.MAC != "" {
				macStr = r.MAC
				if r.Vendor != "" {
					macStr += " (" + r.Vendor + ")"
				}
			}
			if r.PingMs > 0 {
				pingStr = fmt.Sprintf("%.1f ms", r.PingMs)
			}
			if len(r.OpenPorts) > 0 {
				portsStr = strings.Join(r.OpenPorts, ", ")
			}
			if r.FirmwareHint != "" {
				fwStr = r.FirmwareHint
			} else if r.AdminURL != "" {
				fwStr = r.AdminURL
			}
			srcBadge = r.Source
		}
	}

	return GlassCard(gtx, p, unit.Dp(16), func(gtx C) D {
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			layout.Rigid(func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								return SingleLineSans(gtx, th, unit.Sp(10.5), font.Medium, p.TextDim, i18n.T("РОУТЕР И ШЛЮЗ ПО УМОЛЧАНИЮ", "ROUTER & DEFAULT GATEWAY"))
							}),
							layout.Rigid(layout.Spacer{Height: unit.Dp(2)}.Layout),
							layout.Rigid(func(gtx C) D {
								return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
									layout.Rigid(func(gtx C) D {
										return SingleLineSans(gtx, th, unit.Sp(15), font.Bold, p.Text, title)
									}),
									layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
									layout.Rigid(func(gtx C) D {
										if srcBadge == "" {
											return D{}
										}
										return Badge(gtx, th, srcBadge, p.AccentSoft, p.Accent)
									}),
								)
							}),
						)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(16)}.Layout),
					layout.Flexed(1, func(gtx C) D { return D{} }),
					layout.Rigid(func(gtx C) D {
						if r == nil || r.GatewayIP == "" {
							return D{}
						}
						return CompactButton(gtx, th, &t.routerAdminBtn, i18n.T("Настройки роутера", "Router Settings"), BtnPrimary)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
					layout.Rigid(func(gtx C) D {
						if r == nil || !r.HasSSH {
							return D{}
						}
						return CompactButton(gtx, th, &t.routerSSHBtn, i18n.T("SSH к роутеру", "SSH to Router"), BtnSecondary)
					}),
					layout.Rigid(func(gtx C) D {
						if r == nil || !r.HasSSH {
							return D{}
						}
						return layout.Spacer{Width: unit.Dp(8)}.Layout(gtx)
					}),
					layout.Rigid(func(gtx C) D {
						lbl := i18n.T("Обновить", "Refresh")
						if loading {
							lbl = i18n.T("Поиск...", "Scanning...")
						}
						return CompactButton(gtx, th, &t.routerRefreshBtn, lbl, BtnSecondary)
					}),
				)
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
			layout.Rigid(func(gtx C) D { return HDivider(gtx, p.Divider) }),
			layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
			layout.Rigid(func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
					layout.Flexed(1, func(gtx C) D {
						return InspectorField(gtx, th, i18n.T("IP ШЛЮЗА / ПИНГ", "GATEWAY IP / PING"), gwIP+"  ·  "+pingStr, true)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(18)}.Layout),
					layout.Flexed(1, func(gtx C) D {
						return InspectorField(gtx, th, i18n.T("MAC И ПРОИЗВОДИТЕЛЬ", "MAC & VENDOR"), macStr, true)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(18)}.Layout),
					layout.Flexed(1, func(gtx C) D {
						return InspectorField(gtx, th, i18n.T("ВЕБ-ПАНЕЛЬ / ПОРТЫ", "WEB ADMIN / PORTS"), fwStr+"  ·  "+portsStr, false)
					}),
				)
			}),
		)
	})
}

func (t *monitorTab) layout(gtx C, a *App) D {
	th := a.theme
	p := th.Palette
	t.syncTarget(a.currentBinding(), a.invalidate)
	snap := t.traffic.Snapshot()

	if t.refreshBtn.Clicked(gtx) {
		go t.reloadConnections(a.invalidate)
	}

	t.mu.Lock()
	allConns := append([]netcore.ConnectionEntry(nil), t.conns...)
	t.mu.Unlock()

	query := strings.ToLower(strings.TrimSpace(t.searchEd.Text()))
	var filtered []netcore.ConnectionEntry
	for _, c := range allConns {
		if t.filterIdx == 1 && c.State != "ESTABLISHED" {
			continue
		}
		if t.filterIdx == 2 && c.State != "LISTEN" {
			continue
		}
		if query != "" {
			hay := strings.ToLower(c.ProcessName + " " + c.LocalAddr + " " + c.RemoteAddr + " " + c.Proto)
			if !strings.Contains(hay, query) {
				continue
			}
		}
		filtered = append(filtered, c)
	}

	// Render dashboard sections in a smooth vertical scroll view so nothing EVER gets squished on smaller windows!
	sections := []layout.Widget{
		// Section 0: Current Public IP & Network Identity Card
		func(gtx C) D {
			return t.layoutIPCard(gtx, a)
		},
		// Section 1: Router & Gateway Discovery Card
		func(gtx C) D {
			return t.layoutRouterCard(gtx, a)
		},
		// Section 1: 4 Apple-style KPI Metric Tiles
		func(gtx C) D {
			linkTxt := i18n.T("Линк: авто", "Link: auto")
			if snap.LinkSpeedMbps > 0 {
				linkTxt = i18n.Tf("Линк: %.0f Мбит/с · %.0f пкт/с", "Link: %.0f Mbps · %.0f pps", snap.LinkSpeedMbps, snap.PacketsPerSec)
			}
			utilCol := p.Accent
			if snap.UtilizationPct >= 80 {
				utilCol = p.Red
			} else if snap.UtilizationPct >= 50 {
				utilCol = p.Amber
			}
			return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
				layout.Flexed(1, func(gtx C) D {
					return MetricTile(gtx, th, i18n.T("Приём (Download)", "Download"), netcore.FormatRate(snap.RxBytesPerSec),
						i18n.Tf("Пик: %.2f Mbps", "Peak: %.2f Mbps", snap.PeakRxMbps), p.Accent)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
				layout.Flexed(1, func(gtx C) D {
					return MetricTile(gtx, th, i18n.T("Отдача (Upload)", "Upload"), netcore.FormatRate(snap.TxBytesPerSec),
						i18n.Tf("Пик: %.2f Mbps", "Peak: %.2f Mbps", snap.PeakTxMbps), p.Green)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
				layout.Flexed(1, func(gtx C) D {
					return MetricTile(gtx, th, i18n.T("Загрузка канала", "Link Utilization"), fmt.Sprintf("%.1f%%", snap.UtilizationPct), linkTxt, utilCol)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
				layout.Flexed(1, func(gtx C) D {
					return MetricTile(gtx, th, i18n.T("Всего передано", "Total Traffic"), netcore.FormatBytes(snap.TotalRxBytes+snap.TotalTxBytes),
						i18n.Tf("↓ %s · ↑ %s · Ош: %d", "↓ %s · ↑ %s · Err: %d", netcore.FormatBytes(snap.TotalRxBytes), netcore.FormatBytes(snap.TotalTxBytes), snap.Errors), p.Text)
				}),
			)
		},
		// Section 2: Live Throughput Graph
		func(gtx C) D {
			return GlassCard(gtx, p, unit.Dp(16), func(gtx C) D {
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								title := i18n.T("Скорость сети в реальном времени (Mbps)", "Live Network Throughput (Mbps)")
								if snap.InterfaceName != "" {
									title += " · " + snap.InterfaceName
								}
								return SingleLineSans(gtx, th, unit.Sp(13.5), font.Medium, p.Text, title)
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
									layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
									layout.Rigid(func(gtx C) D {
										return SingleLineSans(gtx, th, unit.Sp(11.5), font.Normal, p.TextMuted, i18n.T("Приём (Rx)", "Download (Rx)"))
									}),
									layout.Rigid(layout.Spacer{Width: unit.Dp(14)}.Layout),
									layout.Rigid(func(gtx C) D {
										sz := image.Pt(gtx.Dp(unit.Dp(8)), gtx.Dp(unit.Dp(8)))
										FillRoundedRect(gtx, sz, unit.Dp(4), p.Green, color.NRGBA{})
										return D{Size: sz}
									}),
									layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
									layout.Rigid(func(gtx C) D {
										return SingleLineSans(gtx, th, unit.Sp(11.5), font.Normal, p.TextMuted, i18n.T("Отдача (Tx)", "Upload (Tx)"))
									}),
								)
							}),
						)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
					layout.Rigid(func(gtx C) D {
						return DrawThroughputChart(gtx, th, snap.RxHistoryMbps, snap.TxHistoryMbps, unit.Dp(155))
					}),
				)
			})
		},
		// Section 3: Active Connections & Listening Ports (guaranteed spacious height)
		func(gtx C) D {
			return GlassCard(gtx, p, unit.Dp(16), func(gtx C) D {
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								return SingleLineSans(gtx, th, unit.Sp(13.5), font.Medium, p.Text, i18n.Tf("Активные соединения (%d)", "Active Connections (%d)", len(filtered)))
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
							layout.Rigid(func(gtx C) D {
								d, _ := SmallSegmentedControl(gtx, th, []string{
									i18n.T("Все", "All"),
									i18n.T("Активные", "Established"),
									i18n.T("Порты (Listen)", "Listening"),
								}, t.filterClicks[:], &t.filterIdx)
								return d
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
							layout.Flexed(1, func(gtx C) D {
								return TextInput(gtx, th, &t.searchEd, i18n.T("Фильтр по процессу, IP или порту...", "Filter by process, IP or port..."), false)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
							layout.Rigid(func(gtx C) D {
								return CompactButton(gtx, th, &t.refreshBtn, i18n.T("Обновить", "Refresh"), BtnSecondary)
							}),
						)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
					// Table Header
					layout.Rigid(func(gtx C) D {
						return layout.Inset{Left: unit.Dp(6), Right: unit.Dp(6), Bottom: unit.Dp(5)}.Layout(gtx, func(gtx C) D {
							return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
								layout.Rigid(func(gtx C) D {
									return ClippedFixed(gtx, 54, func(gtx C) D {
										return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, i18n.T("Прот.", "Proto"))
									})
								}),
								layout.Rigid(func(gtx C) D {
									return ClippedFixed(gtx, 165, func(gtx C) D {
										return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, i18n.T("Локальный адрес", "Local Address"))
									})
								}),
								layout.Rigid(func(gtx C) D {
									return ClippedFixed(gtx, 165, func(gtx C) D {
										return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, i18n.T("Удалённый адрес", "Remote Address"))
									})
								}),
								layout.Rigid(func(gtx C) D {
									return ClippedFixed(gtx, 112, func(gtx C) D {
										return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, i18n.T("Статус", "State"))
									})
								}),
								layout.Rigid(func(gtx C) D {
									return ClippedFixed(gtx, 64, func(gtx C) D { return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, "PID") })
								}),
								layout.Flexed(1, func(gtx C) D {
									return ClippedFlex(gtx, func(gtx C) D {
										return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, i18n.T("Процесс", "Process"))
									})
								}),
							)
						})
					}),
					layout.Rigid(func(gtx C) D { return HDivider(gtx, p.Divider) }),
					layout.Rigid(layout.Spacer{Height: unit.Dp(4)}.Layout),
					layout.Rigid(func(gtx C) D {
						listH := gtx.Dp(unit.Dp(260))
						lgtx := gtx
						lgtx.Constraints.Min.Y = listH
						lgtx.Constraints.Max.Y = listH
						if len(filtered) == 0 {
							return layout.Center.Layout(lgtx, func(gtx C) D {
								return SingleLineSans(gtx, th, unit.Sp(12.5), font.Normal, p.TextDim, i18n.T("Нет соединений по заданному фильтру", "No connections matching filter"))
							})
						}
						return material.List(th.Mat, &t.connList).Layout(lgtx, len(filtered), func(gtx C, i int) D {
							c := filtered[i]
							stCol := p.TextMuted
							if c.State == "ESTABLISHED" {
								stCol = p.Green
							} else if c.State == "LISTEN" {
								stCol = p.Accent
							}
							macro := op.Record(gtx.Ops)
							d := layout.Inset{Left: unit.Dp(6), Right: unit.Dp(6), Top: unit.Dp(5), Bottom: unit.Dp(5)}.Layout(gtx, func(gtx C) D {
								return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
									layout.Rigid(func(gtx C) D {
										return ClippedFixed(gtx, 54, func(gtx C) D { return SingleLineMono(gtx, th, unit.Sp(11.5), font.Bold, p.TextMuted, c.Proto) })
									}),
									layout.Rigid(func(gtx C) D {
										return ClippedFixed(gtx, 165, func(gtx C) D { return SingleLineMono(gtx, th, unit.Sp(11.5), font.Normal, p.Text, c.LocalAddr) })
									}),
									layout.Rigid(func(gtx C) D {
										return ClippedFixed(gtx, 165, func(gtx C) D { return SingleLineMono(gtx, th, unit.Sp(11.5), font.Normal, p.TextMuted, c.RemoteAddr) })
									}),
									layout.Rigid(func(gtx C) D {
										return ClippedFixed(gtx, 112, func(gtx C) D { return SingleLineMono(gtx, th, unit.Sp(11), font.Medium, stCol, c.State) })
									}),
									layout.Rigid(func(gtx C) D {
										return ClippedFixed(gtx, 64, func(gtx C) D {
											return SingleLineMono(gtx, th, unit.Sp(11.5), font.Normal, p.TextDim, fmt.Sprintf("%d", c.PID))
										})
									}),
									layout.Flexed(1, func(gtx C) D {
										return ClippedFlex(gtx, func(gtx C) D { return SingleLineSans(gtx, th, unit.Sp(11.5), font.Medium, p.Text, c.ProcessName) })
									}),
								)
							})
							call := macro.Stop()
							if i%2 == 1 {
								FillRoundedRect(gtx, d.Size, unit.Dp(6), p.RowAltBg, color.NRGBA{})
							}
							call.Add(gtx.Ops)
							return d
						})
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
