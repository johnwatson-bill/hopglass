package ui

import (
	"context"
	"fmt"
	"image/color"
	"sync"

	"gioui.org/font"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/unit"
	"gioui.org/widget"
	"gioui.org/widget/material"

	"hopglass/internal/i18n"
	"hopglass/internal/netcore"
)

type lanTab struct {
	mu sync.Mutex

	subIdx    int // 0 IP Scanner, 1 ARP Table, 2 Wake-on-LAN
	subClicks [3]widget.Clickable

	// IP Scanner
	cidrEd     widget.Editor
	scanBtn    widget.Clickable
	scanning   bool
	scanCancel context.CancelFunc
	scanned    int
	total      int
	scanErr    string
	hosts      []netcore.LANHost
	wolRowBtns []widget.Clickable
	scanList   widget.List

	// ARP Table
	arpRefreshBtn widget.Clickable
	arpEntries    []netcore.ARPEntry
	arpLoaded     bool
	arpList       widget.List

	// Wake-on-LAN
	wolMACEd   widget.Editor
	wolBcastEd widget.Editor
	wolSendBtn widget.Clickable
	wolErr     string
	wolSentMAC string
}

func newLANTab(defaultCIDR string) *lanTab {
	t := &lanTab{}
	t.cidrEd.SingleLine = true
	t.cidrEd.Submit = true
	t.cidrEd.SetText(defaultCIDR)

	t.wolMACEd.SingleLine = true
	t.wolMACEd.SetText("")
	t.wolBcastEd.SingleLine = true
	t.wolBcastEd.SetText("255.255.255.255")

	t.scanList.Axis = layout.Vertical
	t.arpList.Axis = layout.Vertical
	return t
}

func (t *lanTab) startScan(a *App) {
	ctx, cancel := context.WithCancel(context.Background())
	t.mu.Lock()
	if t.scanCancel != nil {
		t.scanCancel()
	}
	t.scanCancel = cancel
	t.scanning = true
	t.scanErr = ""
	t.scanned = 0
	t.total = 0
	t.hosts = nil
	t.mu.Unlock()
	a.invalidate()

	cidr := t.cidrEd.Text()
	bind := a.currentBinding()
	go func() {
		found, err := netcore.ScanSubnet(ctx, cidr, bind, func(list []netcore.LANHost, sc, tot int) {
			t.mu.Lock()
			t.hosts = list
			t.scanned = sc
			t.total = tot
			t.mu.Unlock()
			a.invalidate()
		})
		t.mu.Lock()
		t.scanning = false
		if err != nil {
			t.scanErr = err.Error()
		} else {
			t.hosts = found
		}
		t.mu.Unlock()
		a.invalidate()
	}()
}

func (t *lanTab) stopScan() {
	t.mu.Lock()
	if t.scanCancel != nil {
		t.scanCancel()
		t.scanCancel = nil
	}
	t.scanning = false
	t.mu.Unlock()
}

func (t *lanTab) reloadARP(a *App) {
	go func() {
		list, err := netcore.ListARPTable()
		t.mu.Lock()
		t.arpLoaded = true
		if err == nil {
			t.arpEntries = list
		}
		t.mu.Unlock()
		a.invalidate()
	}()
}

func (t *lanTab) layout(gtx C, a *App) D {
	th := a.theme

	for {
		ev, ok := t.cidrEd.Update(gtx)
		if !ok {
			break
		}
		if _, sub := ev.(widget.SubmitEvent); sub {
			t.startScan(a)
		}
	}

	t.mu.Lock()
	scanning := t.scanning
	scanned, total := t.scanned, t.total
	scanErr := t.scanErr
	hosts := append([]netcore.LANHost(nil), t.hosts...)
	arpEntries := append([]netcore.ARPEntry(nil), t.arpEntries...)
	arpLoaded := t.arpLoaded
	wolErr := t.wolErr
	wolSentMAC := t.wolSentMAC
	t.mu.Unlock()

	if t.subIdx == 1 && !arpLoaded {
		t.reloadARP(a)
	}
	if t.scanBtn.Clicked(gtx) {
		if scanning {
			t.stopScan()
		} else {
			t.startScan(a)
		}
	}
	if t.arpRefreshBtn.Clicked(gtx) {
		t.reloadARP(a)
	}
	if t.wolSendBtn.Clicked(gtx) {
		mac := t.wolMACEd.Text()
		bcast := t.wolBcastEd.Text()
		if err := netcore.SendWakeOnLAN(mac, bcast, a.currentBinding()); err != nil {
			t.mu.Lock()
			t.wolErr = err.Error()
			t.wolSentMAC = ""
			t.mu.Unlock()
		} else {
			t.mu.Lock()
			t.wolErr = ""
			t.wolSentMAC = mac
			t.mu.Unlock()
		}
	}

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		layout.Rigid(func(gtx C) D {
			d, _ := SmallSegmentedControl(gtx, th, []string{
				i18n.Tf("IP-сканер подсети (%d)", "IP Scanner (%d)", len(hosts)),
				i18n.Tf("ARP-таблица (%d)", "ARP Table (%d)", len(arpEntries)),
				"Wake-on-LAN (WoL)",
			}, t.subClicks[:], &t.subIdx)
			return d
		}),
		layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
		layout.Flexed(1, func(gtx C) D {
			switch t.subIdx {
			case 0:
				return t.layoutScanner(gtx, a, scanning, scanned, total, scanErr, hosts)
			case 1:
				return t.layoutARP(gtx, a, arpEntries)
			default:
				return t.layoutWOL(gtx, th, wolErr, wolSentMAC)
			}
		}),
	)
}

func (t *lanTab) layoutScanner(gtx C, a *App, scanning bool, scanned, total int, scanErr string, hosts []netcore.LANHost) D {
	th := a.theme
	p := th.Palette
	if len(t.wolRowBtns) < len(hosts) {
		t.wolRowBtns = make([]widget.Clickable, len(hosts)+8)
	}

	return GlassCard(gtx, p, unit.Dp(14), func(gtx C) D {
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			layout.Rigid(func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Flexed(1, func(gtx C) D {
						return TextInput(gtx, th, &t.cidrEd, i18n.T("Подсеть CIDR (например: 192.168.1.0/24)", "Subnet CIDR (e.g. 192.168.1.0/24)"), true)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
					layout.Rigid(func(gtx C) D {
						if scanning {
							return PillButton(gtx, th, &t.scanBtn, "Stop", BtnDanger)
						}
						return PillButton(gtx, th, &t.scanBtn, i18n.T("Сканировать LAN", "Scan LAN"), BtnPrimary)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
					layout.Rigid(func(gtx C) D {
						if total > 0 {
							return Badge(gtx, th, i18n.Tf("%d/%d · найдено %d", "%d/%d · found %d", scanned, total, len(hosts)), p.AccentSoft, p.Accent)
						}
						return D{}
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
			layout.Rigid(func(gtx C) D {
				return layout.Inset{Left: unit.Dp(6), Right: unit.Dp(6), Bottom: unit.Dp(5)}.Layout(gtx, func(gtx C) D {
					return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
						layout.Rigid(func(gtx C) D {
							return ClippedFixed(gtx, 128, func(gtx C) D { return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, "IP Address") })
						}),
						layout.Flexed(1, func(gtx C) D {
							return ClippedFlex(gtx, func(gtx C) D { return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, "Hostname") })
						}),
						layout.Rigid(func(gtx C) D {
							return ClippedFixed(gtx, 138, func(gtx C) D { return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, "MAC Address") })
						}),
						layout.Rigid(func(gtx C) D {
							return ClippedFixed(gtx, 115, func(gtx C) D { return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, "Vendor") })
						}),
						layout.Rigid(func(gtx C) D {
							return ClippedFixed(gtx, 72, func(gtx C) D { return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, "RTT") })
						}),
						layout.Rigid(func(gtx C) D {
							return ClippedFixed(gtx, 82, func(gtx C) D {
								return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, i18n.T("Метод", "Method"))
							})
						}),
						layout.Rigid(func(gtx C) D {
							return ClippedFixed(gtx, 62, func(gtx C) D { return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, "WoL") })
						}),
					)
				})
			}),
			layout.Rigid(func(gtx C) D { return HDivider(gtx, p.Divider) }),
			layout.Rigid(layout.Spacer{Height: unit.Dp(4)}.Layout),
			layout.Flexed(1, func(gtx C) D {
				if len(hosts) == 0 {
					return layout.Center.Layout(gtx, func(gtx C) D {
						return Label(gtx, th, unit.Sp(12.5), font.Normal, p.TextDim, i18n.T("Нажмите «Сканировать LAN» для обнаружения устройств в локальной сети (ICMP + ARP)", "Click Scan LAN to discover devices on your local network (ICMP + ARP)"))
					})
				}
				return material.List(th.Mat, &t.scanList).Layout(gtx, len(hosts), func(gtx C, i int) D {
					h := hosts[i]
					if t.wolRowBtns[i].Clicked(gtx) && h.MAC != "" {
						t.wolMACEd.SetText(h.MAC)
						t.subIdx = 2
					}
					macro := op.Record(gtx.Ops)
					d := layout.Inset{Left: unit.Dp(6), Right: unit.Dp(6), Top: unit.Dp(5), Bottom: unit.Dp(5)}.Layout(gtx, func(gtx C) D {
						rtt := "—"
						if h.RTTMs > 0 {
							rtt = fmt.Sprintf("%.1f ms", h.RTTMs)
						}
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								return ClippedFixed(gtx, 128, func(gtx C) D { return SingleLineMono(gtx, th, unit.Sp(12), font.Bold, p.Accent, h.IP) })
							}),
							layout.Flexed(1, func(gtx C) D {
								return ClippedFlex(gtx, func(gtx C) D {
									return SingleLineMono(gtx, th, unit.Sp(11.5), font.Normal, p.Text, fallbackDash(h.Hostname))
								})
							}),
							layout.Rigid(func(gtx C) D {
								return ClippedFixed(gtx, 138, func(gtx C) D {
									return SingleLineMono(gtx, th, unit.Sp(11.5), font.Normal, p.TextMuted, fallbackDash(h.MAC))
								})
							}),
							layout.Rigid(func(gtx C) D {
								return ClippedFixed(gtx, 115, func(gtx C) D { return SingleLineSans(gtx, th, unit.Sp(11.5), font.Normal, p.TextMuted, h.Vendor) })
							}),
							layout.Rigid(func(gtx C) D {
								return ClippedFixed(gtx, 72, func(gtx C) D { return SingleLineMono(gtx, th, unit.Sp(11.5), font.Normal, p.Green, rtt) })
							}),
							layout.Rigid(func(gtx C) D {
								return ClippedFixed(gtx, 82, func(gtx C) D { return SingleLineMono(gtx, th, unit.Sp(11), font.Normal, p.TextDim, h.Method) })
							}),
							layout.Rigid(func(gtx C) D {
								if h.MAC == "" {
									return ClippedFixed(gtx, 62, func(gtx C) D { return D{} })
								}
								return ClippedFixed(gtx, 62, func(gtx C) D { return CompactButton(gtx, th, &t.wolRowBtns[i], "WoL", BtnSecondary) })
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

func (t *lanTab) layoutARP(gtx C, a *App, entries []netcore.ARPEntry) D {
	th := a.theme
	p := th.Palette
	return GlassCard(gtx, p, unit.Dp(14), func(gtx C) D {
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			layout.Rigid(func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return SingleLineSans(gtx, th, unit.Sp(13), font.Medium, p.Text, i18n.T("Таблица соседей ARP (IPv4)", "ARP Neighbor Table (IPv4)"))
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
					layout.Flexed(1, func(gtx C) D { return D{} }),
					layout.Rigid(func(gtx C) D {
						return CompactButton(gtx, th, &t.arpRefreshBtn, i18n.T("Обновить ARP", "Refresh ARP"), BtnSecondary)
					}),
				)
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
			layout.Rigid(func(gtx C) D {
				return layout.Inset{Left: unit.Dp(6), Right: unit.Dp(6), Bottom: unit.Dp(5)}.Layout(gtx, func(gtx C) D {
					return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
						layout.Rigid(func(gtx C) D {
							return ClippedFixed(gtx, 140, func(gtx C) D { return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, "IP Address") })
						}),
						layout.Rigid(func(gtx C) D {
							return ClippedFixed(gtx, 150, func(gtx C) D { return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, "MAC Address") })
						}),
						layout.Rigid(func(gtx C) D {
							return ClippedFixed(gtx, 130, func(gtx C) D { return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, "Vendor") })
						}),
						layout.Rigid(func(gtx C) D {
							return ClippedFixed(gtx, 90, func(gtx C) D {
								return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, i18n.T("Тип", "Type"))
							})
						}),
						layout.Flexed(1, func(gtx C) D {
							return ClippedFlex(gtx, func(gtx C) D {
								return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, i18n.T("Интерфейс", "Interface"))
							})
						}),
					)
				})
			}),
			layout.Rigid(func(gtx C) D { return HDivider(gtx, p.Divider) }),
			layout.Rigid(layout.Spacer{Height: unit.Dp(4)}.Layout),
			layout.Flexed(1, func(gtx C) D {
				return material.List(th.Mat, &t.arpList).Layout(gtx, len(entries), func(gtx C, i int) D {
					e := entries[i]
					macro := op.Record(gtx.Ops)
					d := layout.Inset{Left: unit.Dp(6), Right: unit.Dp(6), Top: unit.Dp(4), Bottom: unit.Dp(4)}.Layout(gtx, func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								return ClippedFixed(gtx, 140, func(gtx C) D { return SingleLineMono(gtx, th, unit.Sp(12), font.Normal, p.Text, e.IP) })
							}),
							layout.Rigid(func(gtx C) D {
								return ClippedFixed(gtx, 150, func(gtx C) D { return SingleLineMono(gtx, th, unit.Sp(11.5), font.Normal, p.Accent, e.MAC) })
							}),
							layout.Rigid(func(gtx C) D {
								return ClippedFixed(gtx, 130, func(gtx C) D { return SingleLineSans(gtx, th, unit.Sp(11.5), font.Normal, p.TextMuted, e.Vendor) })
							}),
							layout.Rigid(func(gtx C) D {
								return ClippedFixed(gtx, 90, func(gtx C) D { return SingleLineMono(gtx, th, unit.Sp(11), font.Normal, p.TextDim, e.Type) })
							}),
							layout.Flexed(1, func(gtx C) D {
								return ClippedFlex(gtx, func(gtx C) D { return SingleLineSans(gtx, th, unit.Sp(11.5), font.Normal, p.TextMuted, e.Interface) })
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

func (t *lanTab) layoutWOL(gtx C, th *Theme, wolErr, wolSentMAC string) D {
	p := th.Palette
	return GlassCard(gtx, p, unit.Dp(18), func(gtx C) D {
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			layout.Rigid(func(gtx C) D {
				return SingleLineSans(gtx, th, unit.Sp(15), font.Bold, p.Text, i18n.T("Wake-on-LAN (Удалённое включение ПК)", "Wake-on-LAN (Remote Power On)"))
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(6)}.Layout),
			layout.Rigid(func(gtx C) D {
				return Label(gtx, th, unit.Sp(12), font.Normal, p.TextMuted,
					i18n.T(
						"Отправляет стандартный Magic Packet (UDP порт 9) через выбранный сетевой интерфейс для пробуждения устройства по MAC-адресу.",
						"Sends a standard Magic Packet (UDP port 9) over the selected network interface to wake a device by MAC address.",
					))
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(14)}.Layout),
			layout.Rigid(func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Flexed(1, func(gtx C) D {
						return TextInput(gtx, th, &t.wolMACEd, i18n.T("MAC-адрес (например: AA:BB:CC:DD:EE:FF)", "MAC address (e.g. AA:BB:CC:DD:EE:FF)"), true)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
					layout.Rigid(func(gtx C) D {
						gtx.Constraints.Min.X = gtx.Dp(unit.Dp(170))
						gtx.Constraints.Max.X = gtx.Dp(unit.Dp(170))
						return TextInput(gtx, th, &t.wolBcastEd, "255.255.255.255", true)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
					layout.Rigid(func(gtx C) D {
						return PillButton(gtx, th, &t.wolSendBtn, i18n.T("Разбудить (Magic Packet)", "Wake (Magic Packet)"), BtnPrimary)
					}),
				)
			}),
			layout.Rigid(func(gtx C) D {
				if wolErr == "" && wolSentMAC == "" {
					return D{}
				}
				col := p.Green
				status := i18n.Tf("Magic Packet отправлен на %s", "Magic Packet sent to %s", wolSentMAC)
				if wolErr != "" {
					col = p.Red
					status = i18n.T("Ошибка: ", "Error: ") + wolErr
				}
				return layout.Inset{Top: unit.Dp(12)}.Layout(gtx, func(gtx C) D {
					return Label(gtx, th, unit.Sp(12.5), font.Medium, col, status)
				})
			}),
		)
	})
}
