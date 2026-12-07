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

var (
	dnsRecordTypes = []string{"A", "AAAA", "MX", "TXT", "NS", "CNAME"}
	dnsServers     = []string{"System", "1.1.1.1", "8.8.8.8", "Custom"}
)

type dnsNetTab struct {
	mu sync.Mutex

	// Top sub-page selector: 0 DNS Lookup, 1 WHOIS, 2 Subnet CIDR, 3 Interfaces, 4 Routing Table
	pageIdx    int
	pageClicks [5]widget.Clickable

	// DNS Lookup
	domainEd    widget.Editor
	customDNSEd widget.Editor
	recIdx      int
	recClicks   [6]widget.Clickable
	srvIdx      int
	srvClicks   [4]widget.Clickable
	lookupBtn   widget.Clickable
	dnsLoading  bool
	dnsResult   *netcore.DNSResult
	dnsList     widget.List

	// WHOIS
	whoisEd      widget.Editor
	whoisBtn     widget.Clickable
	whoisCopyBtn widget.Clickable
	whoisCopied  bool
	whoisLoading bool
	whoisServer  string
	whoisText    string
	whoisErr     string
	whoisList    widget.List

	// Subnet Calculator
	cidrEd   widget.Editor
	cidrBtn  widget.Clickable
	cidrRes  netcore.SubnetInfo
	cidrLang string

	// Interfaces & Routing
	routeFamIdx int // 0 All, 1 IPv4, 2 IPv6
	routeClicks [3]widget.Clickable
	refreshBtn  widget.Clickable
	allIfaces   []netcore.InterfaceInfo
	routes      []netcore.RouteEntry
	netLoaded   bool
	netErr      string
	netList     widget.List
}

func newDNSNetTab() *dnsNetTab {
	t := &dnsNetTab{}
	t.domainEd.SingleLine = true
	t.domainEd.Submit = true
	t.domainEd.SetText("cloudflare.com")

	t.customDNSEd.SingleLine = true
	t.customDNSEd.SetText("9.9.9.9")

	t.whoisEd.SingleLine = true
	t.whoisEd.Submit = true
	t.whoisEd.SetText("cloudflare.com")

	t.cidrEd.SingleLine = true
	t.cidrEd.Submit = true
	t.cidrEd.SetText("192.168.1.42/24")
	t.cidrRes = netcore.CalculateSubnet("192.168.1.42/24")
	t.cidrLang = i18n.Current()

	t.dnsList.Axis = layout.Vertical
	t.whoisList.Axis = layout.Vertical
	t.netList.Axis = layout.Vertical
	return t
}

func (t *dnsNetTab) reloadNetInfoAsync(onDone func()) {
	go func() {
		ifaces, err1 := netcore.ListInterfaces()
		routes, err2 := netcore.ListRoutes()
		t.mu.Lock()
		t.allIfaces = ifaces
		t.routes = routes
		t.netLoaded = true
		if err1 != nil {
			t.netErr = err1.Error()
		} else if err2 != nil {
			t.netErr = err2.Error()
		} else {
			t.netErr = ""
		}
		t.mu.Unlock()
		if onDone != nil {
			onDone()
		}
	}()
}

func (t *dnsNetTab) runDNS(a *App) {
	t.mu.Lock()
	t.dnsLoading = true
	t.mu.Unlock()
	a.invalidate()

	domain := t.domainEd.Text()
	recType := dnsRecordTypes[t.recIdx]
	server := dnsServers[t.srvIdx]
	if server == "Custom" {
		server = strings.TrimSpace(t.customDNSEd.Text())
	}
	bind := a.currentBinding()

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		res := netcore.LookupDNS(ctx, domain, recType, server, bind)
		t.mu.Lock()
		t.dnsLoading = false
		t.dnsResult = &res
		t.mu.Unlock()
		a.invalidate()
	}()
}

func (t *dnsNetTab) runWHOIS(a *App) {
	t.mu.Lock()
	t.whoisLoading = true
	t.whoisErr = ""
	t.mu.Unlock()
	a.invalidate()

	q := t.whoisEd.Text()
	bind := a.currentBinding()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		txt, srv, err := netcore.LookupWHOIS(ctx, q, bind)
		t.mu.Lock()
		t.whoisLoading = false
		t.whoisServer = srv
		if err != nil {
			t.whoisErr = err.Error()
			t.whoisText = ""
		} else {
			t.whoisText = txt
		}
		t.mu.Unlock()
		a.invalidate()
	}()
}

func (t *dnsNetTab) layout(gtx C, a *App) D {
	th := a.theme

	t.mu.Lock()
	netLoaded := t.netLoaded
	t.mu.Unlock()
	if (t.pageIdx == 3 || t.pageIdx == 4) && !netLoaded {
		t.reloadNetInfoAsync(a.invalidate)
	}

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		layout.Rigid(func(gtx C) D {
			d, _ := SmallSegmentedControl(gtx, th, []string{
				"DNS Lookup",
				"WHOIS",
				i18n.T("Калькулятор подсетей", "Subnet Calculator"),
				i18n.T("Интерфейсы", "Interfaces"),
				i18n.T("Таблица маршрутов", "Routing Table"),
			}, t.pageClicks[:], &t.pageIdx)
			return d
		}),
		layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
		layout.Flexed(1, func(gtx C) D {
			switch t.pageIdx {
			case 0:
				return t.layoutDNSPage(gtx, a)
			case 1:
				return t.layoutWHOISPage(gtx, a)
			case 2:
				return t.layoutSubnetPage(gtx, th)
			case 3:
				return t.layoutInterfacesPage(gtx, a)
			default:
				return t.layoutRoutesPage(gtx, a)
			}
		}),
	)
}

func (t *dnsNetTab) layoutDNSPage(gtx C, a *App) D {
	th := a.theme
	p := th.Palette

	for {
		ev, ok := t.domainEd.Update(gtx)
		if !ok {
			break
		}
		if _, sub := ev.(widget.SubmitEvent); sub {
			t.runDNS(a)
		}
	}

	t.mu.Lock()
	loading := t.dnsLoading
	res := t.dnsResult
	t.mu.Unlock()

	if t.lookupBtn.Clicked(gtx) && !loading {
		t.runDNS(a)
	}

	return GlassCard(gtx, p, unit.Dp(14), func(gtx C) D {
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			// Row 1: Domain + Lookup
			layout.Rigid(func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Flexed(1, func(gtx C) D {
						return TextInput(gtx, th, &t.domainEd, i18n.T("Домен (например: cloudflare.com, google.com)", "Domain (e.g. cloudflare.com, google.com)"), true)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
					layout.Rigid(func(gtx C) D {
						lbl := i18n.T("Выполнить DNS-запрос", "Lookup DNS")
						if loading {
							lbl = i18n.T("Запрос...", "Querying...")
						}
						return PillButton(gtx, th, &t.lookupBtn, lbl, BtnPrimary)
					}),
				)
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
			// Row 2: Record type & DNS server (cleanly separated from Row 1 so zero overflow!)
			layout.Rigid(func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return SingleLineSans(gtx, th, unit.Sp(11.5), font.Normal, p.TextMuted, i18n.T("Тип:", "Type:"))
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx C) D {
						d, _ := SmallSegmentedControl(gtx, th, dnsRecordTypes, t.recClicks[:], &t.recIdx)
						return d
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(14)}.Layout),
					layout.Rigid(func(gtx C) D {
						return SingleLineSans(gtx, th, unit.Sp(11.5), font.Normal, p.TextMuted, i18n.T("DNS-сервер:", "DNS Server:"))
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx C) D {
						d, _ := SmallSegmentedControl(gtx, th, dnsServers, t.srvClicks[:], &t.srvIdx)
						return d
					}),
					layout.Rigid(func(gtx C) D {
						if t.srvIdx != 3 {
							return D{}
						}
						return layout.Inset{Left: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
							gtx.Constraints.Min.X = gtx.Dp(unit.Dp(120))
							gtx.Constraints.Max.X = gtx.Dp(unit.Dp(120))
							return TextInput(gtx, th, &t.customDNSEd, "9.9.9.9", true)
						})
					}),
				)
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(12)}.Layout),
			layout.Rigid(func(gtx C) D {
				if res == nil {
					return D{}
				}
				if res.Error != "" {
					return Badge(gtx, th, res.Error, p.RedSoft, p.Red)
				}
				return Badge(gtx, th, i18n.Tf("%s · %s · %.1f ms · записей: %d", "%s · %s · %.1f ms · records: %d", res.Server, res.Rcode, res.LatencyMs, len(res.Records)), p.GreenSoft, p.Green)
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
			layout.Flexed(1, func(gtx C) D {
				if res == nil {
					return layout.Center.Layout(gtx, func(gtx C) D {
						return Label(gtx, th, unit.Sp(12.5), font.Normal, p.TextDim, i18n.T("Выберите тип записи, DNS-сервер и нажмите «Выполнить DNS-запрос»", "Select a record type and DNS server, then click Lookup DNS"))
					})
				}
				if len(res.Records) == 0 && res.Error == "" {
					return layout.Center.Layout(gtx, func(gtx C) D {
						return Label(gtx, th, unit.Sp(12.5), font.Normal, p.TextMuted, i18n.T("Записи не найдены", "No records found"))
					})
				}
				return material.List(th.Mat, &t.dnsList).Layout(gtx, len(res.Records), func(gtx C, i int) D {
					rec := res.Records[i]
					macro := op.Record(gtx.Ops)
					d := layout.Inset{Left: unit.Dp(8), Right: unit.Dp(8), Top: unit.Dp(6), Bottom: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								return ClippedFixed(gtx, 190, func(gtx C) D { return SingleLineMono(gtx, th, unit.Sp(11.5), font.Normal, p.TextMuted, rec.Name) })
							}),
							layout.Rigid(func(gtx C) D {
								return ClippedFixed(gtx, 64, func(gtx C) D { return Badge(gtx, th, rec.Type, p.AccentSoft, p.Accent) })
							}),
							layout.Rigid(func(gtx C) D {
								return ClippedFixed(gtx, 84, func(gtx C) D {
									return SingleLineMono(gtx, th, unit.Sp(11.5), font.Normal, p.TextDim, fmt.Sprintf("TTL %ds", rec.TTL))
								})
							}),
							layout.Flexed(1, func(gtx C) D {
								return ClippedFlex(gtx, func(gtx C) D { return MonoLabel(gtx, th, unit.Sp(12), font.Medium, p.Text, rec.Value) })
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

func (t *dnsNetTab) layoutWHOISPage(gtx C, a *App) D {
	th := a.theme
	p := th.Palette

	for {
		ev, ok := t.whoisEd.Update(gtx)
		if !ok {
			break
		}
		if _, sub := ev.(widget.SubmitEvent); sub {
			t.runWHOIS(a)
		}
	}

	t.mu.Lock()
	loading := t.whoisLoading
	srv := t.whoisServer
	txt := t.whoisText
	errMsg := t.whoisErr
	t.mu.Unlock()

	if t.whoisBtn.Clicked(gtx) && !loading {
		t.whoisCopied = false
		t.runWHOIS(a)
	}
	if t.whoisCopyBtn.Clicked(gtx) && txt != "" {
		if err := platform.CopyToClipboard(txt); err == nil {
			t.whoisCopied = true
		}
	}

	return GlassCard(gtx, p, unit.Dp(14), func(gtx C) D {
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			layout.Rigid(func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Flexed(1, func(gtx C) D {
						return TextInput(gtx, th, &t.whoisEd, i18n.T("Домен (любая зона: .pro, .рф, .com, .ai), IP или ASN (AS13335)", "Domain (any TLD: .pro, .com, .ai), IP, or ASN (AS13335)"), true)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
					layout.Rigid(func(gtx C) D {
						lbl := i18n.T("WHOIS-запрос", "WHOIS Lookup")
						if loading {
							lbl = i18n.T("Запрос...", "Querying...")
						}
						return PillButton(gtx, th, &t.whoisBtn, lbl, BtnPrimary)
					}),
					layout.Rigid(func(gtx C) D {
						if txt == "" {
							return D{}
						}
						return layout.Inset{Left: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
							lbl := i18n.T("Копировать", "Copy")
							if t.whoisCopied {
								lbl = i18n.T("Скопировано!", "Copied!")
							}
							return PillButton(gtx, th, &t.whoisCopyBtn, lbl, BtnSecondary)
						})
					}),
				)
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
			layout.Rigid(func(gtx C) D {
				if errMsg != "" {
					return Badge(gtx, th, errMsg, p.RedSoft, p.Red)
				}
				if srv != "" {
					return Badge(gtx, th, i18n.T("Сервер: ", "Server: ")+srv, p.AccentSoft, p.Accent)
				}
				return D{}
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
			layout.Flexed(1, func(gtx C) D {
				return GlassCardColored(gtx, p.InputBg, p.Border, color.NRGBA{}, unit.Dp(10), unit.Dp(10), func(gtx C) D {
					if txt == "" {
						return layout.Center.Layout(gtx, func(gtx C) D {
							return Label(gtx, th, unit.Sp(12.5), font.Normal, p.TextDim, i18n.T("Введите домен или IP для просмотра регистрационных данных WHOIS", "Enter a domain, IP, or ASN to view WHOIS registration data"))
						})
					}
					lines := strings.Split(txt, "\n")
					return material.List(th.Mat, &t.whoisList).Layout(gtx, len(lines), func(gtx C, i int) D {
						return MonoLabel(gtx, th, unit.Sp(11.5), font.Normal, p.Text, lines[i])
					})
				})
			}),
		)
	})
}

func (t *dnsNetTab) layoutSubnetPage(gtx C, th *Theme) D {
	p := th.Palette

	for {
		ev, ok := t.cidrEd.Update(gtx)
		if !ok {
			break
		}
		if _, sub := ev.(widget.SubmitEvent); sub {
			t.cidrRes = netcore.CalculateSubnet(t.cidrEd.Text())
		}
	}
	if t.cidrBtn.Clicked(gtx) {
		t.cidrRes = netcore.CalculateSubnet(t.cidrEd.Text())
	}

	if curLang := i18n.Current(); t.cidrLang != curLang {
		t.cidrRes = netcore.CalculateSubnet(t.cidrEd.Text())
		t.cidrLang = curLang
	}
	r := t.cidrRes
	kv := func(label, val string) layout.FlexChild {
		return layout.Rigid(func(gtx C) D {
			return layout.Inset{Bottom: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return ClippedFixed(gtx, 200, func(gtx C) D { return SingleLineSans(gtx, th, unit.Sp(12.5), font.Normal, p.TextMuted, label) })
					}),
					layout.Flexed(1, func(gtx C) D { return MonoLabel(gtx, th, unit.Sp(13), font.Bold, p.Text, val) }),
				)
			})
		})
	}

	return GlassCard(gtx, p, unit.Dp(16), func(gtx C) D {
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			layout.Rigid(func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Flexed(1, func(gtx C) D {
						return TextInput(gtx, th, &t.cidrEd, i18n.T("IP / CIDR (например: 192.168.1.42/24 или 10.0.0.1/22)", "IP / CIDR (e.g. 192.168.1.42/24 or 10.0.0.1/22)"), true)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
					layout.Rigid(func(gtx C) D {
						return PillButton(gtx, th, &t.cidrBtn, i18n.T("Рассчитать", "Calculate"), BtnPrimary)
					}),
				)
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(16)}.Layout),
			layout.Rigid(func(gtx C) D {
				if r.Error != "" {
					return Label(gtx, th, unit.Sp(12.5), font.Normal, p.Red, r.Error)
				}
				return GlassCardColored(gtx, p.CardElevated, p.Border, color.NRGBA{}, unit.Dp(10), unit.Dp(14), func(gtx C) D {
					return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
						kv(i18n.T("Адрес сети (CIDR)", "Network Address (CIDR)"), r.NetworkAddress),
						kv(i18n.T("Маска подсети", "Subnet Mask"), r.Netmask),
						kv(i18n.T("Обратная маска (Wildcard)", "Wildcard Mask"), r.WildcardMask),
						kv(i18n.T("Широковещательный (Broadcast)", "Broadcast Address"), r.BroadcastAddr),
						kv(i18n.T("Диапазон хостов", "Host Range"), fmt.Sprintf("%s — %s", r.FirstUsable, r.LastUsable)),
						kv(i18n.T("Доступных хостов / Всего", "Usable / Total Hosts"), i18n.Tf("%d  (всего IP: %d)", "%d  (total IPs: %d)", r.UsableHosts, r.TotalHosts)),
						kv(i18n.T("Тип диапазона", "Address Scope"), r.Scope),
						kv(i18n.T("Двоичная маска", "Binary Mask"), r.BinaryMask),
					)
				})
			}),
		)
	})
}

func (t *dnsNetTab) layoutInterfacesPage(gtx C, a *App) D {
	th := a.theme
	p := th.Palette
	if t.refreshBtn.Clicked(gtx) {
		t.reloadNetInfoAsync(a.invalidate)
		go a.refreshInterfaces()
	}

	t.mu.Lock()
	ifaces := append([]netcore.InterfaceInfo(nil), t.allIfaces...)
	netErr := t.netErr
	t.mu.Unlock()

	return GlassCard(gtx, p, unit.Dp(14), func(gtx C) D {
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			layout.Rigid(func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						osLabel := "Windows"
						if platform.IsMacOS() {
							osLabel = "macOS"
						}
						return SingleLineSans(gtx, th, unit.Sp(13.5), font.Medium, p.Text, i18n.Tf("Сетевые адаптеры %s (%d)", "%s Network Adapters (%d)", osLabel, len(ifaces)))
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
					layout.Flexed(1, func(gtx C) D { return D{} }),
					layout.Rigid(func(gtx C) D {
						return CompactButton(gtx, th, &t.refreshBtn, i18n.T("Обновить", "Refresh"), BtnSecondary)
					}),
				)
			}),
			layout.Rigid(func(gtx C) D {
				if netErr == "" {
					return D{}
				}
				return layout.Inset{Top: unit.Dp(6)}.Layout(gtx, func(gtx C) D { return Label(gtx, th, unit.Sp(12), font.Normal, p.Red, netErr) })
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
			layout.Flexed(1, func(gtx C) D {
				return material.List(th.Mat, &t.netList).Layout(gtx, len(ifaces), func(gtx C, i int) D {
					inf := ifaces[i]
					stBg, stFg := p.SegmentBg, p.TextDim
					if inf.IsUp {
						stBg, stFg = p.GreenSoft, p.Green
					}
					ipv4Str := strings.Join(inf.IPv4, ", ")
					if ipv4Str == "" {
						ipv4Str = "—"
					} else if inf.IPv4Mask != "" {
						ipv4Str += i18n.Tf(" (маска %s)", " (mask %s)", inf.IPv4Mask)
					}
					ipv6Str := fallbackDash(strings.Join(inf.IPv6, ", "))
					gwStr := fallbackDash(strings.Join(inf.Gateways, ", "))
					dnsStr := fallbackDash(strings.Join(inf.DNSServers, ", "))

					return layout.Inset{Bottom: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
						return GlassCardColored(gtx, p.CardElevated, p.Border, color.NRGBA{}, unit.Dp(10), unit.Dp(12), func(gtx C) D {
							return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
								layout.Rigid(func(gtx C) D {
									return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
										layout.Rigid(func(gtx C) D { return SingleLineSans(gtx, th, unit.Sp(13), font.Bold, p.Text, inf.Name) }),
										layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
										layout.Rigid(func(gtx C) D { return Badge(gtx, th, inf.Status, stBg, stFg) }),
										layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
										layout.Rigid(func(gtx C) D { return Badge(gtx, th, inf.Type, p.AccentSoft, p.Accent) }),
										layout.Flexed(1, func(gtx C) D {
											return layout.Inset{Left: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
												return ClippedFlex(gtx, func(gtx C) D { return SingleLineSans(gtx, th, unit.Sp(11.5), font.Normal, p.TextDim, inf.Description) })
											})
										}),
										layout.Rigid(func(gtx C) D {
											return SingleLineMono(gtx, th, unit.Sp(11.5), font.Normal, p.TextMuted, fmt.Sprintf("MTU %d · %s", inf.MTU, fallbackDash(inf.MAC)))
										}),
									)
								}),
								layout.Rigid(layout.Spacer{Height: unit.Dp(6)}.Layout),
								layout.Rigid(func(gtx C) D {
									return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
										layout.Flexed(1, func(gtx C) D {
											return MonoLabel(gtx, th, unit.Sp(11.5), font.Normal, p.Text, "IPv4: "+ipv4Str+"\nIPv6: "+ipv6Str)
										}),
										layout.Rigid(layout.Spacer{Width: unit.Dp(14)}.Layout),
										layout.Flexed(1, func(gtx C) D {
											return MonoLabel(gtx, th, unit.Sp(11.5), font.Normal, p.TextMuted, i18n.T("Шлюз: ", "Gateway: ")+gwStr+i18n.T("\nDNS:  ", "\nDNS:     ")+dnsStr)
										}),
									)
								}),
							)
						})
					})
				})
			}),
		)
	})
}

func (t *dnsNetTab) layoutRoutesPage(gtx C, a *App) D {
	th := a.theme
	p := th.Palette
	if t.refreshBtn.Clicked(gtx) {
		t.reloadNetInfoAsync(a.invalidate)
	}

	t.mu.Lock()
	routes := append([]netcore.RouteEntry(nil), t.routes...)
	t.mu.Unlock()

	var filtered []netcore.RouteEntry
	for _, r := range routes {
		if t.routeFamIdx == 1 && r.Family != "IPv4" {
			continue
		}
		if t.routeFamIdx == 2 && r.Family != "IPv6" {
			continue
		}
		filtered = append(filtered, r)
	}

	return GlassCard(gtx, p, unit.Dp(14), func(gtx C) D {
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			layout.Rigid(func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return SingleLineSans(gtx, th, unit.Sp(13.5), font.Medium, p.Text, i18n.Tf("Таблица маршрутизации (%d)", "Routing Table (%d)", len(filtered)))
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
					layout.Rigid(func(gtx C) D {
						d, _ := SmallSegmentedControl(gtx, th, []string{i18n.T("Все", "All"), "IPv4", "IPv6"}, t.routeClicks[:], &t.routeFamIdx)
						return d
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
					layout.Flexed(1, func(gtx C) D { return D{} }),
					layout.Rigid(func(gtx C) D {
						return CompactButton(gtx, th, &t.refreshBtn, i18n.T("Обновить", "Refresh"), BtnSecondary)
					}),
				)
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
			layout.Rigid(func(gtx C) D {
				return layout.Inset{Left: unit.Dp(6), Right: unit.Dp(6), Bottom: unit.Dp(5)}.Layout(gtx, func(gtx C) D {
					return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
						layout.Rigid(func(gtx C) D {
							return ClippedFixed(gtx, 54, func(gtx C) D { return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, "Family") })
						}),
						layout.Rigid(func(gtx C) D {
							return ClippedFixed(gtx, 195, func(gtx C) D { return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, "Destination") })
						}),
						layout.Rigid(func(gtx C) D {
							return ClippedFixed(gtx, 165, func(gtx C) D { return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, "Gateway") })
						}),
						layout.Flexed(1, func(gtx C) D {
							return ClippedFlex(gtx, func(gtx C) D { return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, "Interface") })
						}),
						layout.Rigid(func(gtx C) D {
							return ClippedFixed(gtx, 60, func(gtx C) D { return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, "Metric") })
						}),
						layout.Rigid(func(gtx C) D {
							return ClippedFixed(gtx, 100, func(gtx C) D { return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextDim, "Protocol") })
						}),
					)
				})
			}),
			layout.Rigid(func(gtx C) D { return HDivider(gtx, p.Divider) }),
			layout.Rigid(layout.Spacer{Height: unit.Dp(4)}.Layout),
			layout.Flexed(1, func(gtx C) D {
				return material.List(th.Mat, &t.netList).Layout(gtx, len(filtered), func(gtx C, i int) D {
					r := filtered[i]
					dstCol := p.Text
					if strings.HasSuffix(r.Destination, "/0") {
						dstCol = p.Accent
					}
					macro := op.Record(gtx.Ops)
					d := layout.Inset{Left: unit.Dp(6), Right: unit.Dp(6), Top: unit.Dp(4), Bottom: unit.Dp(4)}.Layout(gtx, func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								return ClippedFixed(gtx, 54, func(gtx C) D { return SingleLineMono(gtx, th, unit.Sp(11.5), font.Normal, p.TextDim, r.Family) })
							}),
							layout.Rigid(func(gtx C) D {
								return ClippedFixed(gtx, 195, func(gtx C) D { return SingleLineMono(gtx, th, unit.Sp(11.5), font.Normal, dstCol, r.Destination) })
							}),
							layout.Rigid(func(gtx C) D {
								return ClippedFixed(gtx, 165, func(gtx C) D { return SingleLineMono(gtx, th, unit.Sp(11.5), font.Normal, p.Text, r.Gateway) })
							}),
							layout.Flexed(1, func(gtx C) D {
								return ClippedFlex(gtx, func(gtx C) D { return SingleLineSans(gtx, th, unit.Sp(11.5), font.Normal, p.TextMuted, r.Interface) })
							}),
							layout.Rigid(func(gtx C) D {
								return ClippedFixed(gtx, 60, func(gtx C) D {
									return SingleLineMono(gtx, th, unit.Sp(11.5), font.Normal, p.TextMuted, fmt.Sprintf("%d", r.Metric))
								})
							}),
							layout.Rigid(func(gtx C) D {
								return ClippedFixed(gtx, 100, func(gtx C) D { return SingleLineMono(gtx, th, unit.Sp(11), font.Normal, p.TextDim, r.Protocol) })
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
