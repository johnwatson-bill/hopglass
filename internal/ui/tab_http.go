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
	"gioui.org/unit"
	"gioui.org/widget"
	"gioui.org/widget/material"

	"hopglass/internal/i18n"
	"hopglass/internal/netcore"
	"hopglass/internal/platform"
)

type httpTab struct {
	mu      sync.Mutex
	loading bool
	result  *netcore.HTTPInspectResult
	cancel  context.CancelFunc

	urlEd      widget.Editor
	customUAEd widget.Editor
	postBodyEd widget.Editor

	methodIdx    int // 0 GET, 1 HEAD, 2 POST
	methodClicks [3]widget.Clickable

	uaIdx    int // index into netcore.UserAgentPresets
	uaClicks [5]widget.Clickable

	followRedirects widget.Bool
	ignoreSSL       widget.Bool

	runBtn  widget.Clickable
	copyBtn widget.Clickable
	copyMsg string

	subTabIdx    int // 0 Resp Headers, 1 Req Headers, 2 Raw, 3 JSON, 4 HTML
	subTabClicks [5]widget.Clickable

	scrollList widget.List
}

func newHTTPTab() *httpTab {
	t := &httpTab{}
	t.urlEd.SingleLine = true
	t.urlEd.Submit = true
	t.urlEd.SetText("cloudflare.com")

	t.customUAEd.SingleLine = true
	t.customUAEd.SetText("HopGlass-Inspector/1.0")

	t.postBodyEd.SingleLine = true
	t.postBodyEd.SetText(`{"ping":"hopglass"}`)

	t.followRedirects.Value = true
	t.ignoreSSL.Value = false
	t.scrollList.Axis = layout.Vertical
	return t
}

func (t *httpTab) runInspect(a *App) {
	t.mu.Lock()
	if t.cancel != nil {
		t.cancel()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	t.cancel = cancel
	t.loading = true
	t.copyMsg = ""
	t.mu.Unlock()
	a.invalidate()

	methods := []string{"GET", "HEAD", "POST"}
	ua := netcore.UserAgentPresets[t.uaIdx].Value
	if t.uaIdx == len(netcore.UserAgentPresets)-1 {
		ua = strings.TrimSpace(t.customUAEd.Text())
	}

	req := netcore.HTTPInspectRequest{
		RawURL:             t.urlEd.Text(),
		Method:             methods[t.methodIdx],
		PostBody:           t.postBodyEd.Text(),
		UserAgent:          ua,
		FollowRedirects:    t.followRedirects.Value,
		InsecureSkipVerify: t.ignoreSSL.Value,
		Binding:            a.currentBinding(),
	}

	go func() {
		res := netcore.InspectHTTP(ctx, req)
		t.mu.Lock()
		t.loading = false
		t.result = &res
		t.mu.Unlock()
		a.invalidate()
	}()
}

func (t *httpTab) layout(gtx C, a *App) D {
	th := a.theme
	p := th.Palette

	for {
		ev, ok := t.urlEd.Update(gtx)
		if !ok {
			break
		}
		if _, submitted := ev.(widget.SubmitEvent); submitted {
			t.runInspect(a)
		}
	}

	t.mu.Lock()
	loading := t.loading
	res := t.result
	copyMsg := t.copyMsg
	t.mu.Unlock()

	if t.runBtn.Clicked(gtx) && !loading {
		t.runInspect(a)
	}
	t.followRedirects.Update(gtx)
	t.ignoreSSL.Update(gtx)

	if t.copyBtn.Clicked(gtx) && res != nil {
		var txt string
		switch t.subTabIdx {
		case 0:
			txt = netcore.HeadersToText(res.ResponseHeaders)
		case 1:
			txt = netcore.HeadersToText(res.RequestHeaders)
		case 2:
			txt = res.BodyRaw
		case 3:
			txt = res.BodyJSON
		case 4:
			txt = res.BodyHTMLPreview
		}
		if txt != "" {
			if err := platform.CopyToClipboard(txt); err == nil {
				t.mu.Lock()
				t.copyMsg = i18n.T("Скопировано!", "Copied!")
				t.mu.Unlock()
			}
		}
	}

	uaLabels := make([]string, len(netcore.UserAgentPresets))
	for i, pr := range netcore.UserAgentPresets {
		uaLabels[i] = pr.Label
	}

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		// Request Control Card
		layout.Rigid(func(gtx C) D {
			return GlassCard(gtx, p, unit.Dp(14), func(gtx C) D {
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					// Row 1: Method, URL, Inspect
					layout.Rigid(func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								d, _ := SmallSegmentedControl(gtx, th, []string{"GET", "HEAD", "POST"}, t.methodClicks[:], &t.methodIdx)
								return d
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
							layout.Flexed(1, func(gtx C) D {
								return TextInput(gtx, th, &t.urlEd, i18n.T("URL (автоподстановка https://, например: cloudflare.com)", "URL (auto https://, e.g. cloudflare.com)"), true)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
							layout.Rigid(func(gtx C) D {
								lbl := i18n.T("Проверить", "Inspect")
								if loading {
									lbl = i18n.T("Запрос...", "Inspecting...")
								}
								return PillButton(gtx, th, &t.runBtn, lbl, BtnPrimary)
							}),
						)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
					// Row 2: User-Agent presets (clean dedicated row)
					layout.Rigid(func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								return SingleLineSans(gtx, th, unit.Sp(11.5), font.Normal, p.TextMuted, "User-Agent:")
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
							layout.Rigid(func(gtx C) D {
								d, _ := SmallSegmentedControl(gtx, th, uaLabels, t.uaClicks[:], &t.uaIdx)
								return d
							}),
							layout.Flexed(1, func(gtx C) D { return D{} }),
						)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
					// Row 3: Redirect & SSL toggles (cleanly separated, zero crowding!)
					layout.Rigid(func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								return ToggleSwitch(gtx, th, &t.followRedirects, i18n.T("Следовать редиректам", "Follow redirects"))
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(18)}.Layout),
							layout.Rigid(func(gtx C) D {
								return ToggleSwitch(gtx, th, &t.ignoreSSL, i18n.T("Игнорировать ошибки SSL", "Ignore SSL errors"))
							}),
						)
					}),
					// Optional Custom UA or POST Body row
					layout.Rigid(func(gtx C) D {
						showCustomUA := t.uaIdx == len(netcore.UserAgentPresets)-1
						showPost := t.methodIdx == 2
						if !showCustomUA && !showPost {
							return D{}
						}
						return layout.Inset{Top: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
							return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
								layout.Flexed(1, func(gtx C) D {
									if !showCustomUA {
										return D{}
									}
									return TextInput(gtx, th, &t.customUAEd, i18n.T("Свой заголовок User-Agent...", "Custom User-Agent header..."), true)
								}),
								layout.Rigid(func(gtx C) D {
									if showCustomUA && showPost {
										return layout.Spacer{Width: unit.Dp(8)}.Layout(gtx)
									}
									return D{}
								}),
								layout.Flexed(1, func(gtx C) D {
									if !showPost {
										return D{}
									}
									return TextInput(gtx, th, &t.postBodyEd, i18n.T("Тело POST-запроса (JSON / текст)...", "POST body (JSON / text)..."), true)
								}),
							)
						})
					}),
				)
			})
		}),

		layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),

		// Scrollable Inspection Results
		layout.Flexed(1, func(gtx C) D {
			if res == nil && !loading {
				return GlassCard(gtx, p, unit.Dp(20), func(gtx C) D {
					return layout.Center.Layout(gtx, func(gtx C) D {
						return Label(gtx, th, unit.Sp(13), font.Normal, p.TextDim,
							i18n.T("Введите адрес сайта и нажмите «Проверить» для анализа редиректов, таймингов, заголовков и TLS-сертификата", "Enter a URL and click \"Inspect\" to analyze redirects, timings, headers and the TLS certificate"))
					})
				})
			}
			if loading && res == nil {
				return GlassCard(gtx, p, unit.Dp(20), func(gtx C) D {
					return layout.Center.Layout(gtx, func(gtx C) D {
						return Label(gtx, th, unit.Sp(13), font.Medium, p.Accent, i18n.T("Выполняется HTTP / TLS-инспекция...", "Running HTTP / TLS inspection..."))
					})
				})
			}

			sections := []layout.Widget{
				func(gtx C) D { return t.layoutSummaryAndTiming(gtx, th, res) },
				func(gtx C) D { return t.layoutRedirectChain(gtx, th, res) },
				func(gtx C) D { return t.layoutTLSCard(gtx, th, res) },
				func(gtx C) D { return t.layoutHeadersAndBody(gtx, th, res, copyMsg) },
			}

			return material.List(th.Mat, &t.scrollList).Layout(gtx, len(sections), func(gtx C, i int) D {
				return layout.Inset{Bottom: unit.Dp(10)}.Layout(gtx, sections[i])
			})
		}),
	)
}

func statusBadgeColors(p Palette, code int) (color.NRGBA, color.NRGBA) {
	switch {
	case code >= 200 && code < 300:
		return p.GreenSoft, p.Green
	case code >= 300 && code < 400:
		return p.AmberSoft, p.Amber
	case code >= 400:
		return p.RedSoft, p.Red
	default:
		return p.SegmentBg, p.TextMuted
	}
}

func (t *httpTab) layoutSummaryAndTiming(gtx C, th *Theme, res *netcore.HTTPInspectResult) D {
	p := th.Palette
	return GlassCard(gtx, p, unit.Dp(14), func(gtx C) D {
		if res.Error != "" && res.StatusCode == 0 {
			return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
				layout.Rigid(func(gtx C) D { return Badge(gtx, th, "ERROR", p.RedSoft, p.Red) }),
				layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
				layout.Flexed(1, func(gtx C) D { return Label(gtx, th, unit.Sp(12.5), font.Normal, p.Red, res.Error) }),
			)
		}

		bg, fg := statusBadgeColors(p, res.StatusCode)
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			// Top Summary Row
			layout.Rigid(func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D { return Badge(gtx, th, res.Status, bg, fg) }),
					layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
					layout.Rigid(func(gtx C) D { return Badge(gtx, th, res.Proto, p.AccentSoft, p.Accent) }),
					layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
					layout.Rigid(func(gtx C) D {
						ip := res.ServerIP
						if ip == "" {
							ip = "—"
						}
						return Badge(gtx, th, "IP "+ip, p.SegmentBg, p.Text)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
					layout.Flexed(1, func(gtx C) D {
						return SingleLineMono(gtx, th, unit.Sp(12), font.Normal, p.TextMuted, res.FinalURL)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
					layout.Rigid(func(gtx C) D {
						return SingleLineMono(gtx, th, unit.Sp(12.5), font.Bold, p.Text, fmt.Sprintf("%.1f ms", res.Timing.TotalMs))
					}),
				)
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(12)}.Layout),
			// Timing Breakdown Bar
			layout.Rigid(func(gtx C) D {
				return DrawTimingBar(gtx, p, res.Timing, unit.Dp(14))
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
			// Timing Legend Cards
			layout.Rigid(func(gtx C) D {
				metric := func(dot color.NRGBA, title string, ms float64) layout.FlexChild {
					return layout.Flexed(1, func(gtx C) D {
						return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
									layout.Rigid(func(gtx C) D {
										return DrawDot(gtx, unit.Dp(8), dot)
									}),
									layout.Rigid(func(gtx C) D {
										return SingleLineSans(gtx, th, unit.Sp(11), font.Normal, p.TextMuted, title)
									}),
								)
							}),
							layout.Rigid(func(gtx C) D {
								return layout.Inset{Left: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
									return SingleLineMono(gtx, th, unit.Sp(12.5), font.Bold, p.Text, fmt.Sprintf("%.1f ms", ms))
								})
							}),
						)
					})
				}
				return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
					metric(color.NRGBA{R: 0x64, G: 0xD2, B: 0xFF, A: 0xFF}, "DNS Lookup", res.Timing.DNSMs),
					metric(color.NRGBA{R: 0xFF, G: 0x9F, B: 0x0A, A: 0xFF}, "TCP Connect", res.Timing.TCPMs),
					metric(color.NRGBA{R: 0xBF, G: 0x5A, B: 0xF2, A: 0xFF}, "TLS Handshake", res.Timing.TLSMs),
					metric(color.NRGBA{R: 0x30, G: 0xD1, B: 0x58, A: 0xFF}, "TTFB", res.Timing.TTFBMs),
					metric(color.NRGBA{R: 0x0A, G: 0x84, B: 0xFF, A: 0xFF}, "Transfer", res.Timing.TransferMs),
					metric(p.Text, "Total Time", res.Timing.TotalMs),
				)
			}),
		)
	})
}

func (t *httpTab) layoutRedirectChain(gtx C, th *Theme, res *netcore.HTTPInspectResult) D {
	p := th.Palette
	if len(res.Redirects) == 0 {
		return D{}
	}
	return GlassCard(gtx, p, unit.Dp(14), func(gtx C) D {
		children := make([]layout.FlexChild, 0, len(res.Redirects)+2)
		children = append(children,
			layout.Rigid(func(gtx C) D {
				return SingleLineSans(gtx, th, unit.Sp(13), font.Medium, p.Text, i18n.Tf("Цепочка переходов (Redirect Chain · %d)", "Redirect Chain (%d)", len(res.Redirects)))
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
		)
		for _, hop := range res.Redirects {
			h := hop
			children = append(children, layout.Rigid(func(gtx C) D {
				return layout.Inset{Bottom: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
					return GlassCardColored(gtx, p.CardElevated, p.Border, color.NRGBA{}, unit.Dp(8), unit.Dp(9), func(gtx C) D {
						bg, fg := statusBadgeColors(p, h.StatusCode)
						return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
									layout.Rigid(func(gtx C) D {
										return SingleLineMono(gtx, th, unit.Sp(11.5), font.Bold, p.TextDim, fmt.Sprintf("#%d", h.Step))
									}),
									layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
									layout.Rigid(func(gtx C) D { return Badge(gtx, th, fmt.Sprintf("%d", h.StatusCode), bg, fg) }),
									layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
									layout.Flexed(1, func(gtx C) D { return SingleLineMono(gtx, th, unit.Sp(12), font.Normal, p.Text, h.URL) }),
									layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
									layout.Rigid(func(gtx C) D { return SingleLineMono(gtx, th, unit.Sp(11.5), font.Normal, p.TextMuted, h.ServerIP) }),
									layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
									layout.Rigid(func(gtx C) D {
										return SingleLineMono(gtx, th, unit.Sp(11.5), font.Bold, p.Text, fmt.Sprintf("%.1f ms", h.DurationMs))
									}),
								)
							}),
							layout.Rigid(func(gtx C) D {
								if h.Location == "" {
									return D{}
								}
								return layout.Inset{Top: unit.Dp(4)}.Layout(gtx, func(gtx C) D {
									return SingleLineMono(gtx, th, unit.Sp(11), font.Normal, p.Amber, "-> Location: "+h.Location)
								})
							}),
						)
					})
				})
			}))
		}
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx, children...)
	})
}

func (t *httpTab) layoutTLSCard(gtx C, th *Theme, res *netcore.HTTPInspectResult) D {
	p := th.Palette
	if !res.TLS.Enabled {
		return D{}
	}
	tls := res.TLS
	return GlassCard(gtx, p, unit.Dp(14), func(gtx C) D {
		daysBg, daysFg := p.GreenSoft, p.Green
		if tls.DaysRemaining < 14 {
			daysBg, daysFg = p.RedSoft, p.Red
		} else if tls.DaysRemaining < 30 {
			daysBg, daysFg = p.AmberSoft, p.Amber
		}

		kv := func(k, v string) layout.FlexChild {
			return layout.Rigid(func(gtx C) D {
				return layout.Inset{Bottom: unit.Dp(4)}.Layout(gtx, func(gtx C) D {
					return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Start}.Layout(gtx,
						layout.Rigid(func(gtx C) D {
							gtx.Constraints.Min.X = gtx.Dp(unit.Dp(145))
							gtx.Constraints.Max.X = gtx.Dp(unit.Dp(145))
							return SingleLineSans(gtx, th, unit.Sp(12), font.Normal, p.TextMuted, k)
						}),
						layout.Flexed(1, func(gtx C) D {
							return MonoLabel(gtx, th, unit.Sp(12), font.Normal, p.Text, v)
						}),
					)
				})
			})
		}

		sanStr := "—"
		if len(tls.SANs) > 0 {
			sanStr = strings.Join(tls.SANs, ", ")
			if len(sanStr) > 360 {
				sanStr = sanStr[:357] + "..."
			}
		}

		verifyBg, verifyFg := p.GreenSoft, p.Green
		if !tls.Verified {
			verifyBg, verifyFg = p.RedSoft, p.Red
		}

		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			layout.Rigid(func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return SingleLineSans(gtx, th, unit.Sp(13), font.Medium, p.Text, i18n.T("SSL / TLS Сертификат", "SSL / TLS Certificate"))
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
					layout.Rigid(func(gtx C) D { return Badge(gtx, th, tls.Version, p.AccentSoft, p.Accent) }),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx C) D {
						return Badge(gtx, th, i18n.Tf("Осталось %d дн.", "%d days left", tls.DaysRemaining), daysBg, daysFg)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx C) D { return Badge(gtx, th, tls.VerifyNote, verifyBg, verifyFg) }),
				)
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
			kv("Common Name (CN)", fallbackDash(tls.CommonName)),
			kv(i18n.T("Кем выдан (Issuer)", "Issuer"), fallbackDash(tls.Issuer)),
			kv(i18n.T("Действителен до", "Valid Until"), tls.NotAfter.Format("2006-01-02 15:04 UTC")),
			kv(i18n.T("Шифр (Cipher Suite)", "Cipher Suite"), fallbackDash(tls.CipherSuite)),
			kv(i18n.T("SAN (домены)", "SAN (Domains)"), sanStr),
		)
	})
}

func (t *httpTab) layoutHeadersAndBody(gtx C, th *Theme, res *netcore.HTTPInspectResult, copyMsg string) D {
	p := th.Palette
	return GlassCard(gtx, p, unit.Dp(14), func(gtx C) D {
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			layout.Rigid(func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						d, _ := SmallSegmentedControl(gtx, th, []string{
							fmt.Sprintf("Response Headers (%d)", len(res.ResponseHeaders)),
							fmt.Sprintf("Request Headers (%d)", len(res.RequestHeaders)),
							"Body: Raw",
							"Body: JSON",
							"Body: HTML",
						}, t.subTabClicks[:], &t.subTabIdx)
						return d
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
					layout.Flexed(1, func(gtx C) D { return D{} }),
					layout.Rigid(func(gtx C) D {
						if copyMsg == "" {
							return D{}
						}
						return layout.Inset{Right: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
							return SingleLineSans(gtx, th, unit.Sp(11.5), font.Medium, p.Green, copyMsg)
						})
					}),
					layout.Rigid(func(gtx C) D {
						return CompactButton(gtx, th, &t.copyBtn, i18n.T("Копировать", "Copy"), BtnSecondary)
					}),
				)
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
			layout.Rigid(func(gtx C) D {
				switch t.subTabIdx {
				case 0:
					return layoutHeaderPairs(gtx, th, res.ResponseHeaders)
				case 1:
					return layoutHeaderPairs(gtx, th, res.RequestHeaders)
				case 2:
					txt := res.BodyRaw
					if txt == "" {
						txt = i18n.T("(Пустое тело ответа)", "(Empty response body)")
					}
					return layoutCodeBox(gtx, th, truncateDisplay(txt, 14000))
				case 3:
					txt := res.BodyJSON
					if txt == "" {
						txt = i18n.T("(Ответ не является валидным JSON)", "(Response is not valid JSON)")
					}
					return layoutCodeBox(gtx, th, truncateDisplay(txt, 14000))
				case 4:
					txt := res.BodyHTMLPreview
					if txt == "" {
						txt = i18n.T("(Ответ не является HTML-документом)", "(Response is not an HTML document)")
					}
					return layoutCodeBox(gtx, th, truncateDisplay(txt, 14000))
				}
				return D{}
			}),
		)
	})
}

func layoutHeaderPairs(gtx C, th *Theme, pairs []netcore.HeaderPair) D {
	p := th.Palette
	if len(pairs) == 0 {
		return Label(gtx, th, unit.Sp(12), font.Normal, p.TextDim, i18n.T("Нет заголовков", "No headers"))
	}
	children := make([]layout.FlexChild, len(pairs))
	for i, pair := range pairs {
		kv := pair
		children[i] = layout.Rigid(func(gtx C) D {
			return layout.Inset{Bottom: unit.Dp(4)}.Layout(gtx, func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Start}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						gtx.Constraints.Min.X = gtx.Dp(unit.Dp(200))
						gtx.Constraints.Max.X = gtx.Dp(unit.Dp(200))
						return SingleLineMono(gtx, th, unit.Sp(11.5), font.Bold, p.Accent, kv.Key)
					}),
					layout.Flexed(1, func(gtx C) D {
						return MonoLabel(gtx, th, unit.Sp(11.5), font.Normal, p.Text, kv.Value)
					}),
				)
			})
		})
	}
	return layout.Flex{Axis: layout.Vertical}.Layout(gtx, children...)
}

func layoutCodeBox(gtx C, th *Theme, content string) D {
	p := th.Palette
	return GlassCardColored(gtx, p.InputBg, p.Border, color.NRGBA{}, unit.Dp(8), unit.Dp(10), func(gtx C) D {
		return MonoLabel(gtx, th, unit.Sp(11.5), font.Normal, p.Text, content)
	})
}

func fallbackDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "—"
	}
	return s
}

func truncateDisplay(s string, maxChars int) string {
	if len(s) <= maxChars {
		return s
	}
	return s[:maxChars] + i18n.T("\n... [отображение сокращено, кнопка «Копировать» копирует весь буфер]", "\n... [output truncated, \"Copy\" copies the full buffer]")
}
