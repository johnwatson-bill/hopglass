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
	"gioui.org/op"
	"gioui.org/unit"
	"gioui.org/widget"
	"gioui.org/widget/material"

	"hopglass/internal/i18n"
	"hopglass/internal/netcore"
	"hopglass/internal/platform"
)

type sslTab struct {
	mu      sync.Mutex
	loading bool
	result  *netcore.SSLCheckResult
	cancel  context.CancelFunc

	hostEd widget.Editor
	portEd widget.Editor
	sniEd  widget.Editor

	portPresetClicks [4]widget.Clickable
	checkBtn         widget.Clickable
	copyBtn          widget.Clickable
	copyUntil        time.Time

	scrollList widget.List
}

func newSSLTab() *sslTab {
	t := &sslTab{}
	t.hostEd.SingleLine = true
	t.hostEd.Submit = true
	t.hostEd.SetText("yandex.ru")

	t.portEd.SingleLine = true
	t.portEd.Submit = true
	t.portEd.SetText("443")

	t.sniEd.SingleLine = true
	t.sniEd.Submit = true
	t.scrollList.Axis = layout.Vertical
	return t
}

func (t *sslTab) runCheck(a *App) {
	t.mu.Lock()
	if t.cancel != nil {
		t.cancel()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.cancel = cancel
	t.loading = true
	t.mu.Unlock()
	a.invalidate()

	host := strings.TrimSpace(t.hostEd.Text())
	port, err := strconv.Atoi(strings.TrimSpace(t.portEd.Text()))
	if err != nil || port <= 0 || port > 65535 {
		port = 443
	}
	sni := strings.TrimSpace(t.sniEd.Text())
	bind := a.currentBinding()

	go func() {
		res := netcore.CheckSSL(ctx, host, port, sni, bind)
		t.mu.Lock()
		t.loading = false
		t.result = &res
		t.mu.Unlock()
		a.invalidate()
	}()
}

func (t *sslTab) layout(gtx C, a *App) D {
	th := a.theme
	p := th.Palette

	for _, ed := range []*widget.Editor{&t.hostEd, &t.portEd, &t.sniEd} {
		for {
			ev, ok := ed.Update(gtx)
			if !ok {
				break
			}
			if _, sub := ev.(widget.SubmitEvent); sub {
				t.runCheck(a)
			}
		}
	}

	portPresets := []string{"443", "8443", "465", "587"}
	for i, pr := range portPresets {
		if t.portPresetClicks[i].Clicked(gtx) {
			t.portEd.SetText(pr)
		}
	}
	if t.checkBtn.Clicked(gtx) {
		t.runCheck(a)
	}

	t.mu.Lock()
	loading := t.loading
	res := t.result
	t.mu.Unlock()

	if t.copyBtn.Clicked(gtx) && res != nil && res.Error == "" {
		if err := platform.CopyToClipboard(res.FormatReport()); err == nil {
			t.copyUntil = time.Now().Add(1500 * time.Millisecond)
		}
	}
	copied := time.Now().Before(t.copyUntil)
	if copied {
		gtx.Execute(op.InvalidateCmd{At: t.copyUntil})
	}

	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		// Control Card
		layout.Rigid(func(gtx C) D {
			return GlassCard(gtx, p, unit.Dp(12), func(gtx C) D {
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Flexed(1, func(gtx C) D {
								return TextInput(gtx, th, &t.hostEd, i18n.T("Домен или URL (напр. pcheck.info, github.com)...", "Domain or URL (e.g. pcheck.info, github.com)..."), false)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
							layout.Rigid(func(gtx C) D {
								gtx.Constraints.Min.X = gtx.Dp(unit.Dp(74))
								gtx.Constraints.Max.X = gtx.Dp(unit.Dp(74))
								return TextInput(gtx, th, &t.portEd, "443", false)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
							layout.Rigid(func(gtx C) D {
								gtx.Constraints.Min.X = gtx.Dp(unit.Dp(180))
								gtx.Constraints.Max.X = gtx.Dp(unit.Dp(180))
								return TextInput(gtx, th, &t.sniEd, i18n.T("SNI (необязательно)", "SNI (optional)"), false)
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
							layout.Rigid(func(gtx C) D {
								lbl := i18n.T("Проверить SSL", "Check SSL")
								if loading {
									lbl = i18n.T("Проверка...", "Checking...")
								}
								return PillButton(gtx, th, &t.checkBtn, lbl, BtnPrimary)
							}),
						)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
					layout.Rigid(func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								return SingleLineSans(gtx, th, unit.Sp(11.5), font.Normal, p.TextDim, i18n.T("Порты:", "Ports:"))
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
							layout.Rigid(func(gtx C) D { return CompactButton(gtx, th, &t.portPresetClicks[0], "443 HTTPS", BtnSecondary) }),
							layout.Rigid(layout.Spacer{Width: unit.Dp(5)}.Layout),
							layout.Rigid(func(gtx C) D { return CompactButton(gtx, th, &t.portPresetClicks[1], "8443 Alt-HTTPS", BtnSecondary) }),
							layout.Rigid(layout.Spacer{Width: unit.Dp(5)}.Layout),
							layout.Rigid(func(gtx C) D { return CompactButton(gtx, th, &t.portPresetClicks[2], "465 SMTPS", BtnSecondary) }),
							layout.Rigid(layout.Spacer{Width: unit.Dp(5)}.Layout),
							layout.Rigid(func(gtx C) D { return CompactButton(gtx, th, &t.portPresetClicks[3], "587 STARTTLS", BtnSecondary) }),
							layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
							layout.Flexed(1, func(gtx C) D { return D{} }),
							layout.Rigid(func(gtx C) D {
								if res == nil || res.Error != "" {
									return D{}
								}
								lbl := i18n.T("Копировать отчёт", "Copy Report")
								st := BtnSecondary
								if copied {
									lbl = i18n.T("Скопировано", "Copied")
									st = BtnPrimary
								}
								return CompactButton(gtx, th, &t.copyBtn, lbl, st)
							}),
						)
					}),
				)
			})
		}),

		layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),

		// Results area
		layout.Flexed(1, func(gtx C) D {
			if loading && res == nil {
				return GlassCard(gtx, p, unit.Dp(16), func(gtx C) D {
					return layout.Center.Layout(gtx, func(gtx C) D {
						return SingleLineSans(gtx, th, unit.Sp(13), font.Medium, p.TextMuted, i18n.T("Установка TLS-соединения, проверка цепочки сертификатов и протоколов...", "Establishing TLS connection, verifying certificate chain and protocols..."))
					})
				})
			}
			if res == nil {
				return GlassCard(gtx, p, unit.Dp(18), func(gtx C) D {
					return layout.Center.Layout(gtx, func(gtx C) D {
						return Label(gtx, th, unit.Sp(13), font.Normal, p.TextDim,
							i18n.T("Введите домен (например yandex.ru, pcheck.info или почтовый сервер) и нажмите «Проверить SSL».\nЧекер проверит срок действия, полную цепочку доверия, SAN-домены, шифр, OCSP Stapling и поддерживаемые версии TLS 1.0–1.3.", "Enter a domain (e.g. yandex.ru, pcheck.info or a mail server) and click \"Check SSL\".\nChecks expiration, full trust chain, SAN domains, cipher suite, OCSP Stapling, and TLS 1.0–1.3 support."))
					})
				})
			}
			if res.Error != "" {
				return GlassCard(gtx, p, unit.Dp(16), func(gtx C) D {
					return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
						layout.Rigid(func(gtx C) D {
							return Badge(gtx, th, i18n.T("Ошибка проверки", "Check Failed"), p.RedSoft, p.Red)
						}),
						layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
						layout.Rigid(func(gtx C) D { return Label(gtx, th, unit.Sp(13), font.Normal, p.Text, res.Error) }),
					)
				})
			}

			var sections []layout.Widget
			// 1. Verdict & KPI Tiles
			sections = append(sections, func(gtx C) D {
				return t.layoutSummaryRow(gtx, th, res)
			})
			// 2. TLS Connection & Protocol Matrix Card
			sections = append(sections, func(gtx C) D {
				return t.layoutTLSDetailsCard(gtx, th, res)
			})
			// 3. Leaf Certificate SANs Card
			if len(res.Chain) > 0 {
				leaf := res.Chain[0]
				sections = append(sections, func(gtx C) D {
					return t.layoutSANsCard(gtx, th, leaf)
				})
			}
			// 4. Full Certificate Chain Cards
			for _, item := range res.Chain {
				ci := item
				sections = append(sections, func(gtx C) D {
					return t.layoutChainCard(gtx, th, ci)
				})
			}

			return material.List(th.Mat, &t.scrollList).Layout(gtx, len(sections), func(gtx C, i int) D {
				return layout.Inset{Bottom: unit.Dp(10)}.Layout(gtx, sections[i])
			})
		}),
	)
}

func (t *sslTab) layoutSummaryRow(gtx C, th *Theme, res *netcore.SSLCheckResult) D {
	p := th.Palette
	vCol := p.Green
	if res.VerdictLevel == "warn" {
		vCol = p.Amber
	} else if res.VerdictLevel == "err" {
		vCol = p.Red
	}
	daysVal := i18n.Tf("%d дн.", "%d days", res.DaysLeft)
	if res.DaysLeft < 0 {
		daysVal = i18n.Tf("-%d дн.", "-%d days", -res.DaysLeft)
	}
	daysSub := "—"
	if len(res.Chain) > 0 {
		daysSub = i18n.T("До ", "Until ") + res.Chain[0].NotAfter.Local().Format("02.01.2006 15:04")
	}
	issuerVal := "—"
	issuerSub := "—"
	if len(res.Chain) > 0 {
		issuerVal = res.Chain[0].IssuerCN
		issuerSub = res.Chain[0].KeyAlgo + " · " + res.Chain[0].SigAlgo
	}
	return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
		layout.Flexed(1, func(gtx C) D {
			sub := fmt.Sprintf("%s:%d · IP %s", res.Host, res.Port, res.ResolvedIP)
			if res.VerifyError != "" {
				sub = res.VerifyError
			}
			return MetricTile(gtx, th, i18n.T("Статус SSL", "SSL Status"), res.Verdict, sub, vCol)
		}),
		layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
		layout.Flexed(1, func(gtx C) D {
			return MetricTile(gtx, th, i18n.T("Осталось действия", "Validity Left"), daysVal, daysSub, vCol)
		}),
		layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
		layout.Flexed(1, func(gtx C) D {
			sub := fmt.Sprintf("TCP %.0f ms · TLS %.0f ms", res.TCPMs, res.TLSMs)
			return MetricTile(gtx, th, i18n.T("Протокол и шифр", "Protocol & Cipher"), res.TLSVersion, sub, p.Accent)
		}),
		layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
		layout.Flexed(1, func(gtx C) D {
			return MetricTile(gtx, th, i18n.T("Издатель (CA)", "Issuer (CA)"), issuerVal, issuerSub, p.Text)
		}),
	)
}

func (t *sslTab) layoutTLSDetailsCard(gtx C, th *Theme, res *netcore.SSLCheckResult) D {
	p := th.Palette
	ocspTxt := i18n.T("Нет", "No OCSP")
	ocspBg, ocspFg := p.RowAltBg, p.TextMuted
	if res.OCSPStapled {
		ocspTxt = i18n.T("Есть (OCSP Stapling)", "OCSP Stapling")
		ocspBg, ocspFg = p.GreenSoft, p.Green
	}
	hostTxt := i18n.T("Совпадает с ", "Matches ") + res.SNI
	hostBg, hostFg := p.GreenSoft, p.Green
	if !res.HostnameOK {
		hostTxt = i18n.T("Не совпадает с ", "Mismatch: ") + res.SNI
		hostBg, hostFg = p.RedSoft, p.Red
	}

	return GlassCard(gtx, p, unit.Dp(16), func(gtx C) D {
		var rows []layout.FlexChild
		rows = append(rows,
			layout.Rigid(func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return SingleLineSans(gtx, th, unit.Sp(13.5), font.Medium, p.Text, i18n.T("Параметры TLS и поддерживаемые версии", "TLS Parameters & Supported Versions"))
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
					layout.Flexed(1, func(gtx C) D { return D{} }),
					layout.Rigid(func(gtx C) D { return Badge(gtx, th, hostTxt, hostBg, hostFg) }),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx C) D { return Badge(gtx, th, ocspTxt, ocspBg, ocspFg) }),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx C) D {
						if res.STARTTLS == "" {
							return D{}
						}
						return Badge(gtx, th, "STARTTLS: "+res.STARTTLS, p.AccentSoft, p.Accent)
					}),
				)
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
			layout.Rigid(func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
					layout.Flexed(2, func(gtx C) D {
						return InspectorField(gtx, th, i18n.T("ШИФР (CIPHER SUITE)", "CIPHER SUITE"), res.CipherSuite, true)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(16)}.Layout),
					layout.Flexed(1, func(gtx C) D {
						return InspectorField(gtx, th, i18n.T("ПРОТОКОЛ ALPN", "ALPN PROTOCOL"), res.ALPN, true)
					}),
				)
			}),
		)

		if len(res.Protocols) > 0 {
			rows = append(rows,
				layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
				layout.Rigid(func(gtx C) D {
					var chips []layout.FlexChild
					chips = append(chips,
						layout.Rigid(func(gtx C) D {
							return SingleLineSans(gtx, th, unit.Sp(11.5), font.Normal, p.TextDim, i18n.T("Поддержка версий:", "Protocols:"))
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
					)
					for _, pr := range res.Protocols {
						pr := pr
						bg, fg := p.RowAltBg, p.TextDim
						lbl := pr.Name + i18n.T(" — нет", " — no")
						if pr.Supported {
							if pr.Deprecated {
								bg, fg = p.AmberSoft, p.Amber
								lbl = pr.Name + i18n.T(" — устарел!", " — deprecated!")
							} else {
								bg, fg = p.GreenSoft, p.Green
								lbl = pr.Name + " — OK"
							}
						}
						chips = append(chips,
							layout.Rigid(func(gtx C) D { return Badge(gtx, th, lbl, bg, fg) }),
							layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
						)
					}
					return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx, chips...)
				}),
			)
		}

		if res.VerifyError != "" {
			rows = append(rows,
				layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
				layout.Rigid(func(gtx C) D {
					return Label(gtx, th, unit.Sp(12), font.Medium, p.Red, i18n.T("Причина ошибки проверки: ", "Verification error: ")+res.VerifyError)
				}),
			)
		}

		return layout.Flex{Axis: layout.Vertical}.Layout(gtx, rows...)
	})
}

func (t *sslTab) layoutSANsCard(gtx C, th *Theme, leaf netcore.CertChainItem) D {
	p := th.Palette
	sanStr := "—"
	if len(leaf.SANs) > 0 {
		sanStr = strings.Join(leaf.SANs, ", ")
	}
	return GlassCard(gtx, p, unit.Dp(14), func(gtx C) D {
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			layout.Rigid(func(gtx C) D {
				return SingleLineSans(gtx, th, unit.Sp(13), font.Medium, p.Text,
					i18n.Tf("Покрытые домены и IP — SAN (%d)", "Covered Domains & IPs — SAN (%d)", len(leaf.SANs)))
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(6)}.Layout),
			layout.Rigid(func(gtx C) D {
				return MonoLabel(gtx, th, unit.Sp(11.5), font.Normal, p.TextMuted, sanStr)
			}),
		)
	})
}

func (t *sslTab) layoutChainCard(gtx C, th *Theme, ci netcore.CertChainItem) D {
	p := th.Palette
	badgeBg, badgeFg := p.AccentSoft, p.Accent
	if ci.Index > 0 {
		badgeBg, badgeFg = p.RowAltBg, p.TextMuted
	}
	daysCol := p.Green
	if ci.DaysLeft < 0 {
		daysCol = p.Red
	} else if ci.DaysLeft <= 30 {
		daysCol = p.Amber
	}
	issuerFull := ci.IssuerCN
	if ci.IssuerOrg != "" && ci.IssuerOrg != ci.IssuerCN {
		issuerFull += " (" + ci.IssuerOrg + ")"
	}
	subjFull := ci.SubjectCN
	if ci.SubjectOrg != "" && ci.SubjectOrg != ci.SubjectCN {
		subjFull += " (" + ci.SubjectOrg + ")"
	}

	return GlassCard(gtx, p, unit.Dp(16), func(gtx C) D {
		var rows []layout.FlexChild
		rows = append(rows,
			layout.Rigid(func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return Badge(gtx, th, fmt.Sprintf("[%d] %s", ci.Index, ci.Role), badgeBg, badgeFg)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
					layout.Flexed(1, func(gtx C) D {
						return SingleLineMono(gtx, th, unit.Sp(13.5), font.Bold, p.Text, subjFull)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
					layout.Rigid(func(gtx C) D {
						return SingleLineMono(gtx, th, unit.Sp(12.5), font.Bold, daysCol, i18n.Tf("%d дн.", "%d days", ci.DaysLeft))
					}),
				)
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
			layout.Rigid(func(gtx C) D { return HDivider(gtx, p.Divider) }),
			layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
			layout.Rigid(func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
					layout.Flexed(1, func(gtx C) D {
						return InspectorField(gtx, th, i18n.T("ИЗДАТЕЛЬ (CA)", "ISSUER (CA)"), issuerFull, false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(16)}.Layout),
					layout.Flexed(1, func(gtx C) D {
						return InspectorField(gtx, th, i18n.T("КЛЮЧ И ПОДПИСЬ", "KEY & SIGNATURE"), ci.KeyAlgo+" · "+ci.SigAlgo, true)
					}),
				)
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
			layout.Rigid(func(gtx C) D {
				validity := fmt.Sprintf("%s  →  %s", ci.NotBefore.Local().Format("02.01.2006 15:04"), ci.NotAfter.Local().Format("02.01.2006 15:04"))
				return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
					layout.Flexed(1, func(gtx C) D {
						return InspectorField(gtx, th, i18n.T("СРОК ДЕЙСТВИЯ", "VALIDITY PERIOD"), validity, true)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(16)}.Layout),
					layout.Flexed(1, func(gtx C) D {
						return InspectorField(gtx, th, i18n.T("СЕРИЙНЫЙ НОМЕР", "SERIAL NUMBER"), ci.SerialHex, true)
					}),
				)
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
			layout.Rigid(func(gtx C) D {
				return InspectorField(gtx, th, i18n.T("ОТПЕЧАТОК SHA-256", "SHA-256 FINGERPRINT"), ci.Fingerprint2, true)
			}),
		)
		if len(ci.OCSPServers) > 0 {
			rows = append(rows,
				layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
				layout.Rigid(func(gtx C) D {
					return InspectorField(gtx, th, i18n.T("OCSP СЕРВЕР", "OCSP SERVER"), strings.Join(ci.OCSPServers, ", "), true)
				}),
			)
		}
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx, rows...)
	})
}

var _ = color.NRGBA{}
