package ui

import (
	"image"
	"image/color"

	"gioui.org/font"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/unit"
	"gioui.org/widget"
	"gioui.org/widget/material"
)

type (
	C = layout.Context
	D = layout.Dimensions
)

// FillRoundedRect draws a filled rounded rectangle with an optional 1px border stroke.
func FillRoundedRect(gtx C, size image.Point, radiusDp unit.Dp, fill, border color.NRGBA) {
	if size.X <= 0 || size.Y <= 0 {
		return
	}
	r := gtx.Dp(radiusDp)
	rr := clip.RRect{
		Rect: image.Rectangle{Max: size},
		NE:   r, NW: r, SE: r, SW: r,
	}
	if fill.A > 0 {
		paint.FillShape(gtx.Ops, fill, rr.Op(gtx.Ops))
	}
	if border.A > 0 {
		paint.FillShape(gtx.Ops, border, clip.Stroke{
			Path:  rr.Path(gtx.Ops),
			Width: 1,
		}.Op())
	}
}

// GlassCard wraps child content in an Apple Sequoia Liquid Glass container (14dp radius, hairline border, soft top sheen).
func GlassCard(gtx C, p Palette, pad unit.Dp, w layout.Widget) D {
	return GlassCardColored(gtx, p.Card, p.Border, p.TopSpecular, unit.Dp(14), pad, w)
}

// GlassCardColored draws a styled glass container with customizable background and radius.
// It enforces full available horizontal width so right-aligned toolbars inside cards align cleanly to the right edge.
func GlassCardColored(gtx C, bg, border, specular color.NRGBA, radius, pad unit.Dp, w layout.Widget) D {
	cgtx := gtx
	if cgtx.Constraints.Max.X > 0 && cgtx.Constraints.Max.X < 100000 {
		cgtx.Constraints.Min.X = cgtx.Constraints.Max.X
	}
	macro := op.Record(cgtx.Ops)
	dims := layout.UniformInset(pad).Layout(cgtx, w)
	call := macro.Stop()

	FillRoundedRect(gtx, dims.Size, radius, bg, border)

	if specular.A > 0 && dims.Size.X > 28 {
		r := gtx.Dp(radius)
		if dims.Size.X-r > r {
			paint.FillShape(gtx.Ops, specular, clip.Rect{Min: image.Pt(r, 1), Max: image.Pt(dims.Size.X-r, 2)}.Op())
		}
	}

	call.Add(gtx.Ops)
	return dims
}

// InspectorField renders an Apple macOS-style stacked key-above-value cell so text never truncates mid-word.
func InspectorField(gtx C, th *Theme, label, value string, mono bool) D {
	p := th.Palette
	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		layout.Rigid(func(gtx C) D {
			return SingleLineSans(gtx, th, unit.Sp(10.5), font.Medium, p.TextDim, label)
		}),
		layout.Rigid(layout.Spacer{Height: unit.Dp(3)}.Layout),
		layout.Rigid(func(gtx C) D {
			if mono {
				return MonoLabel(gtx, th, unit.Sp(12.5), font.Medium, p.Text, value)
			}
			return Label(gtx, th, unit.Sp(12.5), font.Medium, p.Text, value)
		}),
	)
}

// ClippedFixed renders child content inside a strictly fixed-width, horizontally clipped box
// so table columns NEVER bleed or overlap onto neighboring cells.
func ClippedFixed(gtx C, widthDp unit.Dp, w layout.Widget) D {
	px := gtx.Dp(widthDp)
	if px > gtx.Constraints.Max.X && gtx.Constraints.Max.X > 0 {
		px = gtx.Constraints.Max.X
	}
	cgtx := gtx
	cgtx.Constraints.Min.X = px
	cgtx.Constraints.Max.X = px

	macro := op.Record(cgtx.Ops)
	d := layout.Inset{Right: unit.Dp(6)}.Layout(cgtx, w)
	call := macro.Stop()

	h := d.Size.Y
	if h < 1 {
		h = 1
	}
	defer clip.Rect{Max: image.Pt(px, h)}.Push(gtx.Ops).Pop()
	call.Add(gtx.Ops)
	return D{Size: image.Pt(px, d.Size.Y), Baseline: d.Baseline}
}

// ClippedFlex renders child content clipped cleanly to its allocated flexible width.
func ClippedFlex(gtx C, w layout.Widget) D {
	maxX := gtx.Constraints.Max.X
	macro := op.Record(gtx.Ops)
	d := layout.Inset{Right: unit.Dp(6)}.Layout(gtx, w)
	call := macro.Stop()

	if maxX > 0 && d.Size.Y > 0 {
		defer clip.Rect{Max: image.Pt(maxX, d.Size.Y)}.Push(gtx.Ops).Pop()
	}
	call.Add(gtx.Ops)
	return D{Size: image.Pt(minInt(d.Size.X, maxX), d.Size.Y), Baseline: d.Baseline}
}

// MetricTile renders a sleek Apple-style KPI summary tile.
func MetricTile(gtx C, th *Theme, title, value, subtitle string, accent color.NRGBA) D {
	p := th.Palette
	return GlassCard(gtx, p, unit.Dp(14), func(gtx C) D {
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			layout.Rigid(func(gtx C) D {
				return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextMuted, title)
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(6)}.Layout),
			layout.Rigid(func(gtx C) D {
				return SingleLineMono(gtx, th, unit.Sp(19), font.Bold, accent, value)
			}),
			layout.Rigid(func(gtx C) D {
				if subtitle == "" {
					return D{}
				}
				return layout.Inset{Top: unit.Dp(4)}.Layout(gtx, func(gtx C) D {
					return SingleLineSans(gtx, th, unit.Sp(11), font.Normal, p.TextDim, subtitle)
				})
			}),
		)
	})
}

// Label renders a styled sans-serif label.
func Label(gtx C, th *Theme, size unit.Sp, weight font.Weight, col color.NRGBA, txt string) D {
	l := material.Label(th.Mat, size, txt)
	l.Font = FontSans(weight)
	l.Color = col
	return l.Layout(gtx)
}

// MonoLabel renders a fixed-width tabular-numerals monospace label.
func MonoLabel(gtx C, th *Theme, size unit.Sp, weight font.Weight, col color.NRGBA, txt string) D {
	l := material.Label(th.Mat, size, txt)
	l.Font = FontMono(weight)
	l.Color = col
	return l.Layout(gtx)
}

// SingleLineMono renders a single-line monospace label.
func SingleLineMono(gtx C, th *Theme, size unit.Sp, weight font.Weight, col color.NRGBA, txt string) D {
	l := material.Label(th.Mat, size, txt)
	l.Font = FontMono(weight)
	l.Color = col
	l.MaxLines = 1
	return l.Layout(gtx)
}

// SingleLineSans renders a single-line sans-serif label.
func SingleLineSans(gtx C, th *Theme, size unit.Sp, weight font.Weight, col color.NRGBA, txt string) D {
	l := material.Label(th.Mat, size, txt)
	l.Font = FontSans(weight)
	l.Color = col
	l.MaxLines = 1
	return l.Layout(gtx)
}

// ButtonStyle selects visual variant for PillButton.
type ButtonStyle int

const (
	BtnPrimary ButtonStyle = iota
	BtnSecondary
	BtnDanger
	BtnSuccess
	BtnGhost
)

// PillButton renders an Apple-styled rounded button with subtle hover highlight.
func PillButton(gtx C, th *Theme, btn *widget.Clickable, text string, style ButtonStyle) D {
	p := th.Palette
	var bg, fg, border color.NRGBA
	switch style {
	case BtnPrimary:
		bg = p.Accent
		fg = color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF}
	case BtnDanger:
		bg = p.Red
		fg = color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF}
	case BtnSuccess:
		bg = p.Green
		fg = color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF}
	case BtnGhost:
		bg = color.NRGBA{}
		fg = p.TextMuted
	default:
		bg = p.CardElevated
		fg = p.Text
		border = p.Border
	}

	if btn.Hovered() {
		if style == BtnSecondary || style == BtnGhost {
			bg = p.CardHover
			fg = p.Text
		} else if bg.A > 20 {
			bg.A = 0xE0
		}
	}

	return btn.Layout(gtx, func(gtx C) D {
		macro := op.Record(gtx.Ops)
		dims := layout.Inset{Top: unit.Dp(7.5), Bottom: unit.Dp(7.5), Left: unit.Dp(15), Right: unit.Dp(15)}.Layout(gtx, func(gtx C) D {
			return SingleLineSans(gtx, th, unit.Sp(12.5), font.Medium, fg, text)
		})
		call := macro.Stop()
		FillRoundedRect(gtx, dims.Size, unit.Dp(9), bg, border)
		if style == BtnPrimary && dims.Size.X > 18 {
			r := gtx.Dp(unit.Dp(9))
			if dims.Size.X-r > r {
				paint.FillShape(gtx.Ops, color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0x35}, clip.Rect{Min: image.Pt(r, 1), Max: image.Pt(dims.Size.X-r, 2)}.Op())
			}
		}
		defer pointer.CursorPointer.Add(gtx.Ops)
		call.Add(gtx.Ops)
		return dims
	})
}

// CompactButton renders a refined macOS toolbar action button.
func CompactButton(gtx C, th *Theme, btn *widget.Clickable, text string, style ButtonStyle) D {
	p := th.Palette
	var bg, fg, border color.NRGBA
	switch style {
	case BtnPrimary:
		bg = p.Accent
		fg = color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF}
	case BtnDanger:
		bg = p.RedSoft
		fg = p.Red
		border = color.NRGBA{R: p.Red.R, G: p.Red.G, B: p.Red.B, A: 0x38}
	case BtnGhost:
		bg = color.NRGBA{}
		fg = p.TextMuted
	default:
		bg = p.CardElevated
		fg = p.Text
		border = p.BorderStrong
	}
	if btn.Hovered() {
		if style == BtnGhost || style == BtnSecondary {
			bg = p.CardHover
			fg = p.Text
		} else if style == BtnDanger {
			bg = p.Red
			fg = color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF}
			border = p.Red
		} else if bg.A > 20 {
			bg.A = 0xE2
		}
	}
	return btn.Layout(gtx, func(gtx C) D {
		macro := op.Record(gtx.Ops)
		dims := layout.Inset{Top: unit.Dp(5.5), Bottom: unit.Dp(5.5), Left: unit.Dp(12), Right: unit.Dp(12)}.Layout(gtx, func(gtx C) D {
			return SingleLineSans(gtx, th, unit.Sp(11.5), font.Medium, fg, text)
		})
		call := macro.Stop()
		FillRoundedRect(gtx, dims.Size, unit.Dp(8), bg, border)
		if style == BtnPrimary && dims.Size.X > 16 {
			r := gtx.Dp(unit.Dp(8))
			if dims.Size.X-r > r {
				paint.FillShape(gtx.Ops, color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0x30}, clip.Rect{Min: image.Pt(r, 1), Max: image.Pt(dims.Size.X-r, 2)}.Op())
			}
		}
		defer pointer.CursorPointer.Add(gtx.Ops)
		call.Add(gtx.Ops)
		return dims
	})
}

// SmallSegmentedControl renders a compact iOS segmented selector.
func SmallSegmentedControl(gtx C, th *Theme, items []string, clicks []widget.Clickable, selected *int) (D, bool) {
	p := th.Palette
	changed := false
	for i := range items {
		if i < len(clicks) && clicks[i].Clicked(gtx) {
			if *selected != i {
				*selected = i
				changed = true
			}
		}
	}

	macro := op.Record(gtx.Ops)
	dims := layout.UniformInset(unit.Dp(2)).Layout(gtx, func(gtx C) D {
		children := make([]layout.FlexChild, len(items))
		for i, label := range items {
			idx := i
			txt := label
			children[i] = layout.Rigid(func(gtx C) D {
				active := *selected == idx
				return clicks[idx].Layout(gtx, func(gtx C) D {
					m := op.Record(gtx.Ops)
					d := layout.Inset{Top: unit.Dp(5), Bottom: unit.Dp(5), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
						col := p.TextMuted
						wt := font.Normal
						if active {
							col = p.Text
							wt = font.Medium
						} else if clicks[idx].Hovered() {
							col = p.Text
						}
						return SingleLineSans(gtx, th, unit.Sp(11.5), wt, col, txt)
					})
					c := m.Stop()
					if active {
						FillRoundedRect(gtx, d.Size, unit.Dp(6), p.SegmentActive, p.Border)
					}
					c.Add(gtx.Ops)
					return d
				})
			})
		}
		return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx, children...)
	})
	call := macro.Stop()

	FillRoundedRect(gtx, dims.Size, unit.Dp(8), p.SegmentBg, p.Border)
	call.Add(gtx.Ops)
	return dims, changed
}

// TextInput renders an Apple-styled text input field with crisp focus ring.
func TextInput(gtx C, th *Theme, ed *widget.Editor, hint string, mono bool) D {
	p := th.Palette
	focused := gtx.Focused(ed)
	border := p.BorderStrong
	if focused {
		border = p.Accent
	}
	macro := op.Record(gtx.Ops)
	dims := layout.Inset{Top: unit.Dp(7.5), Bottom: unit.Dp(7.5), Left: unit.Dp(11), Right: unit.Dp(11)}.Layout(gtx, func(gtx C) D {
		e := material.Editor(th.Mat, ed, hint)
		e.TextSize = unit.Sp(12.5)
		if mono {
			e.Font = FontMono(font.Normal)
		} else {
			e.Font = FontSans(font.Normal)
		}
		e.Color = p.Text
		e.HintColor = p.TextDim
		e.SelectionColor = p.AccentSoft
		return e.Layout(gtx)
	})
	call := macro.Stop()
	FillRoundedRect(gtx, dims.Size, unit.Dp(9), p.InputBg, border)
	call.Add(gtx.Ops)
	return dims
}

// ToggleSwitch renders an iOS-style pill toggle switch with a label.
func ToggleSwitch(gtx C, th *Theme, b *widget.Bool, label string) D {
	p := th.Palette
	return b.Layout(gtx, func(gtx C) D {
		return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
			layout.Rigid(func(gtx C) D {
				w := gtx.Dp(unit.Dp(34))
				h := gtx.Dp(unit.Dp(20))
				track := p.SegmentBg
				if b.Value {
					track = p.Green
				}
				FillRoundedRect(gtx, image.Pt(w, h), unit.Dp(10), track, p.Border)

				knobSize := gtx.Dp(unit.Dp(16))
				pad := gtx.Dp(unit.Dp(2))
				kx := pad
				if b.Value {
					kx = w - knobSize - pad
				}
				off := op.Offset(image.Pt(kx, pad)).Push(gtx.Ops)
				FillRoundedRect(gtx, image.Pt(knobSize, knobSize), unit.Dp(8), color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF}, color.NRGBA{})
				off.Pop()
				return D{Size: image.Pt(w, h)}
			}),
			layout.Rigid(layout.Spacer{Width: unit.Dp(7)}.Layout),
			layout.Rigid(func(gtx C) D {
				return SingleLineSans(gtx, th, unit.Sp(12), font.Normal, p.Text, label)
			}),
		)
	})
}

// Badge renders a refined, compact Apple semantic pill badge (visually subordinate to buttons).
func Badge(gtx C, th *Theme, text string, bg, fg color.NRGBA) D {
	macro := op.Record(gtx.Ops)
	dims := layout.Inset{Top: unit.Dp(3), Bottom: unit.Dp(3), Left: unit.Dp(8), Right: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
		return SingleLineMono(gtx, th, unit.Sp(10.5), font.Medium, fg, text)
	})
	call := macro.Stop()
	bdr := color.NRGBA{R: fg.R, G: fg.G, B: fg.B, A: 0x28}
	FillRoundedRect(gtx, dims.Size, unit.Dp(6), bg, bdr)
	call.Add(gtx.Ops)
	return dims
}

// HDivider draws a crisp 1px subtle horizontal hairline divider.
func HDivider(gtx C, col color.NRGBA) D {
	sz := image.Pt(gtx.Constraints.Max.X, 1)
	if sz.X <= 0 {
		return D{}
	}
	paint.FillShape(gtx.Ops, col, clip.Rect{Max: sz}.Op())
	return D{Size: sz}
}

// VDivider draws a crisp 1px vertical hairline divider.
func VDivider(gtx C, col color.NRGBA) D {
	sz := image.Pt(1, gtx.Constraints.Max.Y)
	if sz.Y <= 0 {
		return D{}
	}
	paint.FillShape(gtx.Ops, col, clip.Rect{Max: sz}.Op())
	return D{Size: sz}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
