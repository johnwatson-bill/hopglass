package ui

import (
	"image"
	"image/color"
	"math"

	"gioui.org/f32"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/unit"
)

// DrawNavIcon renders a crisp, minimal Apple SF-Symbols-inspired 15dp vector icon
// for each of the 11 HopGlass navigation items (pure Gio paths, zero external assets).
func DrawNavIcon(gtx C, navID int, col color.NRGBA) D {
	s := float32(gtx.Dp(unit.Dp(15)))
	sz := image.Pt(int(s), int(s))
	sw := float32(gtx.Dp(unit.Dp(1))) * 1.4
	if sw < 1.3 {
		sw = 1.3
	}

	strokeLine := func(pts ...f32.Point) {
		if len(pts) < 2 {
			return
		}
		var p clip.Path
		p.Begin(gtx.Ops)
		p.MoveTo(pts[0])
		for _, pt := range pts[1:] {
			p.LineTo(pt)
		}
		paint.FillShape(gtx.Ops, col, clip.Stroke{Path: p.End(), Width: sw}.Op())
	}

	strokeArc := func(cx, cy, r, startDeg, endDeg float32, steps int) {
		var p clip.Path
		p.Begin(gtx.Ops)
		for i := 0; i <= steps; i++ {
			t := startDeg + (endDeg-startDeg)*float32(i)/float32(steps)
			rad := float64(t) * math.Pi / 180.0
			pt := f32.Pt(cx+r*float32(math.Cos(rad)), cy+r*float32(math.Sin(rad)))
			if i == 0 {
				p.MoveTo(pt)
			} else {
				p.LineTo(pt)
			}
		}
		paint.FillShape(gtx.Ops, col, clip.Stroke{Path: p.End(), Width: sw}.Op())
	}

	fillDot := func(cx, cy, r float32) {
		ri := int(math.Round(float64(r)))
		if ri < 1 {
			ri = 1
		}
		rr := clip.RRect{
			Rect: image.Rect(int(cx)-ri, int(cy)-ri, int(cx)+ri, int(cy)+ri),
			NE:   ri, NW: ri, SE: ri, SW: ri,
		}
		paint.FillShape(gtx.Ops, col, rr.Op(gtx.Ops))
	}

	strokeRect := func(x0, y0, x1, y1, rad float32) {
		rr := clip.RRect{
			Rect: image.Rect(int(x0), int(y0), int(x1), int(y1)),
			NE:   int(rad), NW: int(rad), SE: int(rad), SW: int(rad),
		}
		paint.FillShape(gtx.Ops, col, clip.Stroke{Path: rr.Path(gtx.Ops), Width: sw}.Op())
	}

	pt := func(nx, ny float32) f32.Point { return f32.Pt(nx*s, ny*s) }

	switch navID {
	case 0: // Сеть и IP — Activity pulse wave
		strokeLine(pt(0.08, 0.54), pt(0.28, 0.54), pt(0.40, 0.20), pt(0.58, 0.80), pt(0.70, 0.54), pt(0.92, 0.54))

	case 1: // Спидтест — Gauge arc + needle
		strokeArc(0.5*s, 0.62*s, 0.40*s, 195, 345, 16)
		strokeLine(pt(0.50, 0.62), pt(0.74, 0.34))
		fillDot(0.50*s, 0.62*s, 0.08*s)

	case 2: // Wi-Fi — Concentric signal arcs + dot
		strokeArc(0.5*s, 0.78*s, 0.48*s, 225, 315, 12)
		strokeArc(0.5*s, 0.78*s, 0.31*s, 225, 315, 10)
		fillDot(0.50*s, 0.76*s, 0.09*s)

	case 3: // Multi-Ping — Concentric radar rings + center dot
		strokeArc(0.5*s, 0.5*s, 0.40*s, 0, 360, 20)
		strokeArc(0.5*s, 0.5*s, 0.22*s, 0, 360, 14)
		fillDot(0.50*s, 0.50*s, 0.08*s)

	case 4: // Advanced MTR — Route hops connected by lines
		strokeLine(pt(0.22, 0.76), pt(0.50, 0.28), pt(0.78, 0.62))
		fillDot(0.22*s, 0.76*s, 0.11*s)
		fillDot(0.50*s, 0.28*s, 0.11*s)
		fillDot(0.78*s, 0.62*s, 0.11*s)

	case 5: // HTTP & TLS — Minimalist globe
		strokeArc(0.5*s, 0.5*s, 0.40*s, 0, 360, 20)
		strokeLine(pt(0.12, 0.50), pt(0.88, 0.50))
		strokeLine(pt(0.50, 0.10), pt(0.50, 0.90))

	case 6: // SSL Чекер — Crisp padlock
		strokeArc(0.5*s, 0.44*s, 0.20*s, 180, 360, 12)
		strokeLine(pt(0.30, 0.44), pt(0.30, 0.50))
		strokeLine(pt(0.70, 0.44), pt(0.70, 0.50))
		strokeRect(0.18*s, 0.48*s, 0.82*s, 0.88*s, 0.14*s)

	case 7: // Порты и MTU — 2x2 Port grid
		strokeRect(0.14*s, 0.14*s, 0.44*s, 0.44*s, 0.08*s)
		strokeRect(0.56*s, 0.14*s, 0.86*s, 0.44*s, 0.08*s)
		strokeRect(0.14*s, 0.56*s, 0.44*s, 0.86*s, 0.08*s)
		strokeRect(0.56*s, 0.56*s, 0.86*s, 0.86*s, 0.08*s)

	case 8: // IP-сканер и LAN — Connected LAN nodes
		strokeLine(pt(0.50, 0.26), pt(0.24, 0.72))
		strokeLine(pt(0.50, 0.26), pt(0.76, 0.72))
		strokeLine(pt(0.24, 0.72), pt(0.76, 0.72))
		fillDot(0.50*s, 0.26*s, 0.11*s)
		fillDot(0.24*s, 0.72*s, 0.11*s)
		fillDot(0.76*s, 0.72*s, 0.11*s)

	case 9: // DNS, WHOIS и Сеть — Magnifying glass
		strokeArc(0.44*s, 0.44*s, 0.28*s, 0, 360, 18)
		strokeLine(pt(0.65, 0.65), pt(0.88, 0.88))

	case 10: // SSH / VNC / RDP — Terminal prompt >_
		strokeRect(0.10*s, 0.18*s, 0.90*s, 0.82*s, 0.14*s)
		strokeLine(pt(0.26, 0.38), pt(0.44, 0.52), pt(0.26, 0.66))
		strokeLine(pt(0.52, 0.66), pt(0.74, 0.66))

	case 11: // Сетевой стек и DNS — Sliders / Tune icon
		strokeLine(pt(0.12, 0.28), pt(0.88, 0.28))
		fillDot(0.35*s, 0.28*s, 0.12*s)
		strokeLine(pt(0.12, 0.52), pt(0.88, 0.52))
		fillDot(0.68*s, 0.52*s, 0.12*s)
		strokeLine(pt(0.12, 0.76), pt(0.88, 0.76))
		fillDot(0.44*s, 0.76*s, 0.12*s)

	case 12: // Проверка ТСПУ — Shield outline + inspection bar
		strokeLine(pt(0.50, 0.10), pt(0.84, 0.24), pt(0.80, 0.60), pt(0.50, 0.90), pt(0.20, 0.60), pt(0.16, 0.24), pt(0.50, 0.10))
		strokeLine(pt(0.34, 0.50), pt(0.66, 0.50))
		fillDot(0.50*s, 0.50*s, 0.08*s)
	}

	return D{Size: sz}
}

// DrawCheckIcon renders a crisp vector checkmark (never depends on Unicode font glyphs!).
func DrawCheckIcon(gtx C, col color.NRGBA) D {
	s := float32(gtx.Dp(unit.Dp(12)))
	sz := image.Pt(int(s), int(s))
	sw := float32(gtx.Dp(unit.Dp(1))) * 1.6
	if sw < 1.5 {
		sw = 1.5
	}
	var p clip.Path
	p.Begin(gtx.Ops)
	p.MoveTo(f32.Pt(0.14*s, 0.54*s))
	p.LineTo(f32.Pt(0.40*s, 0.80*s))
	p.LineTo(f32.Pt(0.88*s, 0.22*s))
	paint.FillShape(gtx.Ops, col, clip.Stroke{Path: p.End(), Width: sw}.Op())
	return D{Size: sz}
}

// DrawDot renders a crisp filled circle dot (replaces Unicode ● everywhere).
func DrawDot(gtx C, sizeDp unit.Dp, col color.NRGBA) D {
	px := gtx.Dp(sizeDp)
	if px < 4 {
		px = 4
	}
	r := px / 2
	sz := image.Pt(px, px)
	rr := clip.RRect{Rect: image.Rectangle{Max: sz}, NE: r, NW: r, SE: r, SW: r}
	paint.FillShape(gtx.Ops, col, rr.Op(gtx.Ops))
	return D{Size: sz}
}

// DrawRefreshIcon renders a crisp vector circular arrow (replaces Unicode ↻).
func DrawRefreshIcon(gtx C, col color.NRGBA) D {
	s := float32(gtx.Dp(unit.Dp(13)))
	sz := image.Pt(int(s), int(s))
	sw := float32(gtx.Dp(unit.Dp(1))) * 1.4
	if sw < 1.3 {
		sw = 1.3
	}
	cx, cy, r := 0.5*s, 0.5*s, 0.34*s
	var p clip.Path
	p.Begin(gtx.Ops)
	for i := 0; i <= 18; i++ {
		deg := 35.0 + 295.0*float64(i)/18.0
		rad := deg * math.Pi / 180.0
		pt := f32.Pt(cx+r*float32(math.Cos(rad)), cy+r*float32(math.Sin(rad)))
		if i == 0 {
			p.MoveTo(pt)
		} else {
			p.LineTo(pt)
		}
	}
	paint.FillShape(gtx.Ops, col, clip.Stroke{Path: p.End(), Width: sw}.Op())

	// Arrowhead tip near 330 deg
	var head clip.Path
	head.Begin(gtx.Ops)
	head.MoveTo(f32.Pt(0.66*s, 0.18*s))
	head.LineTo(f32.Pt(0.84*s, 0.34*s))
	head.LineTo(f32.Pt(0.64*s, 0.38*s))
	paint.FillShape(gtx.Ops, col, clip.Stroke{Path: head.End(), Width: sw}.Op())
	return D{Size: sz}
}
