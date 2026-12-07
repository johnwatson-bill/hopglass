package ui

import (
	"fmt"
	"image"
	"image/color"
	"math"

	"gioui.org/f32"
	"gioui.org/font"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/unit"

	"hopglass/internal/i18n"
	"hopglass/internal/netcore"
)

// DrawSparkline draws a compact, crisp anti-aliased latency sparkline for an MTR row.
func DrawSparkline(gtx C, p Palette, samples []float64, widthDp, heightDp unit.Dp) D {
	w := gtx.Dp(widthDp)
	h := gtx.Dp(heightDp)
	size := image.Pt(w, h)

	FillRoundedRect(gtx, size, unit.Dp(5), p.InputBg, p.Border)

	if len(samples) == 0 {
		return D{Size: size}
	}

	minV := math.MaxFloat64
	maxV := 0.0
	validCount := 0
	for _, v := range samples {
		if v >= 0 {
			validCount++
			if v < minV {
				minV = v
			}
			if v > maxV {
				maxV = v
			}
		}
	}
	if validCount == 0 {
		for i := range samples {
			x := int(float32(i)/float32(maxInt(len(samples)-1, 1))*float32(w-6) + 3)
			paint.FillShape(gtx.Ops, p.Red, clip.Rect{Min: image.Pt(x, h-5), Max: image.Pt(x+2, h-2)}.Op())
		}
		return D{Size: size}
	}

	if maxV <= minV {
		maxV = minV + 1.0
	}
	padX := float32(4)
	padY := float32(4)
	plotW := float32(w) - padX*2
	plotH := float32(h) - padY*2

	stepX := plotW
	if len(samples) > 1 {
		stepX = plotW / float32(len(samples)-1)
	}

	var path clip.Path
	var lossXs []float32
	path.Begin(gtx.Ops)
	penDown := false
	for i, v := range samples {
		x := padX + float32(i)*stepX
		if v < 0 {
			penDown = false
			lossXs = append(lossXs, x)
			continue
		}
		norm := float32((v - minV) / (maxV - minV))
		y := padY + plotH*(1.0-norm)
		if !penDown {
			path.MoveTo(f32.Pt(x, y))
			penDown = true
		} else {
			path.LineTo(f32.Pt(x, y))
		}
	}
	spec := path.End()
	if validCount == 1 {
		for i, v := range samples {
			if v >= 0 {
				x := padX + float32(i)*stepX
				y := padY + plotH*0.5
				dot := clip.RRect{
					Rect: image.Rect(int(x)-2, int(y)-2, int(x)+2, int(y)+2),
					NE:   2, NW: 2, SE: 2, SW: 2,
				}
				paint.FillShape(gtx.Ops, p.Accent, dot.Op(gtx.Ops))
				break
			}
		}
	} else {
		paint.FillShape(gtx.Ops, p.Accent, clip.Stroke{Path: spec, Width: 1.6}.Op())
	}
	for _, x := range lossXs {
		xi := int(x)
		paint.FillShape(gtx.Ops, p.Red, clip.Rect{Min: image.Pt(xi, h-5), Max: image.Pt(xi+2, h-2)}.Op())
	}
	return D{Size: size}
}

// DrawThroughputChart renders a live dual-series Download (Blue) & Upload (Green) throughput chart.
func DrawThroughputChart(gtx C, th *Theme, rxHist, txHist []float64, heightDp unit.Dp) D {
	p := th.Palette
	w := gtx.Constraints.Max.X
	if w < 240 {
		w = 240
	}
	h := gtx.Dp(heightDp)
	size := image.Pt(w, h)

	FillRoundedRect(gtx, size, unit.Dp(10), p.InputBg, p.Border)

	leftPad := float32(gtx.Dp(unit.Dp(62)))
	rightPad := float32(gtx.Dp(unit.Dp(14)))
	topPad := float32(gtx.Dp(unit.Dp(14)))
	bottomPad := float32(gtx.Dp(unit.Dp(16)))
	plotW := float32(w) - leftPad - rightPad
	plotH := float32(h) - topPad - bottomPad
	if plotW < 40 || plotH < 40 {
		return D{Size: size}
	}

	maxMbps := 1.0
	for _, v := range rxHist {
		if v > maxMbps {
			maxMbps = v
		}
	}
	for _, v := range txHist {
		if v > maxMbps {
			maxMbps = v
		}
	}
	maxMbps = niceCeilingFloat(maxMbps * 1.18)

	// Gridlines & Y labels (1px clip.Rect = 0 GPU Pathfinder FBOs!)
	yLblH := gtx.Dp(unit.Dp(18))
	yLblW := maxInt(20, int(leftPad)-gtx.Dp(unit.Dp(8)))
	for i := 0; i <= 4; i++ {
		frac := float32(i) / 4.0
		y := topPad + plotH*frac
		val := maxMbps * (1.0 - float64(frac))
		yi := int(y)
		paint.FillShape(gtx.Ops, p.ChartGrid, clip.Rect{Min: image.Pt(int(leftPad), yi), Max: image.Pt(int(leftPad+plotW), yi+1)}.Op())

		lbl := fmt.Sprintf("%.1f M", val)
		if maxMbps >= 20 {
			lbl = fmt.Sprintf("%.0f M", val)
		} else if maxMbps < 2 {
			lbl = fmt.Sprintf("%.2f M", val)
		}
		off := op.Offset(image.Pt(gtx.Dp(unit.Dp(6)), int(y)-yLblH/2)).Push(gtx.Ops)
		lg := gtx
		lg.Constraints = layout.Constraints{Max: image.Pt(yLblW, yLblH)}
		SingleLineMono(lg, th, unit.Sp(10), font.Normal, p.TextDim, lbl)
		off.Pop()
	}

	if len(rxHist) < 2 {
		m := op.Record(gtx.Ops)
		cg := gtx
		cg.Constraints = layout.Constraints{Max: image.Pt(maxInt(40, int(plotW)), gtx.Dp(unit.Dp(28)))}
		d := SingleLineSans(cg, th, unit.Sp(12), font.Normal, p.TextDim, i18n.T("Сбор статистики трафика...", "Collecting traffic statistics..."))
		c := m.Stop()
		off := op.Offset(image.Pt(int(leftPad+plotW/2)-d.Size.X/2, int(topPad+plotH/2)-d.Size.Y/2)).Push(gtx.Ops)
		c.Add(gtx.Ops)
		off.Pop()
		return D{Size: size}
	}

	xSlots := 90
	if len(rxHist) > xSlots {
		xSlots = len(rxHist)
	}
	stepX := plotW / float32(xSlots-1)

	drawSeries := func(hist []float64, lineCol, fillCol color.NRGBA) {
		if len(hist) < 2 {
			return
		}
		startSlot := xSlots - len(hist)
		firstX := leftPad + float32(startSlot)*stepX
		baseY := topPad + plotH

		// Pass 1: shaded area fill (must finish completely before opening line path!)
		var area clip.Path
		area.Begin(gtx.Ops)
		area.MoveTo(f32.Pt(firstX, baseY))
		var lastX, lastY float32
		for i, v := range hist {
			x := leftPad + float32(startSlot+i)*stepX
			y := topPad + plotH*(1.0-float32(v/maxMbps))
			if y < topPad {
				y = topPad
			}
			area.LineTo(f32.Pt(x, y))
			lastX, lastY = x, y
		}
		area.LineTo(f32.Pt(lastX, baseY))
		area.Close()
		paint.FillShape(gtx.Ops, fillCol, clip.Outline{Path: area.End()}.Op())

		// Pass 2: crisp top line stroke
		var line clip.Path
		line.Begin(gtx.Ops)
		for i, v := range hist {
			x := leftPad + float32(startSlot+i)*stepX
			y := topPad + plotH*(1.0-float32(v/maxMbps))
			if y < topPad {
				y = topPad
			}
			if i == 0 {
				line.MoveTo(f32.Pt(x, y))
			} else {
				line.LineTo(f32.Pt(x, y))
			}
		}
		paint.FillShape(gtx.Ops, lineCol, clip.Stroke{Path: line.End(), Width: 2.0}.Op())

		dot := clip.RRect{
			Rect: image.Rect(int(lastX)-3, int(lastY)-3, int(lastX)+3, int(lastY)+3),
			NE:   3, NW: 3, SE: 3, SW: 3,
		}
		paint.FillShape(gtx.Ops, lineCol, dot.Op(gtx.Ops))
	}

	rxFill := color.NRGBA{R: p.Accent.R, G: p.Accent.G, B: p.Accent.B, A: 0x26}
	txFill := color.NRGBA{R: p.Green.R, G: p.Green.G, B: p.Green.B, A: 0x20}
	drawSeries(rxHist, p.Accent, rxFill)
	drawSeries(txHist, p.Green, txFill)

	return D{Size: size}
}

// DrawChannelChart renders a Wi-Fi channel congestion bar chart highlighting Current and Recommended channels.
func DrawChannelChart(gtx C, th *Theme, channels []netcore.ChannelLoad, heightDp unit.Dp) D {
	p := th.Palette
	w := gtx.Constraints.Max.X
	if w < 240 {
		w = 240
	}
	h := gtx.Dp(heightDp)
	size := image.Pt(w, h)

	FillRoundedRect(gtx, size, unit.Dp(10), p.InputBg, p.Border)

	if len(channels) == 0 {
		return D{Size: size}
	}

	padX := gtx.Dp(unit.Dp(14))
	topPad := gtx.Dp(unit.Dp(14))
	bottomPad := gtx.Dp(unit.Dp(26))
	plotW := w - padX*2
	plotH := h - topPad - bottomPad
	if plotW < 40 || plotH < 30 {
		return D{Size: size}
	}

	// Horizontal reference line at 50% (1px clip.Rect = 0 GPU FBOs)
	midY := int(float32(topPad) + float32(plotH)*0.5)
	paint.FillShape(gtx.Ops, p.ChartGrid, clip.Rect{Min: image.Pt(padX, midY), Max: image.Pt(padX+plotW, midY+1)}.Op())

	n := len(channels)
	slotW := float32(plotW) / float32(n)
	barW := int(slotW * 0.62)
	if barW < 8 {
		barW = 8
	}
	if barW > 32 {
		barW = 32
	}

	for i, ch := range channels {
		cx := padX + int(slotW*(float32(i)+0.5))
		bx := cx - barW/2

		load := ch.LoadScore
		if load < 4 {
			load = 4
		}
		barH := int(float64(plotH) * (float64(load) / 100.0))
		if barH < 4 {
			barH = 4
		}
		by := topPad + plotH - barH

		var col color.NRGBA
		switch {
		case ch.IsBest && !ch.IsCurrent:
			col = p.Green
		case ch.IsCurrent && ch.LoadScore >= 40:
			col = p.Red
		case ch.IsCurrent:
			col = p.Accent
		case ch.LoadScore >= 60:
			col = p.Red
		case ch.LoadScore >= 35:
			col = p.Amber
		default:
			col = color.NRGBA{R: p.Accent.R, G: p.Accent.G, B: p.Accent.B, A: 0x77}
		}

		rr := clip.RRect{
			Rect: image.Rect(bx, by, bx+barW, topPad+plotH),
			NE:   4, NW: 4, SE: 1, SW: 1,
		}
		paint.FillShape(gtx.Ops, col, rr.Op(gtx.Ops))

		// Channel number under bar
		lblCol := p.TextDim
		wt := font.Normal
		if ch.IsCurrent {
			lblCol = p.Accent
			wt = font.Bold
		} else if ch.IsBest {
			lblCol = p.Green
			wt = font.Bold
		}
		chStr := fmt.Sprintf("%d", ch.Channel)
		m := op.Record(gtx.Ops)
		lg := gtx
		lg.Constraints = layout.Constraints{Max: image.Pt(gtx.Dp(unit.Dp(36)), gtx.Dp(unit.Dp(20)))}
		d := SingleLineMono(lg, th, unit.Sp(10), wt, lblCol, chStr)
		c := m.Stop()
		off := op.Offset(image.Pt(cx-d.Size.X/2, topPad+plotH+gtx.Dp(unit.Dp(5)))).Push(gtx.Ops)
		c.Add(gtx.Ops)
		off.Pop()
	}

	return D{Size: size}
}

// DrawMultiPingChart renders a smooth real-time multi-series latency line chart.
func DrawMultiPingChart(gtx C, th *Theme, targets []netcore.PingTargetStats, heightDp unit.Dp) D {
	p := th.Palette
	w := gtx.Constraints.Max.X
	if w < 200 {
		w = 200
	}
	h := gtx.Dp(heightDp)
	size := image.Pt(w, h)

	FillRoundedRect(gtx, size, unit.Dp(10), p.InputBg, p.Border)

	leftPad := float32(gtx.Dp(unit.Dp(54)))
	rightPad := float32(gtx.Dp(unit.Dp(14)))
	topPad := float32(gtx.Dp(unit.Dp(14)))
	bottomPad := float32(gtx.Dp(unit.Dp(18)))
	plotW := float32(w) - leftPad - rightPad
	plotH := float32(h) - topPad - bottomPad
	if plotW < 40 || plotH < 40 {
		return D{Size: size}
	}

	maxRTT := 10.0
	maxLen := 0
	for _, t := range targets {
		if len(t.History) > maxLen {
			maxLen = len(t.History)
		}
		for _, v := range t.History {
			if v > maxRTT {
				maxRTT = v
			}
		}
	}
	maxRTT = niceCeiling(maxRTT * 1.15)

	yLblH := gtx.Dp(unit.Dp(18))
	yLblW := maxInt(20, int(leftPad)-gtx.Dp(unit.Dp(8)))
	for i := 0; i <= 4; i++ {
		frac := float32(i) / 4.0
		y := topPad + plotH*frac
		val := maxRTT * (1.0 - float64(frac))
		yi := int(y)
		paint.FillShape(gtx.Ops, p.ChartGrid, clip.Rect{Min: image.Pt(int(leftPad), yi), Max: image.Pt(int(leftPad+plotW), yi+1)}.Op())

		off := op.Offset(image.Pt(gtx.Dp(unit.Dp(6)), int(y)-yLblH/2)).Push(gtx.Ops)
		lblGtx := gtx
		lblGtx.Constraints = layout.Constraints{Max: image.Pt(yLblW, yLblH)}
		SingleLineMono(lblGtx, th, unit.Sp(10), font.Normal, p.TextDim, fmt.Sprintf("%.0f ms", val))
		off.Pop()
	}

	if maxLen < 2 {
		m := op.Record(gtx.Ops)
		cg := gtx
		cg.Constraints = layout.Constraints{Max: image.Pt(maxInt(40, int(plotW)), gtx.Dp(unit.Dp(28)))}
		d := SingleLineSans(cg, th, unit.Sp(12), font.Normal, p.TextDim, i18n.T("Нажмите Start для запуска графика задержек", "Press Start to begin latency chart"))
		c := m.Stop()
		off := op.Offset(image.Pt(int(leftPad+plotW/2)-d.Size.X/2, int(topPad+plotH/2)-d.Size.Y/2)).Push(gtx.Ops)
		c.Add(gtx.Ops)
		off.Pop()
		return D{Size: size}
	}

	xSlots := maxLen
	if xSlots < 30 {
		xSlots = 30
	}
	stepX := plotW / float32(xSlots-1)

	for sIdx, tgt := range targets {
		col := p.SeriesColors[sIdx%len(p.SeriesColors)]
		hist := tgt.History
		if len(hist) == 0 {
			continue
		}
		startSlot := xSlots - len(hist)
		var path clip.Path
		var lossXs []float32
		path.Begin(gtx.Ops)
		penDown := false
		var lastX, lastY float32
		hasLast := false

		for i, v := range hist {
			x := leftPad + float32(startSlot+i)*stepX
			if v < 0 {
				penDown = false
				lossXs = append(lossXs, x)
				continue
			}
			y := topPad + plotH*(1.0-float32(v/maxRTT))
			if y < topPad {
				y = topPad
			}
			if !penDown {
				path.MoveTo(f32.Pt(x, y))
				penDown = true
			} else {
				path.LineTo(f32.Pt(x, y))
			}
			lastX, lastY = x, y
			hasLast = true
		}
		paint.FillShape(gtx.Ops, col, clip.Stroke{Path: path.End(), Width: 2.0}.Op())

		for _, lx := range lossXs {
			dot := clip.RRect{
				Rect: image.Rect(int(lx)-2, int(topPad+plotH)-3, int(lx)+2, int(topPad+plotH)+1),
				NE:   2, NW: 2, SE: 2, SW: 2,
			}
			paint.FillShape(gtx.Ops, p.Red, dot.Op(gtx.Ops))
		}

		if hasLast {
			dot := clip.RRect{
				Rect: image.Rect(int(lastX)-3, int(lastY)-3, int(lastX)+3, int(lastY)+3),
				NE:   3, NW: 3, SE: 3, SW: 3,
			}
			paint.FillShape(gtx.Ops, col, dot.Op(gtx.Ops))
		}
	}

	return D{Size: size}
}

// DrawTimingBar draws the proportional horizontal breakdown bar for HTTP/TLS timings.
func DrawTimingBar(gtx C, p Palette, t netcore.TimingBreakdown, heightDp unit.Dp) D {
	w := gtx.Constraints.Max.X
	if w < 100 {
		w = 100
	}
	h := gtx.Dp(heightDp)
	size := image.Pt(w, h)

	FillRoundedRect(gtx, size, unit.Dp(6), p.InputBg, p.Border)

	sum := t.DNSMs + t.TCPMs + t.TLSMs + t.TTFBMs + t.TransferMs
	if sum <= 0 {
		return D{Size: size}
	}

	type seg struct {
		val float64
		col color.NRGBA
	}
	segs := []seg{
		{t.DNSMs, color.NRGBA{R: 0x64, G: 0xD2, B: 0xFF, A: 0xFF}},
		{t.TCPMs, color.NRGBA{R: 0xFF, G: 0x9F, B: 0x0A, A: 0xFF}},
		{t.TLSMs, color.NRGBA{R: 0xBF, G: 0x5A, B: 0xF2, A: 0xFF}},
		{t.TTFBMs, color.NRGBA{R: 0x30, G: 0xD1, B: 0x58, A: 0xFF}},
		{t.TransferMs, color.NRGBA{R: 0x0A, G: 0x84, B: 0xFF, A: 0xFF}},
	}

	r := gtx.Dp(unit.Dp(6))
	defer clip.RRect{Rect: image.Rectangle{Max: size}, NE: r, NW: r, SE: r, SW: r}.Push(gtx.Ops).Pop()

	x := 0
	for i, s := range segs {
		if s.val <= 0 {
			continue
		}
		segW := int(math.Round((s.val / sum) * float64(w)))
		if segW < 3 {
			segW = 3
		}
		if i == len(segs)-1 || x+segW > w {
			segW = w - x
		}
		if segW <= 0 {
			continue
		}
		paint.FillShape(gtx.Ops, s.col, clip.Rect{Min: image.Pt(x, 0), Max: image.Pt(x+segW, h)}.Op())
		x += segW
	}

	return D{Size: size}
}

// DrawMTRTimeline draws a whilo-trace-inspired live latency & packet-loss bar timeline
// using pure hardware clip.Rect fills (ZERO GPU Pathfinder stencil FBOs -> ~0% GPU heat!).
func DrawMTRTimeline(gtx C, th *Theme, samples []float64, p95Ms float64, heightDp unit.Dp) D {
	p := th.Palette
	w := gtx.Constraints.Max.X
	if w < 160 {
		w = 160
	}
	h := gtx.Dp(heightDp)
	size := image.Pt(w, h)

	FillRoundedRect(gtx, size, unit.Dp(8), p.InputBg, p.Border)

	padX := gtx.Dp(unit.Dp(8))
	padY := gtx.Dp(unit.Dp(5))
	plotW := w - padX*2
	plotH := h - padY*2
	if plotW < 24 || plotH < 12 {
		return D{Size: size}
	}

	if len(samples) == 0 {
		m := op.Record(gtx.Ops)
		cg := gtx
		cg.Constraints = layout.Constraints{Max: image.Pt(maxInt(40, plotW-gtx.Dp(unit.Dp(8))), gtx.Dp(unit.Dp(24)))}
		d := SingleLineSans(cg, th, unit.Sp(11), font.Normal, p.TextDim, i18n.T("Таймлайн задержек и потерь появится после первого раунда MTR", "Latency and loss timeline will appear after the first MTR round"))
		c := m.Stop()
		off := op.Offset(image.Pt(padX+gtx.Dp(unit.Dp(4)), padY+plotH/2-d.Size.Y/2)).Push(gtx.Ops)
		c.Add(gtx.Ops)
		off.Pop()
		return D{Size: size}
	}

	maxV := 20.0
	for _, v := range samples {
		if v > maxV {
			maxV = v
		}
	}
	maxV = niceCeiling(maxV * 1.1)

	// Midline reference
	midY := padY + plotH/2
	paint.FillShape(gtx.Ops, p.ChartGrid, clip.Rect{Min: image.Pt(padX, midY), Max: image.Pt(padX+plotW, midY+1)}.Op())

	slots := len(samples)
	if slots < 60 {
		slots = 60
	}
	slotW := float32(plotW) / float32(slots)
	barW := int(math.Floor(float64(slotW) - 1.0))
	if barW < 2 {
		barW = 2
	}
	startSlot := slots - len(samples)

	for i, v := range samples {
		x := padX + int(float32(startSlot+i)*slotW)
		if x+barW > padX+plotW {
			barW = padX + plotW - x
		}
		if barW <= 0 {
			continue
		}
		if v < 0 {
			// Full-height red bar for packet loss
			paint.FillShape(gtx.Ops, p.Red, clip.Rect{Min: image.Pt(x, padY), Max: image.Pt(x+barW, padY+plotH)}.Op())
			continue
		}
		barH := int(math.Round((v / maxV) * float64(plotH)))
		if barH < 2 {
			barH = 2
		}
		if barH > plotH {
			barH = plotH
		}
		col := p.Green
		if v >= 150.0 {
			col = p.Red
		} else if v >= 80.0 {
			col = p.Amber
		}
		paint.FillShape(gtx.Ops, col, clip.Rect{Min: image.Pt(x, padY+plotH-barH), Max: image.Pt(x+barW, padY+plotH)}.Op())
	}

	// Subtle horizontal P95 line
	if p95Ms > 0 && p95Ms <= maxV {
		py := padY + plotH - int(math.Round((p95Ms/maxV)*float64(plotH)))
		if py < padY {
			py = padY
		}
		p95Col := color.NRGBA{R: p.Accent.R, G: p.Accent.G, B: p.Accent.B, A: 0xAA}
		paint.FillShape(gtx.Ops, p95Col, clip.Rect{Min: image.Pt(padX, py), Max: image.Pt(padX+plotW, py+1)}.Op())
	}

	return D{Size: size}
}

func niceCeiling(v float64) float64 {
	if v <= 5 {
		return 5
	}
	if v <= 10 {
		return 10
	}
	if v <= 20 {
		return 20
	}
	if v <= 50 {
		return 50
	}
	if v <= 100 {
		return 100
	}
	if v <= 200 {
		return 200
	}
	if v <= 500 {
		return 500
	}
	return math.Ceil(v/100.0) * 100.0
}

func niceCeilingFloat(v float64) float64 {
	if v <= 0.5 {
		return 0.5
	}
	if v <= 1.0 {
		return 1.0
	}
	if v <= 2.0 {
		return 2.0
	}
	if v <= 5.0 {
		return 5.0
	}
	return niceCeiling(v)
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
