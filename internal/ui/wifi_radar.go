package ui

import (
	"fmt"
	"image"
	"image/color"
	"math"
	"strings"
	"time"

	"gioui.org/f32"
	"gioui.org/font"
	"gioui.org/io/event"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/unit"
	"gioui.org/widget"

	"hopglass/internal/i18n"
	"hopglass/internal/netcore"
)

var wifiRadarRingsMeters = []float64{2.0, 5.0, 15.0, 40.0}

const wifiRadarMaxRingMeters = 45.0

// wifiRadarNode is one plotted radio emitter (Wi-Fi AP or Bluetooth BLE device) on the live proximity radar.
type wifiRadarNode struct {
	IsBLE     bool
	ID        string // uppercase BSSID or BLE MAC
	AP        netcore.WifiAP
	BLE       netcore.BLEDevice
	DistanceM float64
	AngleRad  float64
	NormR     float32 // 0..1 normalized radius
	ScreenPos f32.Point
	IsNew     bool
	HasThreat bool
	Threat    netcore.AirspaceAlert
}

// wifiRadarBgCache caches the static radar background (rings, axes, soft glow) in a single
// reusable RGBA bitmap so live Wi-Fi/BLE radar animation uses ~1 MB RAM and ~0-1% GPU!
type wifiRadarBgCache struct {
	valid  bool
	size   image.Point
	dark   bool
	radius int
	pix    []byte
	imgOp  paint.ImageOp
}

func (c *wifiRadarBgCache) getImageOp(size image.Point, dark bool, cornerR int, p Palette) paint.ImageOp {
	if size.X <= 0 || size.Y <= 0 {
		return paint.ImageOp{}
	}
	if c.valid && c.size == size && c.dark == dark && c.radius == cornerR {
		return c.imgOp
	}
	need := size.X * size.Y * 4
	if cap(c.pix) < need {
		c.pix = make([]byte, need)
	} else {
		c.pix = c.pix[:need]
	}
	img := &image.RGBA{
		Pix:    c.pix,
		Stride: size.X * 4,
		Rect:   image.Rectangle{Max: size},
	}

	bg := color.NRGBA{R: 0x0C, G: 0x10, B: 0x19, A: 0xFF}
	ringCol := color.NRGBA{R: 0x38, G: 0x48, B: 0x62, A: 0x95}
	axisCol := color.NRGBA{R: 0x38, G: 0x48, B: 0x62, A: 0x55}
	discTint := color.NRGBA{R: 0x0A, G: 0x84, B: 0xFF, A: 0x10}
	if !dark {
		bg = color.NRGBA{R: 0xEC, G: 0xF1, B: 0xF8, A: 0xFF}
		ringCol = color.NRGBA{R: 0x94, G: 0xA3, B: 0xB8, A: 0xA0}
		axisCol = color.NRGBA{R: 0x94, G: 0xA3, B: 0xB8, A: 0x55}
		discTint = color.NRGBA{R: 0x00, G: 0x7A, B: 0xFF, A: 0x0C}
	}

	fillRGBA(img, bg)
	cx, cy, maxR := radarGeometry(size)

	drawFilledCircleRGBA(img, cx, cy, maxR, discTint)

	for deg := 0; deg < 360; deg += 45 {
		rad := float64(deg) * math.Pi / 180.0
		ex := cx + maxR*float32(math.Cos(rad))
		ey := cy + maxR*float32(math.Sin(rad))
		drawLineBlend(img, cx, cy, ex, ey, axisCol)
	}

	for _, rm := range wifiRadarRingsMeters {
		r := maxR * wifiDistToNormRadius(rm)
		drawCircleOutlineRGBA(img, cx, cy, r, ringCol)
	}
	drawCircleOutlineRGBA(img, cx, cy, maxR, ringCol)

	if cornerR > 0 {
		applyRoundedCornerMask(img, cornerR)
	}

	imgOp := paint.NewImageOp(img)
	imgOp.Filter = paint.FilterNearest
	c.imgOp = imgOp
	c.size = size
	c.dark = dark
	c.radius = cornerR
	c.valid = true
	return c.imgOp
}

func radarGeometry(size image.Point) (cx, cy, maxR float32) {
	cx = float32(size.X) * 0.5
	cy = float32(size.Y) * 0.5
	minDim := float32(size.X)
	if float32(size.Y) < minDim {
		minDim = float32(size.Y)
	}
	maxR = minDim*0.5 - 26.0
	if maxR < 40 {
		maxR = 40
	}
	return cx, cy, maxR
}

func wifiDistToNormRadius(meters float64) float32 {
	if meters <= 0 {
		return 0.95
	}
	norm := math.Log1p(meters) / math.Log1p(wifiRadarMaxRingMeters)
	if norm < 0.10 {
		norm = 0.10
	}
	if norm > 0.96 {
		norm = 0.96
	}
	return float32(norm)
}

func drawFilledCircleRGBA(img *image.RGBA, cx, cy, radius float32, col color.NRGBA) {
	w, h := img.Rect.Dx(), img.Rect.Dy()
	r2 := radius * radius
	y0 := int(math.Floor(float64(cy - radius)))
	y1 := int(math.Ceil(float64(cy + radius)))
	if y0 < 0 {
		y0 = 0
	}
	if y1 >= h {
		y1 = h - 1
	}
	for y := y0; y <= y1; y++ {
		dy := float32(y) + 0.5 - cy
		rem := r2 - dy*dy
		if rem <= 0 {
			continue
		}
		dx := float32(math.Sqrt(float64(rem)))
		x0 := int(math.Ceil(float64(cx - dx)))
		x1 := int(math.Floor(float64(cx + dx)))
		if x0 < 0 {
			x0 = 0
		}
		if x1 >= w {
			x1 = w - 1
		}
		for x := x0; x <= x1; x++ {
			blendPixel(img, x, y, col, 1.0)
		}
	}
}

func drawCircleOutlineRGBA(img *image.RGBA, cx, cy, radius float32, col color.NRGBA) {
	steps := int(math.Ceil(2.0 * math.Pi * float64(radius)))
	if steps < 48 {
		steps = 48
	}
	if steps > 1024 {
		steps = 1024
	}
	for i := 0; i < steps; i++ {
		a := float64(i) / float64(steps) * 2.0 * math.Pi
		x := int(math.Round(float64(cx) + float64(radius)*math.Cos(a)))
		y := int(math.Round(float64(cy) + float64(radius)*math.Sin(a)))
		blendPixel(img, x, y, col, 0.9)
	}
}

func radarBLEColor(dark bool) color.NRGBA {
	if !dark {
		return color.NRGBA{R: 0x02, G: 0x84, B: 0xC7, A: 0xFF}
	}
	return color.NRGBA{R: 0x38, G: 0xBD, B: 0xF8, A: 0xFF}
}

func drawDiamond(gtx C, center f32.Point, r float32, col color.NRGBA) {
	var p clip.Path
	p.Begin(gtx.Ops)
	p.MoveTo(f32.Pt(center.X, center.Y-r))
	p.LineTo(f32.Pt(center.X+r, center.Y))
	p.LineTo(f32.Pt(center.X, center.Y+r))
	p.LineTo(f32.Pt(center.X-r, center.Y))
	p.Close()
	paint.FillShape(gtx.Ops, col, clip.Outline{Path: p.End()}.Op())
}

// buildWifiRadarNodes projects visible Wi-Fi APs and Bluetooth BLE gadgets into deterministic
// radar coordinates with anti-overlap angular nudging so co-located emitters remain clickable.
// layerFilter: 0 = Все, 1 = Wi-Fi 2.4 GHz, 2 = Wi-Fi 5/6 GHz, 3 = Bluetooth BLE.
func buildWifiRadarNodes(aps []netcore.WifiAP, bleDevs []netcore.BLEDevice, rep netcore.AirspaceReport, layerFilter int, size image.Point) []wifiRadarNode {
	cx, cy, maxR := radarGeometry(size)
	nodes := make([]wifiRadarNode, 0, len(aps)+len(bleDevs))

	placeNode := func(node wifiRadarNode) {
		angle := node.AngleRad
		for attempt := 0; attempt < 8; attempt++ {
			sx := cx + maxR*node.NormR*float32(math.Cos(angle))
			sy := cy + maxR*node.NormR*float32(math.Sin(angle))
			clash := false
			for _, prev := range nodes {
				dx := prev.ScreenPos.X - sx
				dy := prev.ScreenPos.Y - sy
				if dx*dx+dy*dy < 18*18 {
					clash = true
					break
				}
			}
			if !clash || attempt == 7 {
				node.AngleRad = angle
				node.ScreenPos = f32.Pt(sx, sy)
				nodes = append(nodes, node)
				return
			}
			angle += 0.22
		}
	}

	if layerFilter != 3 {
		for _, ap := range aps {
			if layerFilter == 1 && ap.Band != "2.4 GHz" {
				continue
			}
			if layerFilter == 2 && ap.Band != "5 GHz" && ap.Band != "6 GHz" {
				continue
			}
			dist := netcore.EstimateWifiDistanceMeters(ap.RSSI, ap.FrequencyMHz)
			if dist <= 0 {
				continue
			}
			id := strings.ToUpper(strings.TrimSpace(ap.BSSID))
			th, hasTh := rep.ThreatIDs[id]
			placeNode(wifiRadarNode{
				IsBLE:     false,
				ID:        id,
				AP:        ap,
				DistanceM: dist,
				AngleRad:  netcore.StableRadarAngleRad(ap.BSSID, ap.Channel),
				NormR:     wifiDistToNormRadius(dist),
				IsNew:     rep.NewIDs[id],
				HasThreat: hasTh,
				Threat:    th,
			})
		}
	}

	if layerFilter == 0 || layerFilter == 3 {
		for _, dev := range bleDevs {
			dist := dev.DistanceM
			if dist <= 0 {
				dist = netcore.EstimateBLEDistanceMeters(dev.RSSI, dev.TxPower, dev.HasTxPower)
			}
			if dist <= 0 {
				continue
			}
			id := strings.ToUpper(strings.TrimSpace(dev.Address))
			th, hasTh := rep.ThreatIDs[id]
			placeNode(wifiRadarNode{
				IsBLE:     true,
				ID:        id,
				BLE:       dev,
				DistanceM: dist,
				AngleRad:  netcore.StableRadarAngleRad("ble:"+dev.Address, 7),
				NormR:     wifiDistToNormRadius(dist),
				IsNew:     rep.NewIDs[id],
				HasThreat: hasTh,
				Threat:    th,
			})
		}
	}

	return nodes
}

func hitTestWifiRadarNode(nodes []wifiRadarNode, pos f32.Point, radiusPx float32) int {
	bestIdx := -1
	bestD2 := radiusPx * radiusPx
	for i, n := range nodes {
		dx := n.ScreenPos.X - pos.X
		dy := n.ScreenPos.Y - pos.Y
		d2 := dx*dx + dy*dy
		if d2 <= bestD2 {
			bestD2 = d2
			bestIdx = i
		}
	}
	return bestIdx
}

type finderLaunchRequest struct {
	ID     string
	Source netcore.SignalSource
	Title  string
}

type wifiRadarWidget struct {
	pointerTag     int
	inspectorTag   int
	inspectorRect  image.Rectangle
	filterRect     image.Rectangle
	bgCache        wifiRadarBgCache
	bandFilter     int // 0 = Все, 1 = 2.4 GHz, 2 = 5/6 GHz, 3 = BLE
	bandClicks     [4]widget.Clickable
	selectedID     string
	finderTargetID string
	pendingFinder  *finderLaunchRequest
	hasHover       bool
	hoverPos       f32.Point
	animStart      time.Time
	closeInspBtn   widget.Clickable
	findInspBtn    widget.Clickable
}

func newWifiRadarWidget() *wifiRadarWidget {
	return &wifiRadarWidget{
		animStart: time.Now(),
	}
}

func (w *wifiRadarWidget) layout(gtx C, th *Theme, st *netcore.WifiStatus, ble netcore.BLEStatus, rep netcore.AirspaceReport, liveRunning bool) D {
	p := th.Palette
	size := gtx.Constraints.Max
	if size.X < 240 {
		size.X = 240
	}
	if size.Y < 220 {
		size.Y = 220
	}

	if w.closeInspBtn.Clicked(gtx) {
		w.selectedID = ""
	}

	var aps []netcore.WifiAP
	if st != nil {
		aps = st.APs
	}
	nodes := buildWifiRadarNodes(aps, ble.Devices, rep, w.bandFilter, size)
	cx, cy, maxR := radarGeometry(size)

	r := gtx.Dp(unit.Dp(12))
	outerClip := clip.Rect{Max: size}.Push(gtx.Ops)
	bgArea := clip.Rect{Max: size}.Push(gtx.Ops)
	event.Op(gtx.Ops, &w.pointerTag)

	for {
		ev, ok := gtx.Event(pointer.Filter{
			Target: &w.pointerTag,
			Kinds:  pointer.Press | pointer.Move | pointer.Leave,
		})
		if !ok {
			break
		}
		pe, ok := ev.(pointer.Event)
		if !ok {
			continue
		}
		pt := image.Pt(int(math.Round(float64(pe.Position.X))), int(math.Round(float64(pe.Position.Y))))
		switch pe.Kind {
		case pointer.Move:
			if pt.In(w.inspectorRect) || pt.In(w.filterRect) {
				w.hasHover = false
			} else {
				w.hasHover = true
				w.hoverPos = pe.Position
			}
		case pointer.Leave:
			w.hasHover = false
		case pointer.Press:
			if pe.Buttons.Contain(pointer.ButtonPrimary) {
				// Ignore clicks landing inside floating overlays (inspector card / layer switcher)
				if pt.In(w.inspectorRect) || pt.In(w.filterRect) {
					continue
				}
				if idx := hitTestWifiRadarNode(nodes, pe.Position, float32(gtx.Dp(unit.Dp(18)))); idx >= 0 {
					w.selectedID = nodes[idx].ID
				} else {
					w.selectedID = ""
				}
			}
		}
	}

	// 1. Cached static radar background (1 GPU texture quad)
	bgOp := w.bgCache.getImageOp(size, p.Dark, r, p)
	bgOp.Add(gtx.Ops)
	paint.PaintOp{}.Add(gtx.Ops)
	FillRoundedRect(gtx, size, unit.Dp(12), color.NRGBA{}, p.Border)

	// 2. Smooth rotating radar sweep line while live scan is running (~10 FPS, 1 clip.Path)
	if liveRunning {
		const sweepSec = 4.0
		ang := math.Mod(time.Since(w.animStart).Seconds(), sweepSec) / sweepSec * 2.0 * math.Pi
		ex := cx + maxR*float32(math.Cos(ang))
		ey := cy + maxR*float32(math.Sin(ang))
		var sp clip.Path
		sp.Begin(gtx.Ops)
		sp.MoveTo(f32.Pt(cx, cy))
		sp.LineTo(f32.Pt(ex, ey))
		sweepCol := color.NRGBA{R: p.Accent.R, G: p.Accent.G, B: p.Accent.B, A: 0xAA}
		paint.FillShape(gtx.Ops, sweepCol, clip.Stroke{Path: sp.End(), Width: 2.0}.Op())
		gtx.Execute(op.InvalidateCmd{At: gtx.Now.Add(100 * time.Millisecond)})
	}

	// 3. Distance ring labels (2 м, 5 м, 15 м, 40 м)
	ringLblW := gtx.Dp(unit.Dp(64))
	ringLblH := gtx.Dp(unit.Dp(20))
	for _, rm := range wifiRadarRingsMeters {
		ry := cy - maxR*wifiDistToNormRadius(rm)
		off := op.Offset(image.Pt(int(cx)+gtx.Dp(unit.Dp(5)), int(ry)-ringLblH/2)).Push(gtx.Ops)
		lg := gtx
		lg.Constraints = layout.Constraints{Max: image.Pt(ringLblW, ringLblH)}
		SingleLineMono(lg, th, unit.Sp(9.5), font.Medium, p.TextDim, i18n.Tf("%.0f м", "%.0f m", rm))
		off.Pop()
	}

	// 4. Center "Вы" marker
	centerPt := f32.Pt(cx, cy)
	drawCircle(gtx, centerPt, 11, color.NRGBA{R: p.Accent.R, G: p.Accent.G, B: p.Accent.B, A: 0x35})
	drawCircle(gtx, centerPt, 5.5, p.Accent)
	drawCircle(gtx, centerPt, 2.2, color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF})

	// 5. Plot visible Wi-Fi (circles) and BLE (diamonds) nodes
	hoveredIdx := -1
	if w.hasHover {
		hoveredIdx = hitTestWifiRadarNode(nodes, w.hoverPos, float32(gtx.Dp(unit.Dp(18))))
	}
	mc := getMapThemeColors(p)
	bleCol := radarBLEColor(p.Dark)
	var placedLabels []image.Rectangle
	wifiCnt, bleCnt := 0, 0

	for i, n := range nodes {
		if n.IsBLE {
			bleCnt++
		} else {
			wifiCnt++
		}

		col := p.Green
		if n.HasThreat {
			col = p.Red
		} else if n.IsBLE {
			col = bleCol
			if n.BLE.IsTracker {
				col = p.Red
			}
		} else if n.AP.IsCurrent {
			col = p.Accent
		} else if n.AP.RSSI < -75 {
			col = p.Red
		} else if n.AP.RSSI < -65 {
			col = p.Amber
		}

		selected := w.selectedID != "" && strings.EqualFold(w.selectedID, n.ID)
		isFinderTarget := w.finderTargetID != "" && strings.EqualFold(w.finderTargetID, n.ID)
		hovered := i == hoveredIdx

		if selected || isFinderTarget || (!n.IsBLE && n.AP.IsCurrent) || n.HasThreat {
			lineCol := color.NRGBA{R: col.R, G: col.G, B: col.B, A: 0x88}
			drawDashedPolyline(gtx, []f32.Point{centerPt, n.ScreenPos}, lineCol, 1.5, 4.0, 4.0)
		}

		if isFinderTarget {
			// Double concentric ring around the active Signal Finder target
			drawCircle(gtx, n.ScreenPos, 17, color.NRGBA{R: p.Accent.R, G: p.Accent.G, B: p.Accent.B, A: 0x38})
			drawCircle(gtx, n.ScreenPos, 11.5, color.NRGBA{R: p.Accent.R, G: p.Accent.G, B: p.Accent.B, A: 0x70})
		} else if n.HasThreat {
			drawCircle(gtx, n.ScreenPos, 14, color.NRGBA{R: p.Red.R, G: p.Red.G, B: p.Red.B, A: 0x45})
		} else if n.IsNew {
			drawCircle(gtx, n.ScreenPos, 12, color.NRGBA{R: p.Amber.R, G: p.Amber.G, B: p.Amber.B, A: 0x40})
		}

		if n.IsBLE {
			if selected || hovered {
				drawDiamond(gtx, n.ScreenPos, 11.5, color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xEE})
			}
			drawDiamond(gtx, n.ScreenPos, 7.2, col)
			drawDiamond(gtx, n.ScreenPos, 2.6, color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xEE})
		} else {
			if selected || hovered {
				drawCircle(gtx, n.ScreenPos, 13, color.NRGBA{R: col.R, G: col.G, B: col.B, A: 0x45})
				drawCircle(gtx, n.ScreenPos, 8.5, color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xEE})
			} else if n.AP.IsCurrent {
				drawCircle(gtx, n.ScreenPos, 11, color.NRGBA{R: col.R, G: col.G, B: col.B, A: 0x38})
			}
			dotR := float32(5.5)
			if n.AP.IsCurrent {
				dotR = 6.5
			}
			drawCircle(gtx, n.ScreenPos, dotR, col)
			drawCircle(gtx, n.ScreenPos, 2.0, color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xEE})
		}

		title := n.AP.SSID
		if n.IsBLE {
			title = n.BLE.DisplayTitle()
		}
		if len([]rune(title)) > 15 {
			title = string([]rune(title)[:13]) + ".."
		}
		prefix := ""
		if n.HasThreat {
			prefix = "[!] "
		} else if n.IsNew {
			prefix = "[NEW] "
		}
		lbl := fmt.Sprintf("%s%s · %s", prefix, title, netcore.FormatWifiDistance(n.DistanceM))
		estW := gtx.Dp(unit.Dp(float32(len([]rune(lbl))*6 + 18)))
		estH := gtx.Dp(unit.Dp(22))
		padOff := gtx.Dp(unit.Dp(10))
		edgePad := gtx.Dp(unit.Dp(8))
		topSafe := gtx.Dp(unit.Dp(48))
		botSafe := gtx.Dp(unit.Dp(42))
		lx := int(n.ScreenPos.X) + padOff
		ly := int(n.ScreenPos.Y) - estH/2
		if lx+estW > size.X-edgePad {
			lx = int(n.ScreenPos.X) - estW - padOff
		}
		if ly < topSafe {
			ly = topSafe
		}
		if ly+estH > size.Y-botSafe {
			ly = size.Y - botSafe - estH
		}
		rect := image.Rect(lx, ly, lx+estW, ly+estH)

		overlaps := false
		if !selected && !hovered && (!n.IsBLE && !n.AP.IsCurrent || n.IsBLE) && !n.HasThreat {
			for _, prev := range placedLabels {
				if rect.Overlaps(prev) {
					overlaps = true
					break
				}
			}
		}
		if !overlaps {
			placedLabels = append(placedLabels, rect)
			bdr := mc.LabelBorder
			if selected || (!n.IsBLE && n.AP.IsCurrent) || n.HasThreat || n.IsNew {
				bdr = col
			}
			drawFloatingPillAtRect(gtx, th, image.Pt(lx, ly), lbl, mc.LabelBg, p.Text, bdr)
		}
	}

	// Close background pointer area BEFORE laying out interactive floating controls & inspector card
	// so pointer events on buttons are never stolen or dismissed by the canvas background.
	bgArea.Pop()

	// 6. Floating controls (HiDPI-safe right-first measurement)
	pad10 := gtx.Dp(unit.Dp(10))
	availH := maxInt(1, size.Y-pad10*2)

	trMacro := op.Record(gtx.Ops)
	trGtx := gtx
	trGtx.Constraints = layout.Constraints{Max: image.Pt(maxInt(140, size.X-pad10*2), availH)}
	trDims, _ := SmallSegmentedControl(trGtx, th, []string{i18n.T("Всё", "All"), "2.4", "5/6", "BLE"}, w.bandClicks[:], &w.bandFilter)
	trCall := trMacro.Stop()
	trPos := image.Pt(size.X-trDims.Size.X-pad10, pad10)
	w.filterRect = image.Rectangle{Min: trPos, Max: trPos.Add(trDims.Size)}
	trOff := op.Offset(trPos).Push(gtx.Ops)
	trCall.Add(gtx.Ops)
	trOff.Pop()

	tlMaxW := maxInt(80, size.X-trDims.Size.X-pad10*3)
	tlOff := op.Offset(image.Pt(pad10, pad10)).Push(gtx.Ops)
	tlGtx := gtx
	tlGtx.Constraints = layout.Constraints{Max: image.Pt(tlMaxW, availH)}
	summary := fmt.Sprintf("Wi-Fi: %d · BLE: %d", wifiCnt, bleCnt)
	if liveRunning {
		summary += " · LIVE"
	}
	drawOverlayChip(tlGtx, th, summary, mc.OverlayBg, p.Text, p.BorderStrong)
	tlOff.Pop()

	blMacro := op.Record(gtx.Ops)
	blGtx := gtx
	blGtx.Constraints = layout.Constraints{Max: image.Pt(maxInt(80, size.X-pad10*2), availH)}
	blDims := drawOverlayChip(blGtx, th, i18n.T("Круг = Wi-Fi · Ромб = Bluetooth BLE · дистанция по RSSI · клик = детали", "Circle = Wi-Fi · Diamond = Bluetooth BLE · RSSI distance · click = details"), mc.OverlayBg, p.TextMuted, p.Border)
	blCall := blMacro.Stop()
	blOff := op.Offset(image.Pt(pad10, size.Y-blDims.Size.Y-pad10)).Push(gtx.Ops)
	blCall.Add(gtx.Ops)
	blOff.Pop()

	// Bottom-right inspector card for selected Wi-Fi AP or BLE device
	w.inspectorRect = image.Rectangle{}
	if w.selectedID != "" {
		for _, n := range nodes {
			if strings.EqualFold(n.ID, w.selectedID) {
				w.drawNodeInspector(gtx, th, size, n, mc)
				break
			}
		}
	}

	outerClip.Pop()
	return D{Size: size}
}

func (w *wifiRadarWidget) drawNodeInspector(gtx C, th *Theme, size image.Point, n wifiRadarNode, mc mapThemeColors) {
	p := th.Palette
	cardW := gtx.Dp(unit.Dp(310))
	if cardW > size.X-24 {
		cardW = size.X - 24
	}
	if cardW < 190 {
		return
	}

	var title, line1, line2, line3, line4, line5 string
	if n.IsBLE {
		title = n.BLE.DisplayTitle()
		line1 = fmt.Sprintf("Bluetooth BLE · %s", n.BLE.Class.Label())
		line2 = i18n.Tf("Дистанция: %s (%s)", "Distance: %s (%s)", netcore.FormatWifiDistance(n.DistanceM), netcore.WifiDistanceZone(n.DistanceM))
		txStr := ""
		if n.BLE.HasTxPower {
			txStr = fmt.Sprintf(" · TxPower %d dBm", n.BLE.TxPower)
		}
		line3 = i18n.Tf("Сигнал: %d dBm%s · пакетов: %d", "Signal: %d dBm%s · packets: %d", n.BLE.RSSI, txStr, n.BLE.AdvCount)
		macNote := ""
		if n.BLE.IsRandomAddr {
			macNote = i18n.T(" (случайный)", " (random)")
		}
		line4 = fmt.Sprintf("MAC: %s%s · %s", n.BLE.Address, macNote, fallbackDash(n.BLE.Vendor))
		if len(n.BLE.Services) > 0 {
			line5 = i18n.T("Сервисы BLE: ", "BLE Services: ") + strings.Join(n.BLE.Services, ", ")
		}
	} else {
		title = n.AP.SSID
		if n.AP.IsCurrent {
			title += i18n.T(" (текущая)", " (current)")
		}
		vendor := n.AP.Vendor
		if vendor == "" {
			vendor = netcore.LookupMACVendor(n.AP.BSSID)
		}
		cls := n.AP.DeviceClass.Label()
		if n.AP.DeviceClass == "" {
			cls = netcore.WifiClassRouter.Label()
		}
		line1 = fmt.Sprintf("Wi-Fi · %s", cls)
		if n.AP.DeviceModel != "" {
			line1 += " · " + n.AP.DeviceModel
		}
		line2 = i18n.Tf("Дистанция: %s (%s)", "Distance: %s (%s)", netcore.FormatWifiDistance(n.DistanceM), netcore.WifiDistanceZone(n.DistanceM))
		wStr := ""
		if n.AP.ChannelWidthMHz > 0 {
			wStr = fmt.Sprintf(" · %d MHz", n.AP.ChannelWidthMHz)
		}
		line3 = i18n.Tf("Сигнал: %d%% (%d dBm) · %s Ch %d%s", "Signal: %d%% (%d dBm) · %s Ch %d%s", n.AP.SignalPct, n.AP.RSSI, n.AP.Band, n.AP.Channel, wStr)
		sec := fallbackDash(n.AP.Security)
		if n.AP.WPSEnabled {
			sec += " + WPS"
		}
		line4 = i18n.Tf("Защита: %s · %s · %s", "Security: %s · %s · %s", sec, fallbackDash(vendor), n.AP.PhyType)
		if n.AP.HasQBSS {
			line5 = i18n.Tf("QBSS: клиентов %d · эфир %d%% · BSSID %s", "QBSS: clients %d · util %d%% · BSSID %s", n.AP.StationCount, n.AP.ChannelUtilPct, n.AP.BSSID)
		} else {
			line5 = "BSSID: " + n.AP.BSSID
		}
	}

	if w.findInspBtn.Clicked(gtx) {
		src := netcore.SignalSourceWiFi
		reqTitle := n.AP.SSID
		if n.IsBLE {
			src = netcore.SignalSourceBLE
			reqTitle = n.BLE.DisplayTitle()
		}
		w.pendingFinder = &finderLaunchRequest{
			ID:     n.ID,
			Source: src,
			Title:  reqTitle,
		}
	}

	macro := op.Record(gtx.Ops)
	cgtx := gtx
	cgtx.Constraints = layout.Constraints{Min: image.Pt(cardW, 0), Max: image.Pt(cardW, maxInt(80, size.Y-gtx.Dp(unit.Dp(76))))}
	dims := layout.UniformInset(unit.Dp(10)).Layout(cgtx, func(gtx C) D {
		children := []layout.FlexChild{
			layout.Rigid(func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Flexed(1, func(gtx C) D {
						return SingleLineSans(gtx, th, unit.Sp(12), font.Bold, p.Text, title)
					}),
					layout.Rigid(func(gtx C) D {
						return CompactButton(gtx, th, &w.closeInspBtn, "x", BtnGhost)
					}),
				)
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(3)}.Layout),
			layout.Rigid(func(gtx C) D {
				return SingleLineSans(gtx, th, unit.Sp(10.5), font.Medium, p.TextMuted, line1)
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(3)}.Layout),
			layout.Rigid(func(gtx C) D {
				return SingleLineMono(gtx, th, unit.Sp(10.5), font.Medium, p.Accent, line2)
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(3)}.Layout),
			layout.Rigid(func(gtx C) D {
				return SingleLineMono(gtx, th, unit.Sp(10), font.Normal, p.Text, line3)
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(3)}.Layout),
			layout.Rigid(func(gtx C) D {
				return SingleLineMono(gtx, th, unit.Sp(10), font.Normal, p.TextMuted, line4)
			}),
		}
		if line5 != "" {
			children = append(children,
				layout.Rigid(layout.Spacer{Height: unit.Dp(3)}.Layout),
				layout.Rigid(func(gtx C) D {
					return SingleLineMono(gtx, th, unit.Sp(10), font.Normal, p.TextDim, line5)
				}),
			)
		}
		if n.HasThreat {
			children = append(children,
				layout.Rigid(layout.Spacer{Height: unit.Dp(4)}.Layout),
				layout.Rigid(func(gtx C) D {
					return SingleLineSans(gtx, th, unit.Sp(10.5), font.Bold, p.Red, i18n.T("Угроза: ", "Threat: ")+n.Threat.Title)
				}),
			)
		}
		findLbl := i18n.T("Найти (Пеленгатор)", "Find (Signal Finder)")
		if w.finderTargetID != "" && strings.EqualFold(w.finderTargetID, n.ID) {
			findLbl = i18n.T("Пеленгатор активен", "Finder Active")
		}
		children = append(children,
			layout.Rigid(layout.Spacer{Height: unit.Dp(7)}.Layout),
			layout.Rigid(func(gtx C) D {
				return CompactButton(gtx, th, &w.findInspBtn, findLbl, BtnPrimary)
			}),
		)
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx, children...)
	})
	call := macro.Stop()

	cx := size.X - dims.Size.X - gtx.Dp(unit.Dp(10))
	cy := size.Y - dims.Size.Y - gtx.Dp(unit.Dp(40))
	if cy < gtx.Dp(unit.Dp(48)) {
		cy = gtx.Dp(unit.Dp(48))
	}
	w.inspectorRect = image.Rect(cx, cy, cx+dims.Size.X, cy+dims.Size.Y)
	off := op.Offset(image.Pt(cx, cy)).Push(gtx.Ops)
	inspArea := clip.Rect{Max: dims.Size}.Push(gtx.Ops)
	event.Op(gtx.Ops, &w.inspectorTag)
	bdr := p.BorderStrong
	if n.HasThreat {
		bdr = p.Red
	}
	FillRoundedRect(gtx, dims.Size, unit.Dp(10), mc.OverlayBg, bdr)
	call.Add(gtx.Ops)
	inspArea.Pop()
	off.Pop()
}
