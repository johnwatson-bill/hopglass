package ui

import (
	"image"
	"image/color"
	"math"
	"sort"

	"gioui.org/f32"
	"gioui.org/op/paint"
)

// mapRasterCache rasterizes the static Natural Earth world map (ocean, graticule, 127 land polygons,
// coastlines, and 333 country borders) into a single reusable RGBA bitmap whenever (size, cam, dark,
// cornerRadius) changes. During live MTR animation, drawing the entire world map is a SINGLE GPU
// textured quad (~1.6 MB) instead of 587 separate Pathfinder stencil+intersection FBOs!
type mapRasterCache struct {
	valid   bool
	size    image.Point
	cam     mapCamera
	dark    bool
	radius  int
	pix     []byte
	imgOp   paint.ImageOp
	scanBuf []float32
}

func (c *mapRasterCache) getImageOp(size image.Point, cam mapCamera, dark bool, radius int, mc mapThemeColors) paint.ImageOp {
	if size.X <= 0 || size.Y <= 0 {
		return paint.ImageOp{}
	}
	if c.valid && c.size == size && c.dark == dark && c.radius == radius &&
		math.Abs(float64(c.cam.CenterX-cam.CenterX)) < 1e-6 &&
		math.Abs(float64(c.cam.CenterY-cam.CenterY)) < 1e-6 &&
		math.Abs(float64(c.cam.Zoom-cam.Zoom)) < 1e-6 {
		return c.imgOp
	}

	need := size.X * size.Y * 4
	if cap(c.pix) < need {
		c.pix = make([]byte, need)
	} else {
		c.pix = c.pix[:need]
	}

	// Fresh *image.RGBA header so Gio's textureCache recognizes updated pixels & releases the previous GPU texture
	img := &image.RGBA{
		Pix:    c.pix,
		Stride: size.X * 4,
		Rect:   image.Rectangle{Max: size},
	}

	c.rasterize(img, cam, radius, mc)

	op := paint.NewImageOp(img)
	op.Filter = paint.FilterNearest
	c.imgOp = op
	c.size = size
	c.cam = cam
	c.dark = dark
	c.radius = radius
	c.valid = true
	return c.imgOp
}

func (c *mapRasterCache) rasterize(img *image.RGBA, cam mapCamera, radius int, mc mapThemeColors) {
	w, h := img.Rect.Dx(), img.Rect.Dy()
	size := img.Rect.Max

	// 1. Fast fill ocean background
	fillRGBA(img, mc.Ocean)

	// 2. Subtle graticule grid (30° meridians & parallels)
	for lon := -150.0; lon <= 150.0; lon += 30.0 {
		nx, _ := ProjectMercator(0, lon)
		x := int(math.Round(float64(cam.worldToScreen(nx, 0.5, size).X)))
		if x >= 0 && x < w {
			drawVLineBlend(img, x, 0, h-1, mc.Grid)
		}
	}
	for lat := -60.0; lat <= 60.0; lat += 30.0 {
		_, ny := ProjectMercator(lat, 0)
		y := int(math.Round(float64(cam.worldToScreen(0.5, ny, size).Y)))
		if y >= 0 && y < h {
			drawHLineBlend(img, 0, w-1, y, mc.Grid)
		}
	}

	// 3. Natural Earth 110m vector land polygons + coastlines + country borders
	geom := loadWorldMapGeometry()
	if geom.Err == nil {
		minWX, minWY := cam.screenToWorld(f32.Pt(-20, -20), size)
		maxWX, maxWY := cam.screenToWorld(f32.Pt(float32(w)+20, float32(h)+20), size)

		var screenPts [][2]float32
		for _, poly := range geom.Land {
			if poly.MaxX < minWX || poly.MinX > maxWX || poly.MaxY < minWY || poly.MinY > maxWY {
				continue
			}
			n := len(poly.Points)
			if n < 3 {
				continue
			}
			if cap(screenPts) < n {
				screenPts = make([][2]float32, n)
			} else {
				screenPts = screenPts[:n]
			}
			minY, maxY := float32(h), float32(-1)
			for i, pt := range poly.Points {
				sp := cam.worldToScreen(pt.X, pt.Y, size)
				screenPts[i] = [2]float32{sp.X, sp.Y}
				if sp.Y < minY {
					minY = sp.Y
				}
				if sp.Y > maxY {
					maxY = sp.Y
				}
			}
			c.fillPolygonScanline(img, screenPts, minY, maxY, mc.LandFill)
			for i := 0; i < n; i++ {
				j := (i + 1) % n
				drawLineBlend(img, screenPts[i][0], screenPts[i][1], screenPts[j][0], screenPts[j][1], mc.LandStroke)
			}
		}

		for _, line := range geom.Borders {
			if line.MaxX < minWX || line.MinX > maxWX || line.MaxY < minWY || line.MinY > maxWY {
				continue
			}
			n := len(line.Points)
			if n < 2 {
				continue
			}
			prev := cam.worldToScreen(line.Points[0].X, line.Points[0].Y, size)
			for i := 1; i < n; i++ {
				cur := cam.worldToScreen(line.Points[i].X, line.Points[i].Y, size)
				drawLineBlend(img, prev.X, prev.Y, cur.X, cur.Y, mc.BorderLine)
				prev = cur
			}
		}
	}

	// 4. Crisp 1px border & anti-aliased rounded corners baked right into the texture
	if radius > 0 {
		applyRoundedCornerMask(img, radius)
	}
}

func fillRGBA(img *image.RGBA, col color.NRGBA) {
	w, h := img.Rect.Dx(), img.Rect.Dy()
	if w <= 0 || h <= 0 {
		return
	}
	r, g, b, a := premulNRGBA(col)
	row := img.Pix[:w*4]
	for x := 0; x < w; x++ {
		off := x * 4
		row[off+0] = r
		row[off+1] = g
		row[off+2] = b
		row[off+3] = a
	}
	for y := 1; y < h; y++ {
		copy(img.Pix[y*img.Stride:y*img.Stride+w*4], row)
	}
}

func premulNRGBA(c color.NRGBA) (r, g, b, a uint8) {
	if c.A == 0xFF {
		return c.R, c.G, c.B, 0xFF
	}
	if c.A == 0 {
		return 0, 0, 0, 0
	}
	af := uint32(c.A)
	return uint8((uint32(c.R)*af + 127) / 255),
		uint8((uint32(c.G)*af + 127) / 255),
		uint8((uint32(c.B)*af + 127) / 255),
		c.A
}

func blendPixel(img *image.RGBA, x, y int, col color.NRGBA, cov float32) {
	w, h := img.Rect.Dx(), img.Rect.Dy()
	if x < 0 || y < 0 || x >= w || y >= h || cov <= 0 {
		return
	}
	sa := uint32(math.Round(float64(col.A) * float64(cov)))
	if sa == 0 {
		return
	}
	if sa > 255 {
		sa = 255
	}
	off := y*img.Stride + x*4
	if sa == 255 {
		img.Pix[off+0] = col.R
		img.Pix[off+1] = col.G
		img.Pix[off+2] = col.B
		img.Pix[off+3] = 255
		return
	}
	inv := 255 - sa
	img.Pix[off+0] = uint8((uint32(col.R)*sa + uint32(img.Pix[off+0])*inv + 127) / 255)
	img.Pix[off+1] = uint8((uint32(col.G)*sa + uint32(img.Pix[off+1])*inv + 127) / 255)
	img.Pix[off+2] = uint8((uint32(col.B)*sa + uint32(img.Pix[off+2])*inv + 127) / 255)
	img.Pix[off+3] = uint8(sa + (uint32(img.Pix[off+3])*inv+127)/255)
}

func drawHLineBlend(img *image.RGBA, x0, x1, y int, col color.NRGBA) {
	w, h := img.Rect.Dx(), img.Rect.Dy()
	if y < 0 || y >= h {
		return
	}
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

func drawVLineBlend(img *image.RGBA, x, y0, y1 int, col color.NRGBA) {
	w, h := img.Rect.Dx(), img.Rect.Dy()
	if x < 0 || x >= w {
		return
	}
	if y0 < 0 {
		y0 = 0
	}
	if y1 >= h {
		y1 = h - 1
	}
	for y := y0; y <= y1; y++ {
		blendPixel(img, x, y, col, 1.0)
	}
}

// drawLineBlend draws a crisp line with simple 2-pixel vertical/horizontal anti-aliasing.
func drawLineBlend(img *image.RGBA, x0, y0, x1, y1 float32, col color.NRGBA) {
	w, h := float32(img.Rect.Dx()), float32(img.Rect.Dy())
	if (x0 < -2 && x1 < -2) || (x0 > w+2 && x1 > w+2) || (y0 < -2 && y1 < -2) || (y0 > h+2 && y1 > h+2) {
		return
	}
	dx := x1 - x0
	dy := y1 - y0
	adx := float32(math.Abs(float64(dx)))
	ady := float32(math.Abs(float64(dy)))
	steps := adx
	if ady > steps {
		steps = ady
	}
	if steps < 0.5 {
		blendPixel(img, int(math.Round(float64(x0))), int(math.Round(float64(y0))), col, 1.0)
		return
	}
	n := int(math.Ceil(float64(steps)))
	if n > 4096 {
		n = 4096
	}
	sx := dx / float32(n)
	sy := dy / float32(n)
	x, y := x0, y0
	for i := 0; i <= n; i++ {
		blendPixel(img, int(math.Round(float64(x))), int(math.Round(float64(y))), col, 0.85)
		x += sx
		y += sy
	}
}

func (c *mapRasterCache) fillPolygonScanline(img *image.RGBA, pts [][2]float32, minYF, maxYF float32, col color.NRGBA) {
	w, h := img.Rect.Dx(), img.Rect.Dy()
	yStart := int(math.Floor(float64(minYF)))
	yEnd := int(math.Ceil(float64(maxYF)))
	if yStart < 0 {
		yStart = 0
	}
	if yEnd >= h {
		yEnd = h - 1
	}
	if yStart > yEnd {
		return
	}

	r, g, b, a := premulNRGBA(col)
	opaque := col.A == 0xFF
	n := len(pts)

	for y := yStart; y <= yEnd; y++ {
		sy := float32(y) + 0.5
		xs := c.scanBuf[:0]
		j := n - 1
		for i := 0; i < n; i++ {
			yi, yj := pts[i][1], pts[j][1]
			if (yi < sy && yj >= sy) || (yj < sy && yi >= sy) {
				xi, xj := pts[i][0], pts[j][0]
				x := xi + (sy-yi)/(yj-yi)*(xj-xi)
				xs = append(xs, x)
			}
			j = i
		}
		if len(xs) < 2 {
			continue
		}
		sort.Slice(xs, func(a, b int) bool { return xs[a] < xs[b] })
		c.scanBuf = xs
		rowOff := y * img.Stride
		for k := 0; k+1 < len(xs); k += 2 {
			x0 := int(math.Ceil(float64(xs[k] - 0.5)))
			x1 := int(math.Floor(float64(xs[k+1] - 0.5)))
			if x0 < 0 {
				x0 = 0
			}
			if x1 >= w {
				x1 = w - 1
			}
			if x0 > x1 {
				continue
			}
			if opaque {
				for x := x0; x <= x1; x++ {
					off := rowOff + x*4
					img.Pix[off+0] = r
					img.Pix[off+1] = g
					img.Pix[off+2] = b
					img.Pix[off+3] = a
				}
			} else {
				for x := x0; x <= x1; x++ {
					blendPixel(img, x, y, col, 1.0)
				}
			}
		}
	}
}

func applyRoundedCornerMask(img *image.RGBA, radius int) {
	w, h := img.Rect.Dx(), img.Rect.Dy()
	if radius <= 0 || w < radius*2 || h < radius*2 {
		return
	}
	rf := float64(radius)
	// Mask all 4 corners smoothly using distance to corner circle center
	for dy := 0; dy < radius; dy++ {
		for dx := 0; dx < radius; dx++ {
			dist := math.Hypot(rf-0.5-float64(dx), rf-0.5-float64(dy))
			if dist <= rf-0.5 {
				continue
			}
			cov := 0.0
			if dist < rf+0.5 {
				cov = rf + 0.5 - dist
			}
			corners := [4][2]int{
				{dx, dy},
				{w - 1 - dx, dy},
				{dx, h - 1 - dy},
				{w - 1 - dx, h - 1 - dy},
			}
			for _, pt := range corners {
				off := pt[1]*img.Stride + pt[0]*4
				if cov <= 0 {
					img.Pix[off+0] = 0
					img.Pix[off+1] = 0
					img.Pix[off+2] = 0
					img.Pix[off+3] = 0
				} else {
					img.Pix[off+0] = uint8(float64(img.Pix[off+0]) * cov)
					img.Pix[off+1] = uint8(float64(img.Pix[off+1]) * cov)
					img.Pix[off+2] = uint8(float64(img.Pix[off+2]) * cov)
					img.Pix[off+3] = uint8(float64(img.Pix[off+3]) * cov)
				}
			}
		}
	}
}
