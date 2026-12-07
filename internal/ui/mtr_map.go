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

const (
	mapMinZoom        = 0.90
	mapMaxZoom        = 16.0
	mapClusterDeg     = 0.25 // ~25 km clustering radius so same-city hops never overlap
	mapDefaultCenterX = 0.54 // ~14°E (Europe / Russia / Atlantic overview)
	mapDefaultCenterY = 0.34 // ~48°N
	mapDefaultZoom    = 1.15
)

type mapCamera struct {
	CenterX float32
	CenterY float32
	Zoom    float32
}

func defaultMapCamera() mapCamera {
	return mapCamera{
		CenterX: mapDefaultCenterX,
		CenterY: mapDefaultCenterY,
		Zoom:    mapDefaultZoom,
	}
}

func (c *mapCamera) clamp() {
	if c.Zoom < mapMinZoom {
		c.Zoom = mapMinZoom
	}
	if c.Zoom > mapMaxZoom {
		c.Zoom = mapMaxZoom
	}
	if c.CenterX < 0.02 {
		c.CenterX = 0.02
	} else if c.CenterX > 0.98 {
		c.CenterX = 0.98
	}
	if c.CenterY < 0.08 {
		c.CenterY = 0.08
	} else if c.CenterY > 0.92 {
		c.CenterY = 0.92
	}
}

func (c mapCamera) worldToScreen(nx, ny float32, size image.Point) f32.Point {
	scale := float32(size.X) * c.Zoom
	sx := float32(size.X)*0.5 + (nx-c.CenterX)*scale
	sy := float32(size.Y)*0.5 + (ny-c.CenterY)*scale
	return f32.Pt(sx, sy)
}

func (c mapCamera) screenToWorld(pos f32.Point, size image.Point) (nx, ny float32) {
	if size.X <= 0 || c.Zoom <= 0 {
		return c.CenterX, c.CenterY
	}
	scale := float32(size.X) * c.Zoom
	nx = c.CenterX + (pos.X-float32(size.X)*0.5)/scale
	ny = c.CenterY + (pos.Y-float32(size.Y)*0.5)/scale
	return nx, ny
}

func (c *mapCamera) zoomAt(factor float32, anchor f32.Point, size image.Point) {
	if size.X <= 0 || size.Y <= 0 {
		return
	}
	wx, wy := c.screenToWorld(anchor, size)
	c.Zoom *= factor
	c.clamp()
	scale := float32(size.X) * c.Zoom
	c.CenterX = wx - (anchor.X-float32(size.X)*0.5)/scale
	c.CenterY = wy - (anchor.Y-float32(size.Y)*0.5)/scale
	c.clamp()
}

// mapHopNode is a single geolocated point in the ordered MTR path (Home or TTL hop).
type mapHopNode struct {
	IsHome bool
	TTL    int // 0 for Home
	Lat    float64
	Lon    float64
	NX     float32
	NY     float32
	Hop    netcore.HopStats
	Home   netcore.HomeLocation
}

// mapCluster groups co-located hops (same city/point) into a single interactive marker on the map.
type mapCluster struct {
	NX            float32
	NY            float32
	Lat           float64
	Lon           float64
	IsHome        bool
	IsDest        bool
	Hops          []netcore.HopStats
	Home          netcore.HomeLocation
	Label         string
	Health        int // 0=ok, 1=warn, 2=crit
	HasSoLAnomaly bool
	WorstSoL      netcore.SpeedOfLightVerdict
	ScreenPos     f32.Point
}

// mapArc represents one directed geodesic hop transition between two distinct locations.
type mapArc struct {
	From          mapHopNode
	To            mapHopNode
	DistKm        float64
	Health        int // 0=ok, 1=warn, 2=crit
	IsDest        bool
	SoL           netcore.SpeedOfLightVerdict
	Polylines     [][][2]float64
	IsLongJump    bool
	HiddenByFocus bool
}

type builtMapRoute struct {
	Nodes          []mapHopNode
	Clusters       []mapCluster
	Arcs           []mapArc
	TotalDistKm    float64
	LongJumpArcIdx int // -1 if no >4500km jump
	SoLAnomalies   int
}

func hopHealthLevel(h netcore.HopStats) int {
	if h.Sent > 0 && (h.LossPct > 20.0 || h.Recv == 0) {
		return 2
	}
	if (h.Sent > 0 && h.LossPct > 5.0) || h.LastMs >= 80.0 {
		return 1
	}
	return 0
}

// buildMapRoute extracts ordered geolocated nodes, geodesic arcs, clusters, and long-jump info
// from an MTRSnapshot. Pure function (deterministic, unit-tested).
func buildMapRoute(snap netcore.MTRSnapshot, localFocus bool) builtMapRoute {
	var route builtMapRoute
	route.LongJumpArcIdx = -1

	if snap.Home.HasCoords && !snap.Home.IsFallback {
		nx, ny := ProjectMercator(snap.Home.Latitude, snap.Home.Longitude)
		route.Nodes = append(route.Nodes, mapHopNode{
			IsHome: true,
			TTL:    0,
			Lat:    snap.Home.Latitude,
			Lon:    snap.Home.Longitude,
			NX:     nx,
			NY:     ny,
			Home:   snap.Home,
		})
	}

	for _, h := range snap.Hops {
		if !h.Geo.HasCoords {
			continue
		}
		nx, ny := ProjectMercator(h.Geo.Latitude, h.Geo.Longitude)
		route.Nodes = append(route.Nodes, mapHopNode{
			IsHome: false,
			TTL:    h.TTL,
			Lat:    h.Geo.Latitude,
			Lon:    h.Geo.Longitude,
			NX:     nx,
			NY:     ny,
			Hop:    h,
		})
		if h.SpeedOfLight == netcore.SoLDoubtful || h.SpeedOfLight == netcore.SoLImpossible {
			route.SoLAnomalies++
		}
	}

	// Build geodesic arcs between consecutive nodes
	for i := 0; i+1 < len(route.Nodes); i++ {
		from := route.Nodes[i]
		to := route.Nodes[i+1]
		dist := netcore.HaversineKm(from.Lat, from.Lon, to.Lat, to.Lon)
		if dist < 2.0 {
			continue
		}
		route.TotalDistKm += dist
		steps := int(dist / 220.0)
		if steps < 10 {
			steps = 10
		}
		if steps > 40 {
			steps = 40
		}
		isLong := dist > netcore.LongJumpThresholdKm
		arc := mapArc{
			From:       from,
			To:         to,
			DistKm:     dist,
			Health:     hopHealthLevel(to.Hop),
			IsDest:     to.Hop.Reached,
			SoL:        to.Hop.SpeedOfLight,
			Polylines:  netcore.GreatCircleSegments(from.Lat, from.Lon, to.Lat, to.Lon, steps),
			IsLongJump: isLong,
		}
		if isLong && route.LongJumpArcIdx == -1 {
			route.LongJumpArcIdx = len(route.Arcs)
		}
		route.Arcs = append(route.Arcs, arc)
	}

	if localFocus && route.LongJumpArcIdx >= 0 {
		for i := route.LongJumpArcIdx + 1; i < len(route.Arcs); i++ {
			route.Arcs[i].HiddenByFocus = true
		}
	}

	// Cluster nearby nodes so markers/labels never stack on top of each other
	for _, n := range route.Nodes {
		merged := false
		for i := range route.Clusters {
			c := &route.Clusters[i]
			if math.Abs(c.Lat-n.Lat) <= mapClusterDeg && math.Abs(c.Lon-n.Lon) <= mapClusterDeg {
				if n.IsHome {
					c.IsHome = true
					c.Home = n.Home
				} else {
					c.Hops = append(c.Hops, n.Hop)
					if n.Hop.Reached {
						c.IsDest = true
					}
					if hl := hopHealthLevel(n.Hop); hl > c.Health {
						c.Health = hl
					}
					if n.Hop.SpeedOfLight == netcore.SoLImpossible {
						c.HasSoLAnomaly = true
						c.WorstSoL = netcore.SoLImpossible
					} else if n.Hop.SpeedOfLight == netcore.SoLDoubtful && c.WorstSoL != netcore.SoLImpossible {
						c.HasSoLAnomaly = true
						c.WorstSoL = netcore.SoLDoubtful
					}
				}
				merged = true
				break
			}
		}
		if !merged {
			cl := mapCluster{
				NX:     n.NX,
				NY:     n.NY,
				Lat:    n.Lat,
				Lon:    n.Lon,
				IsHome: n.IsHome,
				Home:   n.Home,
			}
			if !n.IsHome {
				cl.Hops = []netcore.HopStats{n.Hop}
				cl.IsDest = n.Hop.Reached
				cl.Health = hopHealthLevel(n.Hop)
				if n.Hop.SpeedOfLight == netcore.SoLImpossible || n.Hop.SpeedOfLight == netcore.SoLDoubtful {
					cl.HasSoLAnomaly = true
					cl.WorstSoL = n.Hop.SpeedOfLight
				}
			}
			route.Clusters = append(route.Clusters, cl)
		}
	}

	for i := range route.Clusters {
		route.Clusters[i].Label = formatClusterLabel(route.Clusters[i])
	}

	return route
}

func formatClusterLabel(c mapCluster) string {
	place := ""
	if len(c.Hops) > 0 {
		place = c.Hops[len(c.Hops)-1].Geo.CityOrCountry()
	}
	if place == "" && c.IsHome {
		if c.Home.City != "" {
			place = c.Home.City
			if c.Home.CountryCode != "" {
				place += ", " + c.Home.CountryCode
			}
		} else if c.Home.CountryCode != "" {
			place = c.Home.CountryCode
		}
	}

	if c.IsHome && len(c.Hops) == 0 {
		if place != "" {
			return i18n.T("Дом", "Home") + " · " + place
		}
		return i18n.T("Дом", "Home")
	}
	var prefix string
	if len(c.Hops) == 1 {
		prefix = fmt.Sprintf("#%d", c.Hops[0].TTL)
	} else if len(c.Hops) > 1 {
		prefix = fmt.Sprintf("#%d-%d", c.Hops[0].TTL, c.Hops[len(c.Hops)-1].TTL)
	}
	if c.IsHome {
		prefix = i18n.T("Дом", "Home") + "/" + prefix
	}
	if place != "" {
		return prefix + " " + place
	}
	return prefix
}

// fitCameraToRoute computes an ideal camera framing for the active route (respecting localFocus).
func fitCameraToRoute(route builtMapRoute, size image.Point, localFocus bool) mapCamera {
	if len(route.Nodes) == 0 || size.X <= 0 || size.Y <= 0 {
		return defaultMapCamera()
	}

	pts := make([]mapVec2, 0, len(route.Nodes))
	if localFocus && route.LongJumpArcIdx >= 0 {
		// Frame only nodes up to the departure point of the transoceanic jump
		cutoffTTL := route.Arcs[route.LongJumpArcIdx].From.TTL
		cutoffHome := route.Arcs[route.LongJumpArcIdx].From.IsHome
		for _, n := range route.Nodes {
			pts = append(pts, mapVec2{X: n.NX, Y: n.NY})
			if (cutoffHome && n.IsHome) || (!cutoffHome && !n.IsHome && n.TTL == cutoffTTL) {
				break
			}
		}
	} else {
		for _, n := range route.Nodes {
			pts = append(pts, mapVec2{X: n.NX, Y: n.NY})
		}
	}

	if len(pts) == 0 {
		return defaultMapCamera()
	}

	minX, minY := pts[0].X, pts[0].Y
	maxX, maxY := pts[0].X, pts[0].Y
	for _, pt := range pts[1:] {
		if pt.X < minX {
			minX = pt.X
		}
		if pt.Y < minY {
			minY = pt.Y
		}
		if pt.X > maxX {
			maxX = pt.X
		}
		if pt.Y > maxY {
			maxY = pt.Y
		}
	}

	// Handle wide antimeridian-spanning routes gracefully by zooming out to world view
	spanX := maxX - minX
	spanY := maxY - minY
	if spanX > 0.65 {
		cam := mapCamera{CenterX: 0.5, CenterY: (minY + maxY) * 0.5, Zoom: 1.0}
		cam.clamp()
		return cam
	}

	if spanX < 0.04 {
		spanX = 0.04
	}
	if spanY < 0.03 {
		spanY = 0.03
	}

	// Leave generous margins for floating controls, legend, and labels
	availW := float32(size.X) * 0.72
	availH := float32(size.Y) * 0.62
	if availW < 60 {
		availW = 60
	}
	if availH < 40 {
		availH = 40
	}
	zoomX := availW / (spanX * float32(size.X))
	zoomY := availH / (spanY * float32(size.X))
	zoom := zoomX
	if zoomY < zoom {
		zoom = zoomY
	}
	if zoom > 9.0 {
		zoom = 9.0
	}
	cam := mapCamera{
		CenterX: (minX + maxX) * 0.5,
		CenterY: (minY + maxY) * 0.5,
		Zoom:    zoom,
	}
	cam.clamp()
	return cam
}

// hitTestCluster returns the index of the closest cluster within radiusPx of pos, or -1.
func hitTestCluster(clusters []mapCluster, pos f32.Point, radiusPx float32) int {
	bestIdx := -1
	bestDistSq := radiusPx * radiusPx
	for i, cl := range clusters {
		dx := cl.ScreenPos.X - pos.X
		dy := cl.ScreenPos.Y - pos.Y
		d2 := dx*dx + dy*dy
		if d2 <= bestDistSq {
			bestDistSq = d2
			bestIdx = i
		}
	}
	return bestIdx
}

// mtrMapWidget holds interactive camera, pointer, selection, and animation state for the MTR route map.
type mtrMapWidget struct {
	pointerTag int
	cam        mapCamera
	autoFit    bool
	localFocus bool

	// Selected node: -1 = none, 0 = Home, >0 = Hop TTL
	selectedTTL int

	// Pointer interaction state
	dragging       bool
	dragMoved      bool
	dragStartPos   f32.Point
	dragStartCam   mapCamera
	hasHover       bool
	hoverPos       f32.Point
	animStart      time.Time
	lastRouteCount int
	raster         mapRasterCache

	// Floating toolbar buttons
	zoomInBtn       widget.Clickable
	zoomOutBtn      widget.Clickable
	autoFitBtn      widget.Clickable
	localFocusBtn   widget.Clickable
	closeInspectBtn widget.Clickable
}

func newMTRMapWidget() *mtrMapWidget {
	return &mtrMapWidget{
		cam:         defaultMapCamera(),
		autoFit:     true,
		selectedTTL: -1,
		animStart:   time.Now(),
	}
}

func (m *mtrMapWidget) selectHop(ttl int) {
	m.selectedTTL = ttl
}

func (m *mtrMapWidget) resetView() {
	m.autoFit = true
	m.localFocus = false
	m.selectedTTL = -1
	m.cam = defaultMapCamera()
}

type mapThemeColors struct {
	Ocean       color.NRGBA
	Grid        color.NRGBA
	LandFill    color.NRGBA
	LandStroke  color.NRGBA
	BorderLine  color.NRGBA
	LabelBg     color.NRGBA
	LabelBorder color.NRGBA
	OverlayBg   color.NRGBA
}

func getMapThemeColors(p Palette) mapThemeColors {
	if p.Dark {
		return mapThemeColors{
			Ocean:       color.NRGBA{R: 0x0C, G: 0x10, B: 0x19, A: 0xFF},
			Grid:        color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0x0C},
			LandFill:    color.NRGBA{R: 0x1D, G: 0x23, B: 0x30, A: 0xFF},
			LandStroke:  color.NRGBA{R: 0x35, G: 0x40, B: 0x55, A: 0xFF},
			BorderLine:  color.NRGBA{R: 0x29, G: 0x32, B: 0x44, A: 0xC0},
			LabelBg:     color.NRGBA{R: 0x12, G: 0x15, B: 0x1E, A: 0xDE},
			LabelBorder: color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0x24},
			OverlayBg:   color.NRGBA{R: 0x16, G: 0x19, B: 0x22, A: 0xEC},
		}
	}
	return mapThemeColors{
		Ocean:       color.NRGBA{R: 0xE6, G: 0xEE, B: 0xF8, A: 0xFF},
		Grid:        color.NRGBA{R: 0x0F, G: 0x17, B: 0x2A, A: 0x0E},
		LandFill:    color.NRGBA{R: 0xFA, G: 0xFB, B: 0xFD, A: 0xFF},
		LandStroke:  color.NRGBA{R: 0xBD, G: 0xC8, B: 0xD9, A: 0xFF},
		BorderLine:  color.NRGBA{R: 0xD8, G: 0xE0, B: 0xEC, A: 0xDD},
		LabelBg:     color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xE8},
		LabelBorder: color.NRGBA{R: 0x0F, G: 0x17, B: 0x2A, A: 0x22},
		OverlayBg:   color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xF2},
	}
}

func (m *mtrMapWidget) layout(gtx C, th *Theme, snap netcore.MTRSnapshot, privacyMode bool) D {
	p := th.Palette
	mc := getMapThemeColors(p)
	size := gtx.Constraints.Max
	if size.X < 200 {
		size.X = 200
	}
	if size.Y < 160 {
		size.Y = 160
	}

	route := buildMapRoute(snap, m.localFocus)
	if route.LongJumpArcIdx < 0 && m.localFocus {
		m.localFocus = false
	}

	// Process toolbar buttons first
	if m.zoomInBtn.Clicked(gtx) {
		m.autoFit = false
		m.cam.zoomAt(1.35, f32.Pt(float32(size.X)*0.5, float32(size.Y)*0.5), size)
	}
	if m.zoomOutBtn.Clicked(gtx) {
		m.autoFit = false
		m.cam.zoomAt(1.0/1.35, f32.Pt(float32(size.X)*0.5, float32(size.Y)*0.5), size)
	}
	if m.autoFitBtn.Clicked(gtx) {
		m.autoFit = true
	}
	if m.localFocusBtn.Clicked(gtx) {
		m.localFocus = !m.localFocus
		m.autoFit = true
		route = buildMapRoute(snap, m.localFocus)
	}
	if m.closeInspectBtn.Clicked(gtx) {
		m.selectedTTL = -1
	}

	if m.autoFit {
		m.cam = fitCameraToRoute(route, size, m.localFocus)
	} else if len(route.Nodes) > 0 && m.lastRouteCount == 0 {
		m.autoFit = true
		m.cam = fitCameraToRoute(route, size, m.localFocus)
	}
	m.lastRouteCount = len(route.Nodes)

	// Project cluster screen positions before pointer handling for accurate click hit-testing
	for i := range route.Clusters {
		route.Clusters[i].ScreenPos = m.cam.worldToScreen(route.Clusters[i].NX, route.Clusters[i].NY, size)
	}

	// Use fast hardware rectangular scissor clip (ZERO Gio clipTypeIntersection FBOs!)
	// Rounded corners are baked directly into the cached raster map texture.
	r := gtx.Dp(unit.Dp(12))
	mapClip := clip.Rect{Max: size}.Push(gtx.Ops)

	// Register canvas pointer target BEFORE overlays so floating buttons take priority
	event.Op(gtx.Ops, &m.pointerTag)
	if m.dragging {
		pointer.CursorGrabbing.Add(gtx.Ops)
	} else {
		pointer.CursorGrab.Add(gtx.Ops)
	}

	m.handlePointerEvents(gtx, size, route.Clusters)

	// Re-project cluster screen positions after pointer zoom/pan so markers stay locked to arcs on this frame
	for i := range route.Clusters {
		route.Clusters[i].ScreenPos = m.cam.worldToScreen(route.Clusters[i].NX, route.Clusters[i].NY, size)
	}

	// Layer 1 & 2: Single cached RGBA texture for ocean + graticule + 127 land polygons + 333 country borders
	geom := loadWorldMapGeometry()
	imgOp := m.raster.getImageOp(size, m.cam, p.Dark, r, mc)
	imgOp.Add(gtx.Ops)
	paint.PaintOp{}.Add(gtx.Ops)

	// Subtle crisp 1px outer frame border
	FillRoundedRect(gtx, size, unit.Dp(12), color.NRGBA{}, p.Border)

	// Layer 3: Geodesic route arcs + long-jump edge callout
	animPath := m.drawRouteArcs(gtx, th, size, route, mc)

	// Layer 4: Live animated packet pulse along route (only while trace is running, ~11 FPS for cool GPU!)
	if snap.Running && len(animPath) >= 2 {
		m.drawPacketPulse(gtx, p, animPath)
		gtx.Execute(op.InvalidateCmd{At: gtx.Now.Add(90 * time.Millisecond)})
	}

	// Layer 5: Hop clusters, markers, labels, and hover tooltip
	hoveredIdx := -1
	if m.hasHover && !m.dragging {
		hoveredIdx = hitTestCluster(route.Clusters, m.hoverPos, float32(gtx.Dp(unit.Dp(18))))
	}
	m.drawClusters(gtx, th, size, route, mc, hoveredIdx, privacyMode)

	// Layer 6: Floating UI Overlays (summary pill, zoom/focus controls, legend, hop inspector)
	m.drawOverlays(gtx, th, size, snap, route, mc, privacyMode, geom.Err)

	mapClip.Pop()
	return D{Size: size}
}

func (m *mtrMapWidget) handlePointerEvents(gtx C, size image.Point, clusters []mapCluster) {
	for {
		ev, ok := gtx.Event(pointer.Filter{
			Target:  &m.pointerTag,
			Kinds:   pointer.Press | pointer.Drag | pointer.Release | pointer.Cancel | pointer.Move | pointer.Leave | pointer.Scroll,
			ScrollY: pointer.ScrollRange{Min: -1000, Max: 1000},
		})
		if !ok {
			break
		}
		pe, ok := ev.(pointer.Event)
		if !ok {
			continue
		}
		switch pe.Kind {
		case pointer.Move:
			m.hasHover = true
			m.hoverPos = pe.Position
		case pointer.Leave:
			m.hasHover = false
		case pointer.Press:
			if pe.Buttons.Contain(pointer.ButtonPrimary) {
				m.dragging = true
				m.dragMoved = false
				m.dragStartPos = pe.Position
				m.dragStartCam = m.cam
			}
		case pointer.Drag:
			if m.dragging {
				dx := pe.Position.X - m.dragStartPos.X
				dy := pe.Position.Y - m.dragStartPos.Y
				if dx*dx+dy*dy > 16 {
					m.dragMoved = true
					m.autoFit = false
				}
				if m.dragMoved && size.X > 0 {
					scale := float32(size.X) * m.dragStartCam.Zoom
					m.cam.CenterX = m.dragStartCam.CenterX - dx/scale
					m.cam.CenterY = m.dragStartCam.CenterY - dy/scale
					m.cam.clamp()
				}
			}
		case pointer.Release:
			if m.dragging {
				wasClick := !m.dragMoved
				m.dragging = false
				if wasClick {
					hit := hitTestCluster(clusters, pe.Position, float32(gtx.Dp(unit.Dp(18))))
					if hit >= 0 {
						m.selectCluster(clusters[hit])
					} else {
						m.selectedTTL = -1
					}
				}
			}
		case pointer.Cancel:
			m.dragging = false
		case pointer.Scroll:
			if pe.Scroll.Y != 0 {
				m.autoFit = false
				factor := float32(1.18)
				if pe.Scroll.Y > 0 {
					factor = 1.0 / 1.18
				}
				m.cam.zoomAt(factor, pe.Position, size)
			}
		}
	}
}

func (m *mtrMapWidget) selectCluster(cl mapCluster) {
	if len(cl.Hops) == 0 {
		if cl.IsHome {
			m.selectedTTL = 0
		}
		return
	}
	// Cycle through hops in multi-hop clusters on repeated click
	for i, h := range cl.Hops {
		if h.TTL == m.selectedTTL {
			next := cl.Hops[(i+1)%len(cl.Hops)]
			m.selectedTTL = next.TTL
			return
		}
	}
	m.selectedTTL = cl.Hops[0].TTL
}

func (m *mtrMapWidget) arcColor(p Palette, arc mapArc) color.NRGBA {
	if arc.SoL == netcore.SoLImpossible {
		return p.Red
	}
	if arc.SoL == netcore.SoLDoubtful {
		return p.Amber
	}
	switch arc.Health {
	case 2:
		return p.Red
	case 1:
		return p.Amber
	default:
		if arc.IsDest {
			return p.Accent
		}
		return p.Green
	}
}

func (m *mtrMapWidget) drawRouteArcs(gtx C, th *Theme, size image.Point, route builtMapRoute, mc mapThemeColors) []f32.Point {
	p := th.Palette
	var animPath []f32.Point

	for idx, arc := range route.Arcs {
		if arc.HiddenByFocus {
			continue
		}
		col := m.arcColor(p, arc)
		dashed := arc.SoL == netcore.SoLDoubtful || arc.SoL == netcore.SoLImpossible

		// In localFocus mode, the transoceanic jump arc is drawn as a dotted edge pointer with callout!
		if m.localFocus && idx == route.LongJumpArcIdx {
			m.drawLocalFocusJumpCallout(gtx, th, size, arc, col, mc)
			continue
		}

		glowCol := color.NRGBA{R: col.R, G: col.G, B: col.B, A: 0x36}

		for _, seg := range arc.Polylines {
			if len(seg) < 2 {
				continue
			}
			screenPts := make([]f32.Point, len(seg))
			for i, pt := range seg {
				nx, ny := ProjectMercator(pt[0], pt[1])
				screenPts[i] = m.cam.worldToScreen(nx, ny, size)
			}
			animPath = append(animPath, screenPts...)

			if dashed {
				drawDashedPolyline(gtx, screenPts, col, 2.0, 6.0, 5.0)
			} else {
				// Soft glow underlay
				var gp clip.Path
				gp.Begin(gtx.Ops)
				gp.MoveTo(screenPts[0])
				for _, sp := range screenPts[1:] {
					gp.LineTo(sp)
				}
				paint.FillShape(gtx.Ops, glowCol, clip.Stroke{Path: gp.End(), Width: 5.5}.Op())

				// Crisp main arc
				var lp clip.Path
				lp.Begin(gtx.Ops)
				lp.MoveTo(screenPts[0])
				for _, sp := range screenPts[1:] {
					lp.LineTo(sp)
				}
				paint.FillShape(gtx.Ops, col, clip.Stroke{Path: lp.End(), Width: 2.2}.Op())
			}

			// Distance pill on midpoint of long arcs (>800 km)
			if arc.DistKm >= 800 && len(screenPts) >= 3 {
				mid := screenPts[len(screenPts)/2]
				if mid.X > 40 && mid.X < float32(size.X)-80 && mid.Y > 36 && mid.Y < float32(size.Y)-36 {
					txt := i18n.Tf("%.0f км", "%.0f km", arc.DistKm)
					if arc.SoL == netcore.SoLImpossible {
						txt += " (!)"
					}
					drawFloatingPill(gtx, th, mid, txt, mc.LabelBg, col, mc.LabelBorder)
				}
			}
		}
	}
	return animPath
}

func (m *mtrMapWidget) drawLocalFocusJumpCallout(gtx C, th *Theme, size image.Point, arc mapArc, col color.NRGBA, mc mapThemeColors) {
	fromPt := m.cam.worldToScreen(arc.From.NX, arc.From.NY, size)
	toPt := m.cam.worldToScreen(arc.To.NX, arc.To.NY, size)

	// Ray from fromPt toward toPt clipped to viewport interior margin
	dx := toPt.X - fromPt.X
	dy := toPt.Y - fromPt.Y
	length := float32(math.Hypot(float64(dx), float64(dy)))
	if length < 1 {
		return
	}
	ux, uy := dx/length, dy/length
	edgeDist := float32(math.Min(float64(size.X)*0.42, float64(length)))
	edgePt := f32.Pt(fromPt.X+ux*edgeDist, fromPt.Y+uy*edgeDist)
	padX := float32(gtx.Dp(unit.Dp(85)))
	padY := float32(gtx.Dp(unit.Dp(48)))
	if edgePt.X < padX {
		edgePt.X = padX
	} else if edgePt.X > float32(size.X)-padX {
		edgePt.X = float32(size.X) - padX
	}
	if edgePt.Y < padY {
		edgePt.Y = padY
	} else if edgePt.Y > float32(size.Y)-padY {
		edgePt.Y = float32(size.Y) - padY
	}

	drawDashedPolyline(gtx, []f32.Point{fromPt, edgePt}, col, 2.0, 5.0, 5.0)
	place := arc.To.Hop.Geo.CityOrCountry()
	if place == "" {
		place = arc.To.Hop.IP
	}
	callout := i18n.Tf("Хоп #%d -> %s (~%.0f км)", "Hop #%d -> %s (~%.0f km)", arc.To.TTL, place, arc.DistKm)
	drawFloatingPill(gtx, th, edgePt, callout, mc.OverlayBg, col, col)
}

func drawDashedPolyline(gtx C, pts []f32.Point, col color.NRGBA, width, dashLen, gapLen float32) {
	if len(pts) < 2 {
		return
	}
	// Batch ALL dash segments into ONE single clip.Path (1 GPU stencil op instead of 40+)!
	var dp clip.Path
	dp.Begin(gtx.Ops)
	hasDash := false

	period := dashLen + gapLen
	accum := float32(0)
	for i := 0; i+1 < len(pts); i++ {
		a, b := pts[i], pts[i+1]
		dx, dy := b.X-a.X, b.Y-a.Y
		segLen := float32(math.Hypot(float64(dx), float64(dy)))
		if segLen < 0.5 {
			continue
		}
		ux, uy := dx/segLen, dy/segLen
		pos := float32(0)
		for pos < segLen {
			inCycle := float32(math.Mod(float64(accum), float64(period)))
			if inCycle < dashLen {
				step := dashLen - inCycle
				if pos+step > segLen {
					step = segLen - pos
				}
				p1 := f32.Pt(a.X+ux*pos, a.Y+uy*pos)
				p2 := f32.Pt(a.X+ux*(pos+step), a.Y+uy*(pos+step))
				dp.MoveTo(p1)
				dp.LineTo(p2)
				hasDash = true
				pos += step
				accum += step
			} else {
				step := period - inCycle
				if pos+step > segLen {
					step = segLen - pos
				}
				pos += step
				accum += step
			}
		}
	}
	spec := dp.End()
	if hasDash {
		paint.FillShape(gtx.Ops, col, clip.Stroke{Path: spec, Width: width}.Op())
	}
}

func (m *mtrMapWidget) drawPacketPulse(gtx C, p Palette, path []f32.Point) {
	// Measure total screen length
	total := float32(0)
	for i := 0; i+1 < len(path); i++ {
		total += float32(math.Hypot(float64(path[i+1].X-path[i].X), float64(path[i+1].Y-path[i].Y)))
	}
	if total < 4 {
		return
	}
	const cycleSec = 2.4
	phase := float32(math.Mod(time.Since(m.animStart).Seconds(), cycleSec) / cycleSec)
	target := phase * total

	pos := path[0]
	accum := float32(0)
	for i := 0; i+1 < len(path); i++ {
		seg := float32(math.Hypot(float64(path[i+1].X-path[i].X), float64(path[i+1].Y-path[i].Y)))
		if accum+seg >= target && seg > 0 {
			frac := (target - accum) / seg
			pos = f32.Pt(
				path[i].X+(path[i+1].X-path[i].X)*frac,
				path[i].Y+(path[i+1].Y-path[i].Y)*frac,
			)
			break
		}
		accum += seg
	}

	// Outer glowing ring + crisp white center dot
	halo := color.NRGBA{R: p.Accent.R, G: p.Accent.G, B: p.Accent.B, A: 0x55}
	drawCircle(gtx, pos, 9, halo)
	drawCircle(gtx, pos, 4.5, p.Accent)
	drawCircle(gtx, pos, 2.2, color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF})
}

func drawCircle(gtx C, center f32.Point, radius float32, col color.NRGBA) {
	r := int(math.Round(float64(radius)))
	if r < 1 {
		r = 1
	}
	cx := int(math.Round(float64(center.X)))
	cy := int(math.Round(float64(center.Y)))
	rr := clip.RRect{
		Rect: image.Rect(cx-r, cy-r, cx+r, cy+r),
		NE:   r, NW: r, SE: r, SW: r,
	}
	paint.FillShape(gtx.Ops, col, rr.Op(gtx.Ops))
}

func (m *mtrMapWidget) clusterIsSelected(cl mapCluster) bool {
	if m.selectedTTL == 0 && cl.IsHome {
		return true
	}
	for _, h := range cl.Hops {
		if h.TTL == m.selectedTTL {
			return true
		}
	}
	return false
}

// formatDisplayClusterLabel formats the map pill label for a cluster while enforcing privacy masking
// whenever the cluster includes the user's Home origin (even if merged with initial ISP hops).
func formatDisplayClusterLabel(cl mapCluster, privacyMode bool) string {
	lbl := cl.Label
	if privacyMode && cl.IsHome {
		if len(cl.Hops) == 0 {
			lbl = i18n.T("Дом (скрыто)", "Home (hidden)")
		} else if len(cl.Hops) == 1 {
			lbl = i18n.Tf("Дом/#%d (скрыто)", "Home/#%d (hidden)", cl.Hops[0].TTL)
		} else {
			lbl = i18n.Tf("Дом/#%d-%d (скрыто)", "Home/#%d-%d (hidden)", cl.Hops[0].TTL, cl.Hops[len(cl.Hops)-1].TTL)
		}
	}
	if cl.HasSoLAnomaly {
		lbl += " [!]"
	}
	return lbl
}

func (m *mtrMapWidget) drawClusters(gtx C, th *Theme, size image.Point, route builtMapRoute, mc mapThemeColors, hoveredIdx int, privacyMode bool) {
	p := th.Palette
	var placedLabels []image.Rectangle

	for i, cl := range route.Clusters {
		pos := cl.ScreenPos
		if pos.X < -24 || pos.X > float32(size.X)+24 || pos.Y < -24 || pos.Y > float32(size.Y)+24 {
			continue
		}
		selected := m.clusterIsSelected(cl)
		hovered := i == hoveredIdx

		col := p.Green
		if cl.IsHome && len(cl.Hops) == 0 {
			col = p.Accent
		} else if cl.HasSoLAnomaly && cl.WorstSoL == netcore.SoLImpossible {
			col = p.Red
		} else if cl.Health == 2 {
			col = p.Red
		} else if cl.Health == 1 || cl.HasSoLAnomaly {
			col = p.Amber
		} else if cl.IsDest {
			col = p.Accent
		}

		// Selection / destination outer halo
		if selected || hovered {
			drawCircle(gtx, pos, 13, color.NRGBA{R: col.R, G: col.G, B: col.B, A: 0x45})
			drawCircle(gtx, pos, 9, color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xEE})
		} else if cl.IsDest || cl.IsHome {
			drawCircle(gtx, pos, 10, color.NRGBA{R: col.R, G: col.G, B: col.B, A: 0x33})
		}

		dotR := float32(5.5)
		if cl.IsDest || cl.IsHome {
			dotR = 6.5
		}
		drawCircle(gtx, pos, dotR, col)
		drawCircle(gtx, pos, 2.2, color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xEE})

		// Non-overlapping label placement (scaled in dp for HiDPI)
		lbl := formatDisplayClusterLabel(cl, privacyMode)
		estW := gtx.Dp(unit.Dp(float32(len([]rune(lbl))*7 + 16)))
		estH := gtx.Dp(unit.Dp(22))
		padOff := gtx.Dp(unit.Dp(10))
		edgePad := gtx.Dp(unit.Dp(8))
		topSafe := gtx.Dp(unit.Dp(46))
		botSafe := gtx.Dp(unit.Dp(40))
		lx := int(pos.X) + padOff
		ly := int(pos.Y) - estH/2
		if lx+estW > size.X-edgePad {
			lx = int(pos.X) - estW - padOff
		}
		if ly < topSafe {
			ly = topSafe
		}
		if ly+estH > size.Y-botSafe {
			ly = size.Y - botSafe - estH
		}
		rect := image.Rect(lx, ly, lx+estW, ly+estH)

		overlaps := false
		if !selected && !hovered && !cl.IsHome && !cl.IsDest {
			for _, prev := range placedLabels {
				if rect.Overlaps(prev) {
					overlaps = true
					break
				}
			}
		}
		if !overlaps {
			placedLabels = append(placedLabels, rect)
			fg := p.Text
			bdr := mc.LabelBorder
			if selected {
				bdr = col
			}
			drawFloatingPillAtRect(gtx, th, image.Pt(lx, ly), lbl, mc.LabelBg, fg, bdr)
		}
	}

	// Hover tooltip with quick stats if hovering a cluster
	if hoveredIdx >= 0 && hoveredIdx < len(route.Clusters) {
		cl := route.Clusters[hoveredIdx]
		var tip string
		if len(cl.Hops) > 0 {
			h := cl.Hops[len(cl.Hops)-1]
			ipDisp := h.IP
			if privacyMode {
				ipDisp = netcore.MaskIPForPrivacy(h.IP, h.Geo.Kind, h.TTL, false)
			}
			tip = fmt.Sprintf("#%d %s · %.1f ms · loss %.0f%%", h.TTL, ipDisp, h.LastMs, h.LossPct)
		} else if cl.IsHome {
			ipDisp := cl.Home.IP
			if privacyMode {
				ipDisp = netcore.MaskIPForPrivacy(cl.Home.IP, netcore.GeoPublic, 0, true)
			}
			tip = i18n.T("Точка старта: ", "Start point: ") + ipDisp
		}
		if tip != "" {
			tipPt := f32.Pt(cl.ScreenPos.X, cl.ScreenPos.Y-24)
			if tipPt.Y < 42 {
				tipPt.Y = cl.ScreenPos.Y + 26
			}
			drawFloatingPill(gtx, th, tipPt, tip, mc.OverlayBg, p.Text, p.Accent)
		}
	}
}

func drawFloatingPill(gtx C, th *Theme, center f32.Point, txt string, bg, fg, border color.NRGBA) {
	macro := op.Record(gtx.Ops)
	lg := gtx
	lg.Constraints = layout.Constraints{Max: image.Pt(gtx.Dp(unit.Dp(380)), gtx.Dp(unit.Dp(40)))}
	d := layout.Inset{Top: unit.Dp(2.5), Bottom: unit.Dp(2.5), Left: unit.Dp(7), Right: unit.Dp(7)}.Layout(lg, func(gtx C) D {
		return SingleLineSans(gtx, th, unit.Sp(10.5), font.Medium, fg, txt)
	})
	call := macro.Stop()

	x := int(center.X) - d.Size.X/2
	y := int(center.Y) - d.Size.Y/2
	off := op.Offset(image.Pt(x, y)).Push(gtx.Ops)
	FillRoundedRect(gtx, d.Size, unit.Dp(6), bg, border)
	call.Add(gtx.Ops)
	off.Pop()
}

func drawFloatingPillAtRect(gtx C, th *Theme, topLeft image.Point, txt string, bg, fg, border color.NRGBA) {
	macro := op.Record(gtx.Ops)
	lg := gtx
	lg.Constraints = layout.Constraints{Max: image.Pt(gtx.Dp(unit.Dp(280)), gtx.Dp(unit.Dp(36)))}
	d := layout.Inset{Top: unit.Dp(2), Bottom: unit.Dp(2), Left: unit.Dp(6), Right: unit.Dp(6)}.Layout(lg, func(gtx C) D {
		return SingleLineSans(gtx, th, unit.Sp(10), font.Medium, fg, txt)
	})
	call := macro.Stop()

	off := op.Offset(topLeft).Push(gtx.Ops)
	FillRoundedRect(gtx, d.Size, unit.Dp(5), bg, border)
	call.Add(gtx.Ops)
	off.Pop()
}

func (m *mtrMapWidget) drawOverlays(gtx C, th *Theme, size image.Point, snap netcore.MTRSnapshot, route builtMapRoute, mc mapThemeColors, privacyMode bool, mapErr error) {
	p := th.Palette
	pad10 := gtx.Dp(unit.Dp(10))
	availH := maxInt(1, size.Y-pad10*2)

	// Top-right: Zoom & Focus Controls (measured first using full HiDPI-safe height)
	trMacro := op.Record(gtx.Ops)
	trGtx := gtx
	trGtx.Constraints = layout.Constraints{Max: image.Pt(maxInt(120, size.X-pad10*2), availH)}
	trDims := layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(trGtx,
		layout.Rigid(func(gtx C) D {
			if route.LongJumpArcIdx < 0 {
				return D{}
			}
			lbl := i18n.T("Локальный фокус", "Local Focus")
			st := BtnSecondary
			if m.localFocus {
				lbl = i18n.T("Весь маршрут", "Full Route")
				st = BtnPrimary
			}
			return layout.Inset{Right: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
				return CompactButton(gtx, th, &m.localFocusBtn, lbl, st)
			})
		}),
		layout.Rigid(func(gtx C) D {
			return CompactButton(gtx, th, &m.zoomInBtn, "+", BtnSecondary)
		}),
		layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
		layout.Rigid(func(gtx C) D {
			return CompactButton(gtx, th, &m.zoomOutBtn, "-", BtnSecondary)
		}),
		layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
		layout.Rigid(func(gtx C) D {
			st := BtnSecondary
			if m.autoFit {
				st = BtnPrimary
			}
			return CompactButton(gtx, th, &m.autoFitBtn, i18n.T("Авто", "Auto"), st)
		}),
	)
	trCall := trMacro.Stop()
	trOff := op.Offset(image.Pt(size.X-trDims.Size.X-pad10, pad10)).Push(gtx.Ops)
	trCall.Add(gtx.Ops)
	trOff.Pop()

	// Top-left: Status / Summary badges (sized to avoid colliding with top-right controls)
	tlMaxW := maxInt(80, size.X-trDims.Size.X-pad10*3)
	topLeftOff := op.Offset(image.Pt(pad10, pad10)).Push(gtx.Ops)
	tlGtx := gtx
	tlGtx.Constraints = layout.Constraints{Max: image.Pt(tlMaxW, availH)}
	layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(tlGtx,
		layout.Rigid(func(gtx C) D {
			if mapErr != nil {
				return Badge(gtx, th, i18n.T("Ошибка карты: ", "Map error: ")+mapErr.Error(), p.RedSoft, p.Red)
			}
			var summary string
			if len(route.Nodes) == 0 {
				if len(snap.Hops) > 0 {
					summary = i18n.T("Определение геолокации узлов...", "Resolving hop geolocation...")
				} else {
					summary = i18n.T("Карта маршрута MTR · запустите трассировку", "MTR route map · start a trace")
				}
			} else {
				summary = i18n.Tf("Узлов на карте: %d", "Mapped hops: %d", len(route.Nodes))
				if route.TotalDistKm >= 1 {
					summary += i18n.Tf(" · Маршрут: %.0f км", " · Route: %.0f km", route.TotalDistKm)
				}
				if privacyMode {
					summary += i18n.T(" · Приватность", " · Privacy")
				}
			}
			return drawOverlayChip(gtx, th, summary, mc.OverlayBg, p.Text, p.BorderStrong)
		}),
		layout.Rigid(func(gtx C) D {
			if route.SoLAnomalies == 0 {
				return D{}
			}
			return layout.Inset{Left: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
				txt := i18n.Tf("Аномалия скорости света: %d", "Speed-of-light anomaly: %d", route.SoLAnomalies)
				return Badge(gtx, th, txt, p.AmberSoft, p.Amber)
			})
		}),
	)
	topLeftOff.Pop()

	// Bottom-left: Compact Legend (HiDPI-safe height)
	dotPx := gtx.Dp(unit.Dp(8))
	if dotPx < 6 {
		dotPx = 6
	}
	dotR := dotPx / 2
	blMacro := op.Record(gtx.Ops)
	blGtx := gtx
	blGtx.Constraints = layout.Constraints{Max: image.Pt(maxInt(80, size.X-pad10*2), availH)}
	blDims := layout.Inset{Top: unit.Dp(4), Bottom: unit.Dp(4), Left: unit.Dp(9), Right: unit.Dp(9)}.Layout(blGtx, func(gtx C) D {
		dotItem := func(col color.NRGBA, txt string) layout.FlexChild {
			return layout.Rigid(func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						sz := image.Pt(dotPx, dotPx)
						rr := clip.RRect{Rect: image.Rectangle{Max: sz}, NE: dotR, NW: dotR, SE: dotR, SW: dotR}
						paint.FillShape(gtx.Ops, col, rr.Op(gtx.Ops))
						return D{Size: sz}
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
					layout.Rigid(func(gtx C) D {
						return SingleLineSans(gtx, th, unit.Sp(10), font.Normal, p.TextMuted, txt)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
				)
			})
		}
		return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
			dotItem(p.Green, i18n.T("Норма (<80ms)", "OK (<80ms)")),
			dotItem(p.Amber, i18n.T(">80ms / потери", ">80ms / loss")),
			dotItem(p.Red, i18n.T("Сбой / >20%", "Fail / >20%")),
			dotItem(p.Accent, i18n.T("Цель / Дом", "Target / Home")),
			layout.Rigid(func(gtx C) D {
				return SingleLineSans(gtx, th, unit.Sp(10), font.Normal, p.TextDim, i18n.T("Пунктир: аномалия GeoIP", "Dashed: GeoIP anomaly"))
			}),
		)
	})
	blCall := blMacro.Stop()
	blY := size.Y - blDims.Size.Y - pad10
	blOff := op.Offset(image.Pt(pad10, blY)).Push(gtx.Ops)
	FillRoundedRect(gtx, blDims.Size, unit.Dp(7), mc.OverlayBg, p.Border)
	blCall.Add(gtx.Ops)
	blOff.Pop()

	// Bottom-right: Hop Inspector Card when a hop or Home is selected
	if m.selectedTTL >= 0 {
		m.drawInspectorCard(gtx, th, size, snap, mc, privacyMode)
	}
}

func drawOverlayChip(gtx C, th *Theme, txt string, bg, fg, border color.NRGBA) D {
	macro := op.Record(gtx.Ops)
	d := layout.Inset{Top: unit.Dp(4), Bottom: unit.Dp(4), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
		return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, fg, txt)
	})
	call := macro.Stop()
	FillRoundedRect(gtx, d.Size, unit.Dp(8), bg, border)
	call.Add(gtx.Ops)
	return d
}

type inspectorFields struct {
	Valid     bool
	Title     string
	IPLine    string
	PTRLine   string
	LocLine   string
	ASNLine   string
	StatsLine string
	SoLLine   string
	SoLKind   netcore.SpeedOfLightVerdict
}

func buildInspectorFields(selectedTTL int, snap netcore.MTRSnapshot, privacyMode bool) inspectorFields {
	var f inspectorFields
	if selectedTTL == 0 && snap.Home.HasCoords {
		f.Valid = true
		f.Title = i18n.T("Точка старта (Дом)", "Start Point (Home)")
		ipDisp := snap.Home.IP
		if privacyMode {
			ipDisp = netcore.MaskIPForPrivacy(ipDisp, netcore.GeoPublic, 0, true)
		}
		if ipDisp == "" {
			ipDisp = "—"
		}
		f.IPLine = "IP: " + ipDisp
		if privacyMode {
			f.LocLine = i18n.T("Локация скрыта (режим приватности)", "Location hidden (privacy mode)")
			f.ASNLine = i18n.T("Сеть: скрыто", "Network: hidden")
			f.StatsLine = i18n.T("Координаты: скрыто", "Coordinates: hidden")
		} else {
			f.LocLine = strings.TrimSpace(snap.Home.City + ", " + snap.Home.CountryCode)
			f.ASNLine = strings.TrimSpace(snap.Home.ASN + " " + snap.Home.ISP)
			f.StatsLine = i18n.Tf("Координаты: %.2f, %.2f", "Coordinates: %.2f, %.2f", snap.Home.Latitude, snap.Home.Longitude)
		}
		return f
	}

	var found *netcore.HopStats
	for i := range snap.Hops {
		if snap.Hops[i].TTL == selectedTTL {
			found = &snap.Hops[i]
			break
		}
	}
	if found == nil {
		return f
	}
	f.Valid = true
	f.Title = i18n.Tf("Хоп #%d", "Hop #%d", found.TTL)
	if found.Reached {
		f.Title += i18n.T(" (Цель)", " (Target)")
	}
	ipDisp := found.IP
	masked := false
	if privacyMode {
		ipDisp = netcore.MaskIPForPrivacy(found.IP, found.Geo.Kind, found.TTL, false)
		masked = ipDisp != found.IP
	}
	f.IPLine = "IP: " + ipDisp
	if found.Hostname != "" && !masked {
		f.PTRLine = "PTR: " + found.Hostname
	}
	if masked {
		f.LocLine = i18n.T("Локация: скрыто (режим приватности)", "Location: hidden (privacy mode)")
		f.ASNLine = i18n.T("Сеть: скрыто", "Network: hidden")
	} else {
		f.LocLine = i18n.T("Локация: ", "Location: ") + found.Geo.ShortLabel()
		if found.DistanceKm > 0 {
			f.LocLine += i18n.Tf(" (%.0f км от дома)", " (%.0f km from home)", found.DistanceKm)
		}
		if prov := found.Geo.ProviderShort(); prov != "" {
			f.ASNLine = i18n.T("Сеть: ", "Network: ") + prov
		}
	}
	if found.Recv > 0 {
		if found.P95Ms > 0 {
			f.StatsLine = fmt.Sprintf("Best %.1f | Avg %.1f | P95 %.1f | Loss %.1f%%",
				found.BestMs, found.AvgMs, found.P95Ms, found.LossPct)
		} else {
			f.StatsLine = fmt.Sprintf("Best %.1f | Avg %.1f | Last %.1f ms | Loss %.1f%%",
				found.BestMs, found.AvgMs, found.LastMs, found.LossPct)
		}
	} else {
		f.StatsLine = i18n.Tf("Нет ответов (отправлено: %d, потери: %.0f%%)", "No reply (sent: %d, loss: %.0f%%)", found.Sent, found.LossPct)
	}
	if found.RouteChanges > 0 && !masked {
		f.ASNLine = strings.TrimSpace(f.ASNLine + i18n.Tf(" · Смен пути: %d", " · Route changes: %d", found.RouteChanges))
	}
	f.SoLKind = found.SpeedOfLight
	switch found.SpeedOfLight {
	case netcore.SoLOK:
		f.SoLLine = i18n.Tf("Скорость света: OK (мин. оптика %.1f ms)", "Speed of light: OK (min fiber %.1f ms)", found.FiberMinMs)
	case netcore.SoLDoubtful:
		f.SoLLine = i18n.Tf("Сомнительно: быстрее оптики (мин. %.1f ms)", "Doubtful: faster than fiber (min %.1f ms)", found.FiberMinMs)
	case netcore.SoLImpossible:
		f.SoLLine = i18n.Tf("Невозможно: быстрее света (мин. %.1f ms, Anycast/GeoIP)", "Impossible: faster than light (min %.1f ms, Anycast/GeoIP)", found.VacuumMinMs)
	}
	return f
}

func (m *mtrMapWidget) drawInspectorCard(gtx C, th *Theme, size image.Point, snap netcore.MTRSnapshot, mc mapThemeColors, privacyMode bool) {
	p := th.Palette
	cardW := gtx.Dp(unit.Dp(310))
	if cardW > size.X-24 {
		cardW = size.X - 24
	}
	if cardW < 180 {
		return
	}

	fields := buildInspectorFields(m.selectedTTL, snap, privacyMode)
	if !fields.Valid {
		return
	}

	var solBg, solFg color.NRGBA
	switch fields.SoLKind {
	case netcore.SoLOK:
		solBg, solFg = p.GreenSoft, p.Green
	case netcore.SoLDoubtful:
		solBg, solFg = p.AmberSoft, p.Amber
	case netcore.SoLImpossible:
		solBg, solFg = p.RedSoft, p.Red
	}

	macro := op.Record(gtx.Ops)
	cgtx := gtx
	cgtx.Constraints = layout.Constraints{Min: image.Pt(cardW, 0), Max: image.Pt(cardW, maxInt(80, size.Y-gtx.Dp(unit.Dp(76))))}
	dims := layout.UniformInset(unit.Dp(10)).Layout(cgtx, func(gtx C) D {
		var rows []layout.FlexChild
		rows = append(rows, layout.Rigid(func(gtx C) D {
			return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
				layout.Flexed(1, func(gtx C) D {
					return SingleLineSans(gtx, th, unit.Sp(12), font.Bold, p.Text, fields.Title)
				}),
				layout.Rigid(func(gtx C) D {
					return CompactButton(gtx, th, &m.closeInspectBtn, "x", BtnGhost)
				}),
			)
		}))
		addLine := func(txt string, mono bool, col color.NRGBA) {
			if txt == "" {
				return
			}
			rows = append(rows,
				layout.Rigid(layout.Spacer{Height: unit.Dp(3)}.Layout),
				layout.Rigid(func(gtx C) D {
					if mono {
						return SingleLineMono(gtx, th, unit.Sp(10.5), font.Normal, col, txt)
					}
					return SingleLineSans(gtx, th, unit.Sp(11), font.Normal, col, txt)
				}),
			)
		}
		addLine(fields.IPLine, true, p.Accent)
		addLine(fields.PTRLine, true, p.TextMuted)
		addLine(fields.LocLine, false, p.Text)
		addLine(fields.ASNLine, false, p.TextMuted)
		addLine(fields.StatsLine, true, p.Text)
		if fields.SoLLine != "" {
			rows = append(rows,
				layout.Rigid(layout.Spacer{Height: unit.Dp(5)}.Layout),
				layout.Rigid(func(gtx C) D {
					return Badge(gtx, th, fields.SoLLine, solBg, solFg)
				}),
			)
		}
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx, rows...)
	})
	call := macro.Stop()

	cx := size.X - dims.Size.X - gtx.Dp(unit.Dp(10))
	cy := size.Y - dims.Size.Y - gtx.Dp(unit.Dp(10))
	if cy < gtx.Dp(unit.Dp(48)) {
		cy = gtx.Dp(unit.Dp(48))
	}
	off := op.Offset(image.Pt(cx, cy)).Push(gtx.Ops)
	FillRoundedRect(gtx, dims.Size, unit.Dp(10), mc.OverlayBg, p.BorderStrong)
	call.Add(gtx.Ops)
	off.Pop()
}
