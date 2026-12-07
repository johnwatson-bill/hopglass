package ui

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"fmt"
	"math"
	"sync"
)

//go:embed assets/world_110m.bin
var worldLandBin []byte

//go:embed assets/world_borders_110m.bin
var worldBordersBin []byte

const (
	mapMinLat = -82.0
	mapMaxLat = 82.0
)

// mapVec2 stores a pre-projected point in normalized Web Mercator coordinates [0..1, 0..1].
type mapVec2 struct {
	X, Y float32
}

// mapPolyline stores a closed land polygon or open border line with its normalized bounding box
// for fast O(1) viewport frustum culling during pan/zoom rendering.
type mapPolyline struct {
	Points []mapVec2
	MinX   float32
	MinY   float32
	MaxX   float32
	MaxY   float32
}

type worldMapGeometry struct {
	Land    []mapPolyline
	Borders []mapPolyline
	Err     error
}

var (
	worldMapOnce sync.Once
	worldMapData worldMapGeometry
)

// ProjectMercator converts WGS84 (lat, lon) in degrees into normalized Web Mercator [0..1, 0..1].
func ProjectMercator(lat, lon float64) (float32, float32) {
	if lat < mapMinLat {
		lat = mapMinLat
	} else if lat > mapMaxLat {
		lat = mapMaxLat
	}
	if lon < -180.0 {
		lon = -180.0
	} else if lon > 180.0 {
		lon = 180.0
	}
	nx := (lon + 180.0) / 360.0
	rad := lat * math.Pi / 180.0
	merc := math.Log(math.Tan(math.Pi/4.0 + rad/2.0))
	ny := 0.5 - merc/(2.0*math.Pi)
	return float32(nx), float32(ny)
}

// UnprojectMercator converts normalized Web Mercator [0..1, 0..1] back into WGS84 (lat, lon).
func UnprojectMercator(nx, ny float64) (lat, lon float64) {
	lon = nx*360.0 - 180.0
	if lon < -180.0 {
		lon = -180.0
	} else if lon > 180.0 {
		lon = 180.0
	}
	merc := (0.5 - ny) * 2.0 * math.Pi
	lat = (2.0*math.Atan(math.Exp(merc)) - math.Pi/2.0) * 180.0 / math.Pi
	if lat < mapMinLat {
		lat = mapMinLat
	} else if lat > mapMaxLat {
		lat = mapMaxLat
	}
	return lat, lon
}

func loadWorldMapGeometry() worldMapGeometry {
	worldMapOnce.Do(func() {
		land, err := decodeWorldBinary(worldLandBin, "HGWM", 3)
		if err != nil {
			worldMapData.Err = fmt.Errorf("world land map decode failed: %w", err)
			return
		}
		borders, err := decodeWorldBinary(worldBordersBin, "HGWB", 2)
		if err != nil {
			worldMapData.Err = fmt.Errorf("world borders map decode failed: %w", err)
			return
		}
		worldMapData = worldMapGeometry{
			Land:    land,
			Borders: borders,
		}
	})
	return worldMapData
}

func decodeWorldBinary(raw []byte, expectedMagic string, minVerts int) ([]mapPolyline, error) {
	if len(raw) < 7 {
		return nil, fmt.Errorf("truncated binary (%d bytes)", len(raw))
	}
	if string(raw[:4]) != expectedMagic {
		return nil, fmt.Errorf("bad magic %q, want %q", string(raw[:4]), expectedMagic)
	}
	if raw[4] != 1 {
		return nil, fmt.Errorf("unsupported version %d", raw[4])
	}
	r := bytes.NewReader(raw[5:])
	var count uint16
	if err := binary.Read(r, binary.LittleEndian, &count); err != nil {
		return nil, err
	}
	out := make([]mapPolyline, 0, count)
	for i := 0; i < int(count); i++ {
		var nPts uint16
		if err := binary.Read(r, binary.LittleEndian, &nPts); err != nil {
			return nil, fmt.Errorf("ring %d length: %w", i, err)
		}
		pts := make([]mapVec2, 0, nPts)
		minX, minY := float32(2.0), float32(2.0)
		maxX, maxY := float32(-1.0), float32(-1.0)
		for j := 0; j < int(nPts); j++ {
			var qlon, qlat int16
			if err := binary.Read(r, binary.LittleEndian, &qlon); err != nil {
				return nil, fmt.Errorf("ring %d pt %d lon: %w", i, j, err)
			}
			if err := binary.Read(r, binary.LittleEndian, &qlat); err != nil {
				return nil, fmt.Errorf("ring %d pt %d lat: %w", i, j, err)
			}
			lon := float64(qlon) / 100.0
			lat := float64(qlat) / 100.0
			if lon < -180.01 || lon > 180.01 || lat < -90.01 || lat > 90.01 {
				return nil, fmt.Errorf("ring %d pt %d out of range: (%.2f, %.2f)", i, j, lat, lon)
			}
			nx, ny := ProjectMercator(lat, lon)
			pts = append(pts, mapVec2{X: nx, Y: ny})
			if nx < minX {
				minX = nx
			}
			if ny < minY {
				minY = ny
			}
			if nx > maxX {
				maxX = nx
			}
			if ny > maxY {
				maxY = ny
			}
		}
		if len(pts) >= minVerts {
			out = append(out, mapPolyline{
				Points: pts,
				MinX:   minX,
				MinY:   minY,
				MaxX:   maxX,
				MaxY:   maxY,
			})
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no valid geometries decoded")
	}
	return out, nil
}
