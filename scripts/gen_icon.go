//go:build ignore

package main

import (
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"math"
	"os"
	"path/filepath"

	"golang.org/x/image/draw"
)

func main() {
	f, err := os.Open("winres/logo_source.jpg")
	if err != nil {
		panic(err)
	}
	defer f.Close()

	src, err := jpeg.Decode(f)
	if err != nil {
		panic(err)
	}

	b := src.Bounds()
	// Tight crop around the centered squircle in logo_source.jpg (~12.4% outer backdrop margin)
	mx := int(float64(b.Dx()) * 0.124)
	my := int(float64(b.Dy()) * 0.124)
	cropRect := image.Rect(b.Min.X+mx, b.Min.Y+my, b.Max.X-mx, b.Max.Y-my)

	renderIcon := func(size int, outPath string) {
		dst := image.NewNRGBA(image.Rect(0, 0, size, size))
		draw.CatmullRom.Scale(dst, dst.Bounds(), src, cropRect, draw.Over, nil)

		// Apply crisp anti-aliased macOS superellipse squircle transparency mask
		cx := float64(size-1) / 2.0
		cy := float64(size-1) / 2.0
		half := float64(size) * 0.485
		for y := 0; y < size; y++ {
			for x := 0; x < size; x++ {
				dx := math.Abs(float64(x)-cx) / half
				dy := math.Abs(float64(y)-cy) / half
				d := math.Pow(math.Pow(dx, 4.7)+math.Pow(dy, 4.7), 1.0/4.7)
				if d >= 1.015 {
					dst.SetNRGBA(x, y, color.NRGBA{})
				} else if d > 0.985 {
					alpha := (1.015 - d) / 0.030
					c := dst.NRGBAAt(x, y)
					c.A = uint8(math.Round(float64(c.A) * alpha))
					dst.SetNRGBA(x, y, c)
				}
			}
		}

		if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
			panic(err)
		}
		outF, err := os.Create(outPath)
		if err != nil {
			panic(err)
		}
		defer outF.Close()
		if err := png.Encode(outF, dst); err != nil {
			panic(err)
		}
	}

	renderIcon(256, "winres/icon.png")
	renderIcon(128, "internal/ui/assets/logo.png")
}
