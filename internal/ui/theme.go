package ui

import (
	"image/color"
	"runtime"
	"runtime/debug"

	"gioui.org/font"
	"gioui.org/font/gofont"
	"gioui.org/text"
	"gioui.org/unit"
	"gioui.org/widget/material"
)

const (
	TypefaceSans = font.Typeface("SegoeUI")
	TypefaceMono = font.Typeface("Mono")
)

// Palette holds Apple iOS Liquid Glass colors for Dark or Light mode.
type Palette struct {
	Dark          bool
	Bg            color.NRGBA
	BgTop         color.NRGBA
	HeaderBg      color.NRGBA
	Card          color.NRGBA
	CardElevated  color.NRGBA
	CardHover     color.NRGBA
	InputBg       color.NRGBA
	SegmentBg     color.NRGBA
	SegmentActive color.NRGBA
	PopoverBg     color.NRGBA
	Border        color.NRGBA
	BorderStrong  color.NRGBA
	TopSpecular   color.NRGBA
	Divider       color.NRGBA
	Text          color.NRGBA
	TextMuted     color.NRGBA
	TextDim       color.NRGBA
	Accent        color.NRGBA
	AccentSoft    color.NRGBA
	Green         color.NRGBA
	GreenSoft     color.NRGBA
	Amber         color.NRGBA
	AmberSoft     color.NRGBA
	Red           color.NRGBA
	RedSoft       color.NRGBA
	RowWarnBg     color.NRGBA
	RowCritBg     color.NRGBA
	RowAltBg      color.NRGBA
	ChartGrid     color.NRGBA
	SeriesColors  []color.NRGBA
}

// DarkPalette returns a refined macOS Sequoia obsidian dark palette with crisp 3-tier tonal depth.
func DarkPalette() Palette {
	return Palette{
		Dark:          true,
		Bg:            color.NRGBA{R: 0x11, G: 0x12, B: 0x16, A: 0xFF}, // Deep neutral obsidian canvas
		BgTop:         color.NRGBA{R: 0x0E, G: 0x0F, B: 0x13, A: 0xFF},
		HeaderBg:      color.NRGBA{R: 0x15, G: 0x17, B: 0x1D, A: 0xF5}, // Subtle frosted sidebar rail
		Card:          color.NRGBA{R: 0x1B, G: 0x1D, B: 0x24, A: 0xF2}, // Elevated glass card surface
		CardElevated:  color.NRGBA{R: 0x24, G: 0x27, B: 0x31, A: 0xF5}, // Tactile secondary button surface
		CardHover:     color.NRGBA{R: 0x2D, G: 0x31, B: 0x3E, A: 0xFA}, // Clean hover elevation
		InputBg:       color.NRGBA{R: 0x12, G: 0x14, B: 0x1A, A: 0xF5}, // Recessed input / chart well
		SegmentBg:     color.NRGBA{R: 0x13, G: 0x15, B: 0x1B, A: 0xE6},
		SegmentActive: color.NRGBA{R: 0x28, G: 0x2C, B: 0x37, A: 0xFF},
		PopoverBg:     color.NRGBA{R: 0x1E, G: 0x20, B: 0x28, A: 0xFC},
		Border:        color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0x13}, // Delicate 7.5% hairline border
		BorderStrong:  color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0x22},
		TopSpecular:   color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0x12}, // Soft glass top edge highlight
		Divider:       color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0x0E},
		Text:          color.NRGBA{R: 0xF4, G: 0xF5, B: 0xF8, A: 0xFF},
		TextMuted:     color.NRGBA{R: 0x9C, G: 0xA2, B: 0xB0, A: 0xFF},
		TextDim:       color.NRGBA{R: 0x6C, G: 0x72, B: 0x82, A: 0xFF},
		Accent:        color.NRGBA{R: 0x0A, G: 0x84, B: 0xFF, A: 0xFF},
		AccentSoft:    color.NRGBA{R: 0x0A, G: 0x84, B: 0xFF, A: 0x22},
		Green:         color.NRGBA{R: 0x32, G: 0xD7, B: 0x4B, A: 0xFF},
		GreenSoft:     color.NRGBA{R: 0x32, G: 0xD7, B: 0x4B, A: 0x1E},
		Amber:         color.NRGBA{R: 0xFF, G: 0x9F, B: 0x0A, A: 0xFF},
		AmberSoft:     color.NRGBA{R: 0xFF, G: 0x9F, B: 0x0A, A: 0x1E},
		Red:           color.NRGBA{R: 0xFF, G: 0x45, B: 0x3A, A: 0xFF},
		RedSoft:       color.NRGBA{R: 0xFF, G: 0x45, B: 0x3A, A: 0x20},
		RowWarnBg:     color.NRGBA{R: 0xFF, G: 0x9F, B: 0x0A, A: 0x16},
		RowCritBg:     color.NRGBA{R: 0xFF, G: 0x45, B: 0x3A, A: 0x1A},
		RowAltBg:      color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0x05},
		ChartGrid:     color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0x12},
		SeriesColors: []color.NRGBA{
			{R: 0x0A, G: 0x84, B: 0xFF, A: 0xFF}, // Blue
			{R: 0x32, G: 0xD7, B: 0x4B, A: 0xFF}, // Green
			{R: 0xFF, G: 0x9F, B: 0x0A, A: 0xFF}, // Amber
			{R: 0xBF, G: 0x5A, B: 0xF2, A: 0xFF}, // Purple
			{R: 0x64, G: 0xD2, B: 0xFF, A: 0xFF}, // Cyan
			{R: 0xFF, G: 0x37, B: 0x5F, A: 0xFF}, // Pink
		},
	}
}

// LightPalette returns a crisp Apple macOS Sequoia light palette (#F4F5F8 canvas, pure white cards).
func LightPalette() Palette {
	return Palette{
		Dark:          false,
		Bg:            color.NRGBA{R: 0xF4, G: 0xF5, B: 0xF8, A: 0xFF},
		BgTop:         color.NRGBA{R: 0xEB, G: 0xED, B: 0xF2, A: 0xFF},
		HeaderBg:      color.NRGBA{R: 0xEC, G: 0xEE, B: 0xF3, A: 0xF8}, // Native macOS light sidebar tint
		Card:          color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF},
		CardElevated:  color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF},
		CardHover:     color.NRGBA{R: 0xF0, G: 0xF2, B: 0xF7, A: 0xFF},
		InputBg:       color.NRGBA{R: 0xF3, G: 0xF5, B: 0xF9, A: 0xFF},
		SegmentBg:     color.NRGBA{R: 0xE6, G: 0xE8, B: 0xEF, A: 0xFF},
		SegmentActive: color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF},
		PopoverBg:     color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFE},
		Border:        color.NRGBA{R: 0x0F, G: 0x17, B: 0x2A, A: 0x12}, // Crisp 7% slate hairline
		BorderStrong:  color.NRGBA{R: 0x0F, G: 0x17, B: 0x2A, A: 0x1E},
		TopSpecular:   color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xCC},
		Divider:       color.NRGBA{R: 0x0F, G: 0x17, B: 0x2A, A: 0x0D},
		Text:          color.NRGBA{R: 0x14, G: 0x16, B: 0x1B, A: 0xFF},
		TextMuted:     color.NRGBA{R: 0x5B, G: 0x62, B: 0x72, A: 0xFF},
		TextDim:       color.NRGBA{R: 0x89, G: 0x90, B: 0xA0, A: 0xFF},
		Accent:        color.NRGBA{R: 0x00, G: 0x7A, B: 0xFF, A: 0xFF},
		AccentSoft:    color.NRGBA{R: 0x00, G: 0x7A, B: 0xFF, A: 0x19},
		Green:         color.NRGBA{R: 0x1F, G: 0x8A, B: 0x3A, A: 0xFF},
		GreenSoft:     color.NRGBA{R: 0x34, G: 0xC7, B: 0x59, A: 0x1E},
		Amber:         color.NRGBA{R: 0xC7, G: 0x70, B: 0x00, A: 0xFF},
		AmberSoft:     color.NRGBA{R: 0xFF, G: 0x95, B: 0x00, A: 0x1E},
		Red:           color.NRGBA{R: 0xD7, G: 0x00, B: 0x15, A: 0xFF},
		RedSoft:       color.NRGBA{R: 0xFF, G: 0x3B, B: 0x30, A: 0x1C},
		RowWarnBg:     color.NRGBA{R: 0xFF, G: 0x95, B: 0x00, A: 0x14},
		RowCritBg:     color.NRGBA{R: 0xFF, G: 0x3B, B: 0x30, A: 0x16},
		RowAltBg:      color.NRGBA{R: 0x0F, G: 0x17, B: 0x2A, A: 0x05},
		ChartGrid:     color.NRGBA{R: 0x0F, G: 0x17, B: 0x2A, A: 0x12},
		SeriesColors: []color.NRGBA{
			{R: 0x00, G: 0x7A, B: 0xFF, A: 0xFF},
			{R: 0x1F, G: 0x8A, B: 0x3A, A: 0xFF},
			{R: 0xD9, G: 0x77, B: 0x06, A: 0xFF},
			{R: 0xAF, G: 0x52, B: 0xDE, A: 0xFF},
			{R: 0x08, G: 0x91, B: 0xB2, A: 0xFF},
			{R: 0xE1, G: 0x1D, B: 0x48, A: 0xFF},
		},
	}
}

// Theme wraps Gio material.Theme with our Liquid Glass palette and OS system fonts.
type Theme struct {
	Mat     *material.Theme
	Palette Palette
}

func appendFallbackGoFonts(faces []font.FontFace, needSans, needMono bool) []font.FontFace {
	goFaces := gofont.Collection()
	if needSans {
		for _, f := range goFaces {
			if f.Font.Typeface == "Go" {
				cp := f
				cp.Font.Typeface = TypefaceSans
				faces = append(faces, cp)
			}
		}
	}
	if needMono {
		for _, f := range goFaces {
			if f.Font.Typeface == "Go Mono" {
				cp := f
				cp.Font.Typeface = TypefaceMono
				faces = append(faces, cp)
			}
		}
	}
	return faces
}

// NewTheme initializes the Liquid Glass theme with system fonts.
func NewTheme(dark bool) *Theme {
	debug.SetGCPercent(50)
	debug.SetMemoryLimit(256 << 20) // Soft 256 MB Go heap cap keeps resident RAM lean
	th := material.NewTheme()
	th.Shaper = text.NewShaper(text.NoSystemFonts(), text.WithCollection(loadSystemFonts()))
	th.TextSize = unit.Sp(13)
	t := &Theme{Mat: th}
	t.SetDark(dark)
	runtime.GC()
	debug.FreeOSMemory()
	return t
}

// SetDark switches between Dark and Light Liquid Glass palettes.
func (t *Theme) SetDark(dark bool) {
	if dark {
		t.Palette = DarkPalette()
	} else {
		t.Palette = LightPalette()
	}
	t.Mat.Palette.Bg = t.Palette.Bg
	t.Mat.Palette.Fg = t.Palette.Text
	t.Mat.Palette.ContrastBg = t.Palette.Accent
	t.Mat.Palette.ContrastFg = color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF}
}

// FontSans returns the standard UI sans-serif font descriptor.
func FontSans(weight font.Weight) font.Font {
	return font.Font{Typeface: TypefaceSans, Weight: weight}
}

// FontMono returns the fixed-width tabular monospace font descriptor.
func FontMono(weight font.Weight) font.Font {
	return font.Font{Typeface: TypefaceMono, Weight: weight}
}
