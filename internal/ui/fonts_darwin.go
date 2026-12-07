//go:build darwin

package ui

import (
	"os"

	"gioui.org/font"
	"gioui.org/font/opentype"
)

func loadSystemFonts() []font.FontFace {
	var faces []font.FontFace
	tryLoad := func(path string, tf font.Typeface, overrideWeight font.Weight) bool {
		raw, err := os.ReadFile(path)
		if err != nil {
			return false
		}
		parsed, err := opentype.ParseCollection(raw)
		if err != nil || len(parsed) == 0 {
			return false
		}
		for _, f := range parsed {
			f.Font.Typeface = tf
			if overrideWeight != 0 {
				f.Font.Weight = overrideWeight
			}
			faces = append(faces, f)
		}
		return true
	}

	// Primary UI font: native macOS San Francisco (SFNS.ttf) or Helvetica Neue / Arial with full Cyrillic
	hasSans := tryLoad("/System/Library/Fonts/SFNS.ttf", TypefaceSans, 0)
	if !hasSans {
		hasSans = tryLoad("/System/Library/Fonts/HelveticaNeue.ttc", TypefaceSans, 0)
	}
	if !hasSans {
		hasSans = tryLoad("/System/Library/Fonts/Supplemental/Arial.ttf", TypefaceSans, font.Normal)
		tryLoad("/System/Library/Fonts/Supplemental/Arial Bold.ttf", TypefaceSans, font.Bold)
	}

	// Tabular Monospace font: native macOS Menlo / SF Mono / Courier New
	hasMono := tryLoad("/System/Library/Fonts/Menlo.ttc", TypefaceMono, 0)
	if !hasMono {
		hasMono = tryLoad("/System/Library/Fonts/SFNSMono.ttf", TypefaceMono, 0)
	}
	if !hasMono {
		hasMono = tryLoad("/System/Library/Fonts/Supplemental/Courier New.ttf", TypefaceMono, font.Normal)
	}

	if !hasSans || !hasMono {
		faces = appendFallbackGoFonts(faces, !hasSans, !hasMono)
	}
	return faces
}
