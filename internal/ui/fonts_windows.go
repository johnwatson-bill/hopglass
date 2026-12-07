//go:build windows

package ui

import (
	"os"
	"path/filepath"

	"gioui.org/font"
	"gioui.org/font/opentype"
)

func loadSystemFonts() []font.FontFace {
	fontsDir := filepath.Join(os.Getenv("WINDIR"), "Fonts")
	if fontsDir == `\Fonts` || fontsDir == "Fonts" {
		fontsDir = `C:\Windows\Fonts`
	}

	var faces []font.FontFace
	tryLoad := func(filename string, tf font.Typeface, weight font.Weight) bool {
		raw, err := os.ReadFile(filepath.Join(fontsDir, filename))
		if err != nil {
			return false
		}
		parsed, err := opentype.ParseCollection(raw)
		if err != nil || len(parsed) == 0 {
			return false
		}
		for _, f := range parsed {
			f.Font.Typeface = tf
			if weight != 0 {
				f.Font.Weight = weight
			}
			faces = append(faces, f)
		}
		return true
	}

	// Primary UI font: Segoe UI (native Windows 10/11 crisp Cyrillic + Latin)
	hasSans := tryLoad("segoeui.ttf", TypefaceSans, font.Normal)
	tryLoad("segoeuib.ttf", TypefaceSans, font.Bold)

	// Tabular Monospace font: Consolas (lightweight, guaranteed on every Win10/11)
	hasMono := tryLoad("consola.ttf", TypefaceMono, font.Normal)
	if !hasMono {
		hasMono = tryLoad("CascadiaMono.ttf", TypefaceMono, font.Normal)
	}

	if !hasSans || !hasMono {
		faces = appendFallbackGoFonts(faces, !hasSans, !hasMono)
	}
	return faces
}
