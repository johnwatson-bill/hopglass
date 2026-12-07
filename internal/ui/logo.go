package ui

import (
	"bytes"
	_ "embed"
	"image"
	"image/png"
	"sync"

	"gioui.org/f32"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/unit"
)

//go:embed assets/logo.png
var embeddedLogoPNG []byte

var (
	logoOnce  sync.Once
	logoImgOp paint.ImageOp
	logoW     int
	logoH     int
)

func loadEmbeddedLogo() {
	logoOnce.Do(func() {
		img, err := png.Decode(bytes.NewReader(embeddedLogoPNG))
		if err != nil {
			return
		}
		b := img.Bounds()
		logoW = b.Dx()
		logoH = b.Dy()
		logoImgOp = paint.NewImageOp(img)
		logoImgOp.Filter = paint.FilterLinear
	})
}

// DrawAppLogo draws the embedded bespoke Liquid Glass HopGlass icon at sizeDp x sizeDp.
func DrawAppLogo(gtx C, sizeDp unit.Dp) D {
	loadEmbeddedLogo()
	px := gtx.Dp(sizeDp)
	sz := image.Pt(px, px)
	if logoW <= 0 || logoH <= 0 {
		return D{Size: sz}
	}
	scaleX := float32(px) / float32(logoW)
	scaleY := float32(px) / float32(logoH)

	stack := clip.Rect{Max: sz}.Push(gtx.Ops)
	op.Affine(f32.Affine2D{}.Scale(f32.Pt(0, 0), f32.Pt(scaleX, scaleY))).Add(gtx.Ops)
	logoImgOp.Add(gtx.Ops)
	paint.PaintOp{}.Add(gtx.Ops)
	stack.Pop()
	return D{Size: sz}
}
