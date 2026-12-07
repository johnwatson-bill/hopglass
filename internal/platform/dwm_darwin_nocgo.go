//go:build darwin && !cgo

package platform

// ApplyLiquidGlass is a no-op when cross-checking darwin without CGo.
func ApplyLiquidGlass(_ uintptr, _ bool) {}

// ApplyEmbeddedWindowIcon is a no-op on macOS.
func ApplyEmbeddedWindowIcon(_ uintptr) {}
