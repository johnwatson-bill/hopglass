//go:build windows

package platform

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	dwmwaUseImmersiveDarkModeOld = 19
	dwmwaUseImmersiveDarkMode    = 20
	dwmwaWindowCornerPreference  = 33
	dwmwaBorderColor             = 34
	dwmwaCaptionColor            = 35
	dwmwaTextColor               = 36
	dwmwaSystemBackdropType      = 38

	dwmwcpRound = 2

	dwmsbtMainWindow      = 2 // Mica
	dwmsbtTransientWindow = 3 // Acrylic

	wcaAccentPolicy         = 19
	accentEnableBlurBehind  = 3
	accentEnableAcrylicBlur = 4
	wmSetIcon               = 0x0080
	iconSmall               = 0
	iconBig                 = 1
	imageIcon               = 1
	lrDefaultSize           = 0x0040
)

type accentPolicy struct {
	AccentState   uint32
	AccentFlags   uint32
	GradientColor uint32
	AnimationId   uint32
}

type windowCompositionAttribData struct {
	Attrib uint32
	Data   uintptr
	Size   uintptr
}

var (
	modDwmapi            = windows.NewLazySystemDLL("dwmapi.dll")
	procDwmSetWindowAttr = modDwmapi.NewProc("DwmSetWindowAttribute")
	modUser32            = windows.NewLazySystemDLL("user32.dll")
	procSetWinCompAttrib = modUser32.NewProc("SetWindowCompositionAttribute")
	procLoadImageW       = modUser32.NewProc("LoadImageW")
	procPostMessageW     = modUser32.NewProc("PostMessageW")
	modKernel32          = windows.NewLazySystemDLL("kernel32.dll")
	procGetModuleHandleW = modKernel32.NewProc("GetModuleHandleW")
)

func rgbToColorRef(r, g, b uint8) uint32 {
	return uint32(r) | (uint32(g) << 8) | (uint32(b) << 16)
}

func dwmSetAttr(hwnd uintptr, attr uint32, val *uint32) error {
	hr, _, _ := procDwmSetWindowAttr.Call(
		hwnd,
		uintptr(attr),
		uintptr(unsafe.Pointer(val)),
		unsafe.Sizeof(*val),
	)
	if hr != 0 {
		return windows.Errno(hr)
	}
	return nil
}

// ApplyLiquidGlass configures native Windows 11 Acrylic/Mica, rounded corners,
// immersive dark/light titlebar theming, and Windows 10 acrylic blur fallback.
func ApplyLiquidGlass(hwnd uintptr, darkMode bool) {
	if hwnd == 0 {
		return
	}

	var dark uint32
	if darkMode {
		dark = 1
	}

	// Immersive Dark Mode (Win10 2004+ / Win11)
	if err := dwmSetAttr(hwnd, dwmwaUseImmersiveDarkMode, &dark); err != nil {
		_ = dwmSetAttr(hwnd, dwmwaUseImmersiveDarkModeOld, &dark)
	}

	if IsWindows11() {
		// Native rounded corners (iOS / Win11 aesthetic)
		corner := uint32(dwmwcpRound)
		_ = dwmSetAttr(hwnd, dwmwaWindowCornerPreference, &corner)

		// Seamless titlebar & border colors matching our Apple-neutral palette
		var captionCol, textCol, borderCol uint32
		if darkMode {
			captionCol = rgbToColorRef(0x1C, 0x1C, 0x1E)
			textCol = rgbToColorRef(0xF5, 0xF5, 0xF7)
			borderCol = rgbToColorRef(0x3A, 0x3A, 0x3C)
		} else {
			captionCol = rgbToColorRef(0xF2, 0xF2, 0xF7)
			textCol = rgbToColorRef(0x1C, 0x1C, 0x1E)
			borderCol = rgbToColorRef(0xD1, 0xD1, 0xD6)
		}
		_ = dwmSetAttr(hwnd, dwmwaCaptionColor, &captionCol)
		_ = dwmSetAttr(hwnd, dwmwaTextColor, &textCol)
		_ = dwmSetAttr(hwnd, dwmwaBorderColor, &borderCol)

		// Enable native Windows 11 Acrylic / Mica backdrop where supported (22H2+)
		if SupportsSystemBackdrop() {
			backdrop := uint32(dwmsbtTransientWindow)
			if err := dwmSetAttr(hwnd, dwmwaSystemBackdropType, &backdrop); err != nil {
				backdrop = uint32(dwmsbtMainWindow)
				_ = dwmSetAttr(hwnd, dwmwaSystemBackdropType, &backdrop)
			}
		}
	} else {
		// Windows 10 fallback via SetWindowCompositionAttribute
		if procSetWinCompAttrib.Find() == nil {
			var tint uint32
			if darkMode {
				// ABGR: 0xCC1E1C1C
				tint = 0xCC1E1C1C
			} else {
				// ABGR: 0xCCF7F2F2
				tint = 0xCCF7F2F2
			}
			pol := accentPolicy{
				AccentState:   accentEnableAcrylicBlur,
				AccentFlags:   2,
				GradientColor: tint,
			}
			data := windowCompositionAttribData{
				Attrib: wcaAccentPolicy,
				Data:   uintptr(unsafe.Pointer(&pol)),
				Size:   unsafe.Sizeof(pol),
			}
			r, _, _ := procSetWinCompAttrib.Call(hwnd, uintptr(unsafe.Pointer(&data)))
			if r == 0 {
				pol.AccentState = accentEnableBlurBehind
				_, _, _ = procSetWinCompAttrib.Call(hwnd, uintptr(unsafe.Pointer(&data)))
			}
		}
	}
}

// ApplyEmbeddedWindowIcon asynchronously posts icon resource ID 1 (embedded via .syso) onto the HWND.
// PostMessageW is strictly required instead of SendMessageW because Gio's Win32ViewEvent runs while
// the Win32 main UI thread is waiting on the event goroutine (SendMessageW causes an instant deadlock).
func ApplyEmbeddedWindowIcon(hwnd uintptr) {
	if hwnd == 0 {
		return
	}
	hInst, _, _ := procGetModuleHandleW.Call(0)
	if hInst == 0 {
		return
	}
	// MAKEINTRESOURCEW(1) == uintptr(1)
	hIconBig, _, _ := procLoadImageW.Call(hInst, 1, imageIcon, 32, 32, 0)
	if hIconBig != 0 {
		_, _, _ = procPostMessageW.Call(hwnd, wmSetIcon, iconBig, hIconBig)
	}
	hIconSmall, _, _ := procLoadImageW.Call(hInst, 1, imageIcon, 16, 16, 0)
	if hIconSmall != 0 {
		_, _, _ = procPostMessageW.Call(hwnd, wmSetIcon, iconSmall, hIconSmall)
	}
}
