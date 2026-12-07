//go:build windows

package platform

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

type rtlOSVersionInfoExW struct {
	dwOSVersionInfoSize uint32
	dwMajorVersion      uint32
	dwMinorVersion      uint32
	dwBuildNumber       uint32
	dwPlatformId        uint32
	szCSDVersion        [128]uint16
	wServicePackMajor   uint16
	wServicePackMinor   uint16
	wSuiteMask          uint16
	wProductType        byte
	wReserved           byte
}

var (
	modNtdll         = windows.NewLazySystemDLL("ntdll.dll")
	procRtlGetVer    = modNtdll.NewProc("RtlGetVersion")
	cachedBuild      uint32
	cachedBuildReady bool
)

// WindowsBuild returns the true Windows NT build number using RtlGetVersion.
func WindowsBuild() uint32 {
	if cachedBuildReady {
		return cachedBuild
	}
	var info rtlOSVersionInfoExW
	info.dwOSVersionInfoSize = uint32(unsafe.Sizeof(info))
	r, _, _ := procRtlGetVer.Call(uintptr(unsafe.Pointer(&info)))
	if r == 0 {
		cachedBuild = info.dwBuildNumber
	}
	cachedBuildReady = true
	return cachedBuild
}

// IsWindows11 reports whether the host OS is Windows 11 (build >= 22000).
func IsWindows11() bool {
	return WindowsBuild() >= 22000
}

// SupportsSystemBackdrop reports whether Windows 11 22H2+ DWMWA_SYSTEMBACKDROP_TYPE is available.
func SupportsSystemBackdrop() bool {
	return WindowsBuild() >= 22621
}

// IsElevated reports whether the current process runs with Administrator privileges.
func IsElevated() bool {
	tok := windows.GetCurrentProcessToken()
	return tok.IsElevated()
}

// IsMacOS reports whether the host OS is macOS.
func IsMacOS() bool {
	return false
}

// OSDisplayName returns a human-readable OS version string for diagnostics and About panel.
func OSDisplayName() string {
	if IsWindows11() {
		return fmt.Sprintf("Windows 11 (Build %d)", WindowsBuild())
	}
	return fmt.Sprintf("Windows 10 (Build %d)", WindowsBuild())
}
