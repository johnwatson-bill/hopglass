//go:build windows

package i18n

import (
	"os"
	"syscall"
	"unsafe"
)

var (
	kernel32DLL                  = syscall.NewLazyDLL("kernel32.dll")
	procGetUserDefaultUILanguage = kernel32DLL.NewProc("GetUserDefaultUILanguage")
	procGetUserDefaultLocaleName = kernel32DLL.NewProc("GetUserDefaultLocaleName")
)

const localeNameMaxLength = 85

func detectSystemLang() string {
	var langID uint16
	if err := procGetUserDefaultUILanguage.Find(); err == nil {
		r1, _, _ := procGetUserDefaultUILanguage.Call()
		langID = uint16(r1)
	}

	var localeName string
	if langID == 0 {
		if err := procGetUserDefaultLocaleName.Find(); err == nil {
			var buf [localeNameMaxLength]uint16
			r1, _, _ := procGetUserDefaultLocaleName.Call(
				uintptr(unsafe.Pointer(&buf[0])),
				uintptr(len(buf)),
			)
			if r1 > 0 {
				localeName = syscall.UTF16ToString(buf[:])
			}
		}
	}

	return resolveWindowsLang(langID, localeName, os.Getenv)
}
