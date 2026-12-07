//go:build windows

package platform

import (
	"fmt"
	"os/exec"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	ofnOverwritePrompt = 0x00000002
	ofnNoChangeDir     = 0x00000008
	ofnPathMustExist   = 0x00000800
	ofnFileMustExist   = 0x00001000
	ofnExplorer        = 0x00080000

	cfUnicodeText = 13
	gmemMoveable  = 0x0002

	coinitApartmentThreaded = 0x2
	coinitDisableOLE1DDE    = 0x4
)

type openFileNameW struct {
	lStructSize       uint32
	hwndOwner         uintptr
	hInstance         uintptr
	lpstrFilter       *uint16
	lpstrCustomFilter *uint16
	nMaxCustFilter    uint32
	nFilterIndex      uint32
	lpstrFile         *uint16
	nMaxFile          uint32
	lpstrFileTitle    *uint16
	nMaxFileTitle     uint32
	lpstrInitialDir   *uint16
	lpstrTitle        *uint16
	flags             uint32
	nFileOffset       uint16
	nFileExtension    uint16
	lpstrDefExt       *uint16
	lCustData         uintptr
	lpfnHook          uintptr
	lpTemplateName    *uint16
	pvReserved        uintptr
	dwReserved        uint32
	flagsEx           uint32
}

var (
	modComdlg32          = windows.NewLazySystemDLL("comdlg32.dll")
	procGetSaveFileNameW = modComdlg32.NewProc("GetSaveFileNameW")
	procGetOpenFileNameW = modComdlg32.NewProc("GetOpenFileNameW")

	modOle32           = windows.NewLazySystemDLL("ole32.dll")
	procCoInitializeEx = modOle32.NewProc("CoInitializeEx")
	procCoUninitialize = modOle32.NewProc("CoUninitialize")

	modShell32        = windows.NewLazySystemDLL("shell32.dll")
	procShellExecuteW = modShell32.NewProc("ShellExecuteW")

	procOpenClipboard    = modUser32.NewProc("OpenClipboard")
	procCloseClipboard   = modUser32.NewProc("CloseClipboard")
	procEmptyClipboard   = modUser32.NewProc("EmptyClipboard")
	procSetClipboardData = modUser32.NewProc("SetClipboardData")
	procGetClipboardData = modUser32.NewProc("GetClipboardData")

	procGlobalAlloc   = modKernel32.NewProc("GlobalAlloc")
	procGlobalLock    = modKernel32.NewProc("GlobalLock")
	procGlobalUnlock  = modKernel32.NewProc("GlobalUnlock")
	procGlobalFree    = modKernel32.NewProc("GlobalFree")
	procRtlMoveMemory = modKernel32.NewProc("RtlMoveMemory")
)

// SaveFileDialog opens the native Windows Save File dialog safely from any goroutine.
func SaveFileDialog(_ uintptr, title, defaultName, defExt string, filterPairs ...string) (string, bool) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	hr, _, _ := procCoInitializeEx.Call(0, coinitApartmentThreaded|coinitDisableOLE1DDE)
	if hr == 0 || hr == 1 {
		defer procCoUninitialize.Call()
	}

	fileBuf := make([]uint16, 4096)
	if defaultName != "" {
		if u16, err := syscall.UTF16FromString(defaultName); err == nil {
			copy(fileBuf, u16)
		}
	}

	var filterU16 []uint16
	for _, s := range filterPairs {
		u, _ := syscall.UTF16FromString(s)
		filterU16 = append(filterU16, u...)
	}
	if len(filterU16) == 0 {
		u1, _ := syscall.UTF16FromString("All Files (*.*)")
		u2, _ := syscall.UTF16FromString("*.*")
		filterU16 = append(filterU16, u1...)
		filterU16 = append(filterU16, u2...)
	}
	filterU16 = append(filterU16, 0)

	titlePtr, _ := syscall.UTF16PtrFromString(title)
	defExtPtr, _ := syscall.UTF16PtrFromString(defExt)

	ofn := openFileNameW{
		lStructSize: uint32(unsafe.Sizeof(openFileNameW{})),
		hwndOwner:   0, // Must be 0 from non-UI goroutines so Win32 never rejects cross-thread modal owner
		lpstrFilter: &filterU16[0],
		lpstrFile:   &fileBuf[0],
		nMaxFile:    uint32(len(fileBuf)),
		lpstrTitle:  titlePtr,
		lpstrDefExt: defExtPtr,
		flags:       ofnOverwritePrompt | ofnPathMustExist | ofnNoChangeDir | ofnExplorer,
	}

	r, _, _ := procGetSaveFileNameW.Call(uintptr(unsafe.Pointer(&ofn)))
	if r == 0 {
		return "", false
	}
	return syscall.UTF16ToString(fileBuf), true
}

// OpenFileDialog opens the native Windows Open File dialog safely from any goroutine.
func OpenFileDialog(_ uintptr, title string, filterPairs ...string) (string, bool) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	hr, _, _ := procCoInitializeEx.Call(0, coinitApartmentThreaded|coinitDisableOLE1DDE)
	if hr == 0 || hr == 1 {
		defer procCoUninitialize.Call()
	}

	fileBuf := make([]uint16, 4096)

	var filterU16 []uint16
	for _, s := range filterPairs {
		u, _ := syscall.UTF16FromString(s)
		filterU16 = append(filterU16, u...)
	}
	if len(filterU16) == 0 {
		u1, _ := syscall.UTF16FromString("All Files (*.*)")
		u2, _ := syscall.UTF16FromString("*.*")
		filterU16 = append(filterU16, u1...)
		filterU16 = append(filterU16, u2...)
	}
	filterU16 = append(filterU16, 0)

	titlePtr, _ := syscall.UTF16PtrFromString(title)

	ofn := openFileNameW{
		lStructSize: uint32(unsafe.Sizeof(openFileNameW{})),
		hwndOwner:   0, // Must be 0 from non-UI goroutines so Win32 opens dialog cleanly without deadlock
		lpstrFilter: &filterU16[0],
		lpstrFile:   &fileBuf[0],
		nMaxFile:    uint32(len(fileBuf)),
		lpstrTitle:  titlePtr,
		flags:       ofnFileMustExist | ofnPathMustExist | ofnNoChangeDir | ofnExplorer,
	}

	r, _, _ := procGetOpenFileNameW.Call(uintptr(unsafe.Pointer(&ofn)))
	if r == 0 {
		return "", false
	}
	return syscall.UTF16ToString(fileBuf), true
}

// OpenURL opens a URL or file path using the default Windows handler.
func OpenURL(target string) error {
	verb, _ := syscall.UTF16PtrFromString("open")
	urlPtr, err := syscall.UTF16PtrFromString(target)
	if err != nil {
		return err
	}
	r, _, _ := procShellExecuteW.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(urlPtr)), 0, 0, 1)
	if r <= 32 {
		return fmt.Errorf("ShellExecuteW failed with code %d", r)
	}
	return nil
}

// OpenTextFile opens a plain text file (such as hosts) in the default OS text editor.
func OpenTextFile(path string) error {
	return exec.Command("notepad.exe", path).Start()
}

// CopyToClipboard copies UTF-8 text into the Windows clipboard.
func CopyToClipboard(text string) error {
	u16, err := syscall.UTF16FromString(text)
	if err != nil {
		return err
	}
	r, _, callErr := procOpenClipboard.Call(0)
	if r == 0 {
		return fmt.Errorf("OpenClipboard: %w", callErr)
	}
	defer procCloseClipboard.Call()

	procEmptyClipboard.Call()
	sizeBytes := uintptr(len(u16) * 2)
	hMem, _, allocErr := procGlobalAlloc.Call(gmemMoveable, sizeBytes)
	if hMem == 0 {
		return fmt.Errorf("GlobalAlloc: %w", allocErr)
	}
	ptr, _, lockErr := procGlobalLock.Call(hMem)
	if ptr == 0 {
		procGlobalFree.Call(hMem)
		return fmt.Errorf("GlobalLock: %w", lockErr)
	}
	procRtlMoveMemory.Call(ptr, uintptr(unsafe.Pointer(&u16[0])), sizeBytes)
	procGlobalUnlock.Call(hMem)

	setRes, _, setErr := procSetClipboardData.Call(cfUnicodeText, hMem)
	if setRes == 0 {
		procGlobalFree.Call(hMem)
		return fmt.Errorf("SetClipboardData: %w", setErr)
	}
	return nil
}

// ReadClipboard reads UTF-8 text from the Windows clipboard (for SSH terminal paste).
func ReadClipboard() (string, error) {
	r, _, callErr := procOpenClipboard.Call(0)
	if r == 0 {
		return "", fmt.Errorf("OpenClipboard: %w", callErr)
	}
	defer procCloseClipboard.Call()

	hMem, _, _ := procGetClipboardData.Call(cfUnicodeText)
	if hMem == 0 {
		return "", nil
	}
	ptr, _, _ := procGlobalLock.Call(hMem)
	if ptr == 0 {
		return "", nil
	}
	defer procGlobalUnlock.Call(hMem)

	const maxChars = 65536
	var out []uint16
	chunk := make([]uint16, 1024)
	for offset := uintptr(0); len(out) < maxChars; offset += uintptr(len(chunk) * 2) {
		procRtlMoveMemory.Call(uintptr(unsafe.Pointer(&chunk[0])), ptr+offset, uintptr(len(chunk)*2))
		for _, ch := range chunk {
			if ch == 0 {
				return syscall.UTF16ToString(out), nil
			}
			out = append(out, ch)
		}
	}
	return syscall.UTF16ToString(out), nil
}
