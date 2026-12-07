//go:build windows

package platform

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"syscall"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modCrypt32             = windows.NewLazySystemDLL("crypt32.dll")
	procCryptProtectData   = modCrypt32.NewProc("CryptProtectData")
	procCryptUnprotectData = modCrypt32.NewProc("CryptUnprotectData")
	procLocalFree          = modKernel32.NewProc("LocalFree")
)

type dataBlob struct {
	cbData uint32
	pbData *byte
}

// ProtectBytes encrypts raw bytes for the current Windows user via DPAPI (CryptProtectData).
func ProtectBytes(plain []byte) ([]byte, error) {
	if len(plain) == 0 {
		return nil, nil
	}
	inBlob := dataBlob{
		cbData: uint32(len(plain)),
		pbData: &plain[0],
	}
	var outBlob dataBlob
	r, _, err := procCryptProtectData.Call(
		uintptr(unsafe.Pointer(&inBlob)),
		0, // szDataDescr
		0, // pOptionalEntropy
		0, // pvReserved
		0, // pPromptStruct
		0, // dwFlags (current user scope)
		uintptr(unsafe.Pointer(&outBlob)),
	)
	if r == 0 {
		return nil, err
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(outBlob.pbData)))

	out := make([]byte, outBlob.cbData)
	copy(out, unsafe.Slice(outBlob.pbData, outBlob.cbData))
	return out, nil
}

// UnprotectBytes decrypts DPAPI-protected bytes for the current Windows user.
func UnprotectBytes(cipher []byte) ([]byte, error) {
	if len(cipher) == 0 {
		return nil, nil
	}
	inBlob := dataBlob{
		cbData: uint32(len(cipher)),
		pbData: &cipher[0],
	}
	var outBlob dataBlob
	r, _, err := procCryptUnprotectData.Call(
		uintptr(unsafe.Pointer(&inBlob)),
		0,
		0,
		0,
		0,
		0,
		uintptr(unsafe.Pointer(&outBlob)),
	)
	if r == 0 {
		return nil, err
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(outBlob.pbData)))

	out := make([]byte, outBlob.cbData)
	copy(out, unsafe.Slice(outBlob.pbData, outBlob.cbData))
	return out, nil
}

// ProtectString encrypts a UTF-8 secret into a base64 DPAPI string safe to save in settings.json.
func ProtectString(secret string) (string, error) {
	if secret == "" {
		return "", nil
	}
	enc, err := ProtectBytes([]byte(secret))
	if err != nil {
		return "", err
	}
	return "dpapi:" + base64.StdEncoding.EncodeToString(enc), nil
}

// UnprotectString decrypts a DPAPI-encoded secret back to plain UTF-8 text.
func UnprotectString(encoded string) (string, error) {
	if encoded == "" {
		return "", nil
	}
	if strings.HasPrefix(encoded, "kc:") {
		return "", errors.New("пароль был зашифрован на macOS (Keychain) — введите его заново на Windows")
	}
	const prefix = "dpapi:"
	if len(encoded) < len(prefix) || encoded[:len(prefix)] != prefix {
		return encoded, nil
	}
	raw, err := base64.StdEncoding.DecodeString(encoded[len(prefix):])
	if err != nil {
		return "", err
	}
	plain, err := UnprotectBytes(raw)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// EncryptRDPPassword produces the exact hex string expected by Windows mstsc.exe's
// "password 51:b:<HEX>" field inside .rdp files (CryptProtectData of UTF-16LE password with "psw" descr).
func EncryptRDPPassword(password string) (string, error) {
	if password == "" {
		return "", errors.New("empty password")
	}
	u16 := utf16.Encode([]rune(password))
	raw := make([]byte, len(u16)*2)
	for i, v := range u16 {
		raw[i*2] = byte(v)
		raw[i*2+1] = byte(v >> 8)
	}
	descr, _ := syscall.UTF16PtrFromString("psw")
	inBlob := dataBlob{
		cbData: uint32(len(raw)),
		pbData: &raw[0],
	}
	var outBlob dataBlob
	r, _, err := procCryptProtectData.Call(
		uintptr(unsafe.Pointer(&inBlob)),
		uintptr(unsafe.Pointer(descr)),
		0,
		0,
		0,
		0,
		uintptr(unsafe.Pointer(&outBlob)),
	)
	if r == 0 {
		return "", err
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(outBlob.pbData)))

	enc := unsafe.Slice(outBlob.pbData, outBlob.cbData)
	return stringsToUpperHex(enc), nil
}

func stringsToUpperHex(b []byte) string {
	s := hex.EncodeToString(b)
	out := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'f' {
			c -= 32
		}
		out[i] = c
	}
	return string(out)
}
