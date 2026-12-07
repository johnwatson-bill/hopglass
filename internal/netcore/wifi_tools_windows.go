//go:build windows

package netcore

import (
	"encoding/xml"
	"errors"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"hopglass/internal/i18n"
)

var (
	procWlanGetProfileList = modWlanapi.NewProc("WlanGetProfileList")
	procWlanGetProfile     = modWlanapi.NewProc("WlanGetProfile")
	procWlanDeleteProfile  = modWlanapi.NewProc("WlanDeleteProfile")
)

const wlanProfileGetPlaintextKey uint32 = 4

type wlanProfileInfo struct {
	ProfileName [256]uint16
	Flags       uint32
}

type wlanProfileInfoList struct {
	NumberOfItems uint32
	Index         uint32
	ProfileInfo   [1]wlanProfileInfo
}

type wlanProfileXML struct {
	Name           string `xml:"name"`
	ConnectionMode string `xml:"connectionMode"`
	MSM            struct {
		Security struct {
			AuthEncryption struct {
				Authentication string `xml:"authentication"`
				Encryption     string `xml:"encryption"`
			} `xml:"authEncryption"`
			SharedKey struct {
				KeyType     string `xml:"keyType"`
				Protected   bool   `xml:"protected"`
				KeyMaterial string `xml:"keyMaterial"`
			} `xml:"sharedKey"`
		} `xml:"security"`
	} `xml:"MSM"`
}

// ListSavedWifiProfiles reads all saved Windows Wi-Fi profiles directly via native wlanapi.dll
// (100% locale-independent, zero netsh/CP866 issues).
func ListSavedWifiProfiles() ([]SavedWifiProfile, error) {
	var negotiated uint32
	var handle windows.Handle
	ret, _, _ := procWlanOpenHandle.Call(2, 0, uintptr(unsafe.Pointer(&negotiated)), uintptr(unsafe.Pointer(&handle)))
	if ret != 0 {
		return nil, errors.New(i18n.T("служба WLAN недоступна", "WLAN service unavailable"))
	}
	defer procWlanCloseHandle.Call(uintptr(handle), 0)

	var ifListPtr *wlanInterfaceInfoList
	ret, _, _ = procWlanEnumInterfaces.Call(uintptr(handle), 0, uintptr(unsafe.Pointer(&ifListPtr)))
	if ret != 0 || ifListPtr == nil || ifListPtr.NumberOfItems == 0 {
		return nil, errors.New(i18n.T("Wi-Fi адаптер не найден", "Wi-Fi adapter not found"))
	}
	defer procWlanFreeMemory.Call(uintptr(unsafe.Pointer(ifListPtr)))

	ifSlice := unsafe.Slice(&ifListPtr.InterfaceInfo[0], ifListPtr.NumberOfItems)
	guid := ifSlice[0].InterfaceGuid

	var profListPtr *wlanProfileInfoList
	ret, _, _ = procWlanGetProfileList.Call(uintptr(handle), uintptr(unsafe.Pointer(&guid)), 0, uintptr(unsafe.Pointer(&profListPtr)))
	if ret != 0 || profListPtr == nil {
		return nil, errors.New(i18n.T("не удалось прочитать список Wi-Fi профилей", "failed to read Wi-Fi profile list"))
	}
	defer procWlanFreeMemory.Call(uintptr(unsafe.Pointer(profListPtr)))

	if profListPtr.NumberOfItems == 0 {
		return nil, nil
	}
	entries := unsafe.Slice(&profListPtr.ProfileInfo[0], profListPtr.NumberOfItems)
	out := make([]SavedWifiProfile, 0, len(entries))

	for _, e := range entries {
		name := windows.UTF16ToString(e.ProfileName[:])
		if name == "" {
			continue
		}
		sp := SavedWifiProfile{Name: name}

		nameUTF16, err := syscall.UTF16PtrFromString(name)
		if err == nil {
			var xmlPtr *uint16
			flags := wlanProfileGetPlaintextKey
			var access uint32
			r2, _, _ := procWlanGetProfile.Call(
				uintptr(handle),
				uintptr(unsafe.Pointer(&guid)),
				uintptr(unsafe.Pointer(nameUTF16)),
				0,
				uintptr(unsafe.Pointer(&xmlPtr)),
				uintptr(unsafe.Pointer(&flags)),
				uintptr(unsafe.Pointer(&access)),
			)
			if r2 == 0 && xmlPtr != nil {
				xmlStr := windows.UTF16PtrToString(xmlPtr)
				procWlanFreeMemory.Call(uintptr(unsafe.Pointer(xmlPtr)))
				var parsed wlanProfileXML
				if xml.Unmarshal([]byte(xmlStr), &parsed) == nil {
					sp.ConnectionMode = parsed.ConnectionMode
					sp.Auth = formatWifiAuth(parsed.MSM.Security.AuthEncryption.Authentication)
					sp.Encryption = parsed.MSM.Security.AuthEncryption.Encryption
					sp.Protected = parsed.MSM.Security.SharedKey.Protected
					if !parsed.MSM.Security.SharedKey.Protected {
						sp.Password = parsed.MSM.Security.SharedKey.KeyMaterial
					}
				}
			}
		}
		out = append(out, sp)
	}
	return out, nil
}

// DeleteSavedWifiProfile removes a saved Windows Wi-Fi profile by name via native WlanDeleteProfile.
func DeleteSavedWifiProfile(name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New(i18n.T("пустое имя профиля", "empty profile name"))
	}
	var negotiated uint32
	var handle windows.Handle
	ret, _, _ := procWlanOpenHandle.Call(2, 0, uintptr(unsafe.Pointer(&negotiated)), uintptr(unsafe.Pointer(&handle)))
	if ret != 0 {
		return errors.New(i18n.T("служба WLAN недоступна", "WLAN service unavailable"))
	}
	defer procWlanCloseHandle.Call(uintptr(handle), 0)

	var ifListPtr *wlanInterfaceInfoList
	ret, _, _ = procWlanEnumInterfaces.Call(uintptr(handle), 0, uintptr(unsafe.Pointer(&ifListPtr)))
	if ret != 0 || ifListPtr == nil || ifListPtr.NumberOfItems == 0 {
		return errors.New(i18n.T("Wi-Fi адаптер не найден", "Wi-Fi adapter not found"))
	}
	defer procWlanFreeMemory.Call(uintptr(unsafe.Pointer(ifListPtr)))

	ifSlice := unsafe.Slice(&ifListPtr.InterfaceInfo[0], ifListPtr.NumberOfItems)
	guid := ifSlice[0].InterfaceGuid

	nameUTF16, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	ret, _, _ = procWlanDeleteProfile.Call(uintptr(handle), uintptr(unsafe.Pointer(&guid)), uintptr(unsafe.Pointer(nameUTF16)), 0)
	if ret != 0 {
		return errors.New(i18n.T("не удалось удалить профиль Wi-Fi", "failed to delete Wi-Fi profile"))
	}
	return nil
}

// RevealSavedWifiPassword returns the saved Wi-Fi password for name from Windows WLAN profiles.
func RevealSavedWifiPassword(name string) (string, error) {
	profs, err := ListSavedWifiProfiles()
	if err != nil {
		return "", err
	}
	for _, p := range profs {
		if p.Name == name {
			return p.Password, nil
		}
	}
	return "", errors.New(i18n.T("профиль Wi-Fi не найден", "Wi-Fi profile not found"))
}

func formatWifiAuth(raw string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "WPA3SAE":
		return "WPA3-Personal"
	case "WPA2PSK":
		return "WPA2-Personal"
	case "WPAPSK":
		return "WPA-Personal"
	case "WPA2":
		return "WPA2-Enterprise"
	case "OPEN":
		return i18n.T("Открытая", "Open")
	default:
		if raw == "" {
			return "—"
		}
		return raw
	}
}
