//go:build darwin

package netcore

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"hopglass/internal/i18n"
)

func findDarwinWifiDevice() string {
	hwRaw, err := runDarwinCmd(2*time.Second, "/usr/sbin/networksetup", "-listallhardwareports")
	if err == nil {
		ports := parseMacOSHardwarePorts(hwRaw)
		for dev, name := range ports {
			low := strings.ToLower(name)
			if strings.Contains(low, "wi-fi") || strings.Contains(low, "airport") {
				return dev
			}
		}
	}
	return "en0"
}

// ListSavedWifiProfiles reads preferred Wi-Fi networks saved on macOS via `networksetup`.
// On macOS, Keychain prompts interactively per network for Wi-Fi passwords when non-root,
// so passwords are only read silently if running elevated (root); otherwise Protected=true is reported cleanly.
func ListSavedWifiProfiles() ([]SavedWifiProfile, error) {
	dev := findDarwinWifiDevice()
	raw, err := runDarwinCmd(3*time.Second, "/usr/sbin/networksetup", "-listpreferredwirelessnetworks", dev)
	if err != nil {
		return nil, fmt.Errorf(i18n.T("не удалось прочитать сохранённые сети Wi-Fi (%s): %w", "failed to read saved Wi-Fi networks (%s): %w"), dev, err)
	}
	names := parseMacOSPreferredWifiNetworks(raw)
	isRoot := os.Geteuid() == 0

	out := make([]SavedWifiProfile, 0, len(names))
	for _, ssid := range names {
		p := SavedWifiProfile{
			Name:           ssid,
			Auth:           "WPA2/WPA3",
			Encryption:     "AES",
			ConnectionMode: "auto",
			Protected:      true,
		}
		if isRoot {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			pwOut, pwErr := exec.CommandContext(ctx, "/usr/bin/security", "find-generic-password",
				"-D", "AirPort network password", "-a", ssid, "-w").Output()
			cancel()
			if pwErr == nil {
				p.Password = strings.TrimSpace(string(pwOut))
			}
		}
		out = append(out, p)
	}
	return out, nil
}

// RevealSavedWifiPassword fetches a single Wi-Fi network password on demand from macOS Keychain.
// Called asynchronously on explicit user click so macOS Keychain prompts once for the selected SSID.
func RevealSavedWifiPassword(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", errors.New(i18n.T("укажите имя сети Wi-Fi", "enter Wi-Fi network name"))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/security", "find-generic-password",
		"-D", "AirPort network password", "-a", name, "-w").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf(i18n.T("Keychain отказал или пароль не найден для «%s»: %s", "Keychain denied access or password not found for %q: %s"), name, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

// DeleteSavedWifiProfile removes a saved Wi-Fi profile from macOS preferred networks.
func DeleteSavedWifiProfile(name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New(i18n.T("укажите имя профиля Wi-Fi", "enter Wi-Fi profile name"))
	}
	dev := findDarwinWifiDevice()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/networksetup", "-removepreferredwirelessnetwork", dev, name).CombinedOutput()
	if err != nil {
		return fmt.Errorf(i18n.T("не удалось удалить профиль %q (нужны права sudo): %s (%w)", "failed to delete profile %q (sudo required): %s (%w)"), name, strings.TrimSpace(string(out)), err)
	}
	return nil
}
