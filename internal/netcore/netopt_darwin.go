//go:build darwin

package netcore

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"time"

	"hopglass/internal/i18n"
)

func runDarwinOptCmd(ctx context.Context, bin string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// ReadTCPStackState reads safe macOS TCP/IP sysctl parameters and maps them to TCPStackState.
func ReadTCPStackState(ctx context.Context) (TCPStackState, error) {
	keys := []string{
		"net.inet.tcp.doautorcvbuf",
		"net.inet.tcp.autorcvbufmax",
		"net.inet.tcp.autosndbufmax",
		"net.inet.tcp.ecn_initiate_out",
		"net.inet.tcp.delayed_ack",
		"net.inet.tcp.rfc1323",
		"net.inet.tcp.tso",
		"net.inet.tcp.lro",
	}
	vals := make(map[string]string, len(keys))
	var readAny bool
	for _, k := range keys {
		out, err := runDarwinOptCmd(ctx, "/usr/sbin/sysctl", "-n", k)
		if err == nil && out != "" {
			vals[k] = out
			readAny = true
		}
	}
	if !readAny {
		return TCPStackState{}, errors.New(i18n.T("не удалось прочитать параметры TCP/IP через sysctl", "failed to read TCP/IP settings via sysctl"))
	}
	return parseMacOSSysctlTCP(vals), nil
}

// ApplyTCPStackState applies safe official macOS sysctl TCP/IP parameters (always creating a backup first!).
func ApplyTCPStackState(ctx context.Context, target TCPStackState) (string, error) {
	if _, err := EnsureTCPStackBackup(ctx); err != nil {
		return "", fmt.Errorf(i18n.T("не удалось создать резервную копию перед изменением: %w", "failed to create backup before modifying: %w"), err)
	}

	type kv struct {
		key string
		val string
	}
	var pairs []kv
	if target.AutoTuning == "disabled" {
		pairs = append(pairs, kv{"net.inet.tcp.doautorcvbuf", "0"})
	} else if target.AutoTuning != "" {
		pairs = append(pairs,
			kv{"net.inet.tcp.doautorcvbuf", "1"},
			kv{"net.inet.tcp.autorcvbufmax", "16777216"},
			kv{"net.inet.tcp.autosndbufmax", "16777216"},
		)
	}
	if target.ECN == "enabled" {
		pairs = append(pairs, kv{"net.inet.tcp.ecn_initiate_out", "1"})
	} else if target.ECN == "disabled" {
		pairs = append(pairs, kv{"net.inet.tcp.ecn_initiate_out", "0"})
	}
	if target.Heuristics == "disabled" {
		pairs = append(pairs, kv{"net.inet.tcp.delayed_ack", "0"})
	} else if target.Heuristics == "enabled" {
		pairs = append(pairs, kv{"net.inet.tcp.delayed_ack", "3"})
	}
	if target.Timestamps == "disabled" {
		pairs = append(pairs, kv{"net.inet.tcp.rfc1323", "0"})
	} else if target.Timestamps == "enabled" {
		pairs = append(pairs, kv{"net.inet.tcp.rfc1323", "1"})
	}
	if target.RSS == "disabled" {
		pairs = append(pairs, kv{"net.inet.tcp.tso", "0"})
	} else if target.RSS == "enabled" {
		pairs = append(pairs, kv{"net.inet.tcp.tso", "1"})
	}
	if target.RSC == "disabled" {
		pairs = append(pairs, kv{"net.inet.tcp.lro", "0"})
	} else if target.RSC == "enabled" {
		pairs = append(pairs, kv{"net.inet.tcp.lro", "1"})
	}

	var applied int
	var errs []string
	for _, p := range pairs {
		if out, err := runDarwinOptCmd(ctx, "/usr/sbin/sysctl", "-w", p.key+"="+p.val); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %s (%v)", p.key, out, err))
		} else {
			applied++
		}
	}
	if applied == 0 && len(errs) > 0 {
		return "", fmt.Errorf(i18n.T("нужны права администратора (sudo) для sysctl: %s", "administrator privileges (sudo) required for sysctl: %s"), strings.Join(errs, "; "))
	}
	if len(errs) > 0 {
		return i18n.Tf("Применено %d параметров sysctl (часть пропущена системой)", "Applied %d sysctl settings (some skipped by OS)", applied), nil
	}
	return i18n.Tf("Успешно применено %d параметров TCP/IP macOS (бэкап сохранён)", "Successfully applied %d macOS TCP/IP settings (backup saved)", applied), nil
}

func resolveDarwinNetworkService(ifIndex uint32) (serviceName string, devName string, err error) {
	hwRaw, hwErr := runDarwinCmd(2*time.Second, "/usr/sbin/networksetup", "-listallhardwareports")
	if hwErr != nil {
		return "", "", fmt.Errorf(i18n.T("не удалось получить список сетевых служб macOS (networksetup): %w", "failed to list macOS network services (networksetup): %w"), hwErr)
	}
	hwPorts := parseMacOSHardwarePorts(hwRaw)

	if ifIndex == 0 {
		ifaces, lErr := ActiveBindableInterfaces()
		if lErr != nil || len(ifaces) == 0 {
			return "", "", errors.New(i18n.T("не найден активный сетевой адаптер", "no active network adapter found"))
		}
		for _, inf := range ifaces {
			if len(inf.Gateways) > 0 {
				ifIndex = inf.Index
				break
			}
		}
		if ifIndex == 0 {
			ifIndex = ifaces[0].Index
		}
	}

	nif, nErr := net.InterfaceByIndex(int(ifIndex))
	if nErr != nil {
		return "", "", fmt.Errorf(i18n.T("не найден интерфейс #%d: %w", "interface #%d not found: %w"), ifIndex, nErr)
	}
	devName = nif.Name
	serviceName = hwPorts[devName]
	if serviceName == "" {
		return "", "", fmt.Errorf(i18n.T("интерфейс %s не является системной сетевой службой macOS (выберите Wi-Fi или Ethernet)", "interface %s is not a macOS network service (select Wi-Fi or Ethernet)"), devName)
	}
	return serviceName, devName, nil
}

// ApplyAdapterDNS sets custom IPv4 DNS servers (or resets to DHCP Empty) for the macOS network service.
func ApplyAdapterDNS(ctx context.Context, ifIndex uint32, preset DNSPreset) (string, error) {
	svc, _, err := resolveDarwinNetworkService(ifIndex)
	if err != nil {
		return "", err
	}
	var args []string
	if preset.AutoDHCP {
		args = []string{"-setdnsservers", svc, "Empty"}
	} else {
		args = []string{"-setdnsservers", svc, preset.Primary}
		if preset.Secondary != "" {
			args = append(args, preset.Secondary)
		}
	}
	if out, err := runDarwinOptCmd(ctx, "/usr/sbin/networksetup", args...); err != nil {
		return "", fmt.Errorf(i18n.T("ошибка смены DNS для %s (могут потребоваться права sudo): %s (%w)", "failed to change DNS for %s (sudo may be required): %s (%w)"), svc, out, err)
	}
	_, _ = FlushWindowsDNSCache(ctx)
	if preset.AutoDHCP {
		return i18n.Tf("DNS для «%s» переключён на Авто (DHCP) и кэш очищен", "DNS for %q switched to Auto (DHCP) and cache flushed", svc), nil
	}
	return i18n.Tf("Для «%[1]s» установлен %[2]s (%[3]s, %[4]s) и кэш DNS очищен", "Set %[2]s (%[3]s, %[4]s) for %[1]q and flushed DNS cache", svc, preset.LocalizedName(), preset.Primary, preset.Secondary), nil
}

// FlushWindowsDNSCache clears the macOS DNS resolver cache (mDNSResponder).
func FlushWindowsDNSCache(ctx context.Context) (string, error) {
	if out, err := runDarwinOptCmd(ctx, "/usr/bin/dscacheutil", "-flushcache"); err != nil {
		return "", fmt.Errorf("dscacheutil: %s (%w)", out, err)
	}
	_, _ = runDarwinOptCmd(ctx, "/usr/bin/killall", "-HUP", "mDNSResponder")
	return i18n.T("Кэш DNS macOS успешно очищен", "macOS DNS cache flushed"), nil
}

// ClearWindowsARPCache clears the local macOS ARP neighbor cache.
func ClearWindowsARPCache(ctx context.Context) (string, error) {
	if out, err := runDarwinOptCmd(ctx, "/usr/sbin/arp", "-a", "-d"); err != nil {
		return "", fmt.Errorf(i18n.T("очистка ARP требует sudo: %s (%w)", "ARP cache clear requires sudo: %s (%w)"), out, err)
	}
	return i18n.T("ARP-таблица macOS очищена", "macOS ARP cache cleared"), nil
}

// RenewWindowsDHCP refreshes the DHCP IP lease on the primary active macOS interface.
func RenewWindowsDHCP(ctx context.Context) (string, error) {
	_, dev, err := resolveDarwinNetworkService(0)
	if err != nil {
		return "", err
	}
	if out, err := runDarwinOptCmd(ctx, "/usr/sbin/ipconfig", "set", dev, "DHCP"); err != nil {
		return "", fmt.Errorf(i18n.T("обновление DHCP для %s требует sudo: %s (%w)", "DHCP renew for %s requires sudo: %s (%w)"), dev, out, err)
	}
	return i18n.Tf("DHCP-аренда IP для %s успешно обновлена", "DHCP IP lease renewed for %s", dev), nil
}

// HostsFilePath returns the macOS hosts file path.
func HostsFilePath() string {
	return "/etc/hosts"
}
