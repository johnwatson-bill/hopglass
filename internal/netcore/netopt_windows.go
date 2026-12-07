//go:build windows

package netcore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

func runHiddenPowerShell(ctx context.Context, script string) (string, error) {
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func runHiddenCmd(ctx context.Context, exe string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// ReadTCPStackState reads the current Windows TCP/IP stack parameters locale-independently via PowerShell CIM.
func ReadTCPStackState(ctx context.Context) (TCPStackState, error) {
	ps := `$s = Get-NetTCPSetting -SettingName Internet; $o = Get-NetOffloadGlobalSetting; ` +
		`@{auto_tuning="$($s.AutoTuningLevelLocal)"; congestion_provider="$($s.CongestionProvider)"; ecn="$($s.EcnCapability)"; heuristics="$($s.ScalingHeuristics)"; timestamps="$($s.Timestamps)"; rss="$($o.ReceiveSideScaling)"; rsc="$($o.ReceiveSegmentCoalescing)"} | ConvertTo-Json -Compress`
	out, err := runHiddenPowerShell(ctx, ps)
	if err != nil {
		return TCPStackState{}, fmt.Errorf("не удалось прочитать стек TCP/IP: %w", err)
	}
	var st TCPStackState
	if err := json.Unmarshal([]byte(out), &st); err != nil {
		return TCPStackState{}, fmt.Errorf("ошибка разбора TCP/IP параметров: %w", err)
	}
	st.AutoTuning = strings.ToLower(strings.TrimSpace(st.AutoTuning))
	st.CongestionProvider = strings.ToLower(strings.TrimSpace(st.CongestionProvider))
	st.ECN = strings.ToLower(strings.TrimSpace(st.ECN))
	st.Heuristics = strings.ToLower(strings.TrimSpace(st.Heuristics))
	st.Timestamps = strings.ToLower(strings.TrimSpace(st.Timestamps))
	st.RSS = strings.ToLower(strings.TrimSpace(st.RSS))
	st.RSC = strings.ToLower(strings.TrimSpace(st.RSC))
	st.CapturedAt = time.Now()
	return st, nil
}

// ApplyTCPStackState applies safe official Windows netsh TCP/IP parameters (always creating a backup first!).
func ApplyTCPStackState(ctx context.Context, target TCPStackState) (string, error) {
	if _, err := EnsureTCPStackBackup(ctx); err != nil {
		return "", fmt.Errorf("не удалось создать резервную копию перед изменением: %w", err)
	}

	var cmds [][]string
	if v := normalizeNetshOpt(target.AutoTuning, "normal", "disabled", "restricted", "highlyrestricted"); v != "" {
		cmds = append(cmds, []string{"int", "tcp", "set", "global", "autotuninglevel=" + v})
	}
	if v := normalizeNetshOpt(target.RSS, "enabled", "disabled"); v != "" {
		cmds = append(cmds, []string{"int", "tcp", "set", "global", "rss=" + v})
	}
	if v := normalizeNetshOpt(target.RSC, "enabled", "disabled"); v != "" {
		cmds = append(cmds, []string{"int", "tcp", "set", "global", "rsc=" + v})
	}
	if v := normalizeNetshOpt(target.ECN, "disabled", "enabled", "default"); v != "" {
		cmds = append(cmds, []string{"int", "tcp", "set", "global", "ecncapability=" + v})
	}
	if v := normalizeNetshOpt(target.Timestamps, "disabled", "enabled", "default"); v != "" {
		cmds = append(cmds, []string{"int", "tcp", "set", "global", "timestamps=" + v})
	}
	if v := normalizeNetshOpt(target.Heuristics, "disabled", "enabled"); v != "" {
		cmds = append(cmds, []string{"int", "tcp", "set", "heuristics", v})
	}
	if v := normalizeNetshOpt(target.CongestionProvider, "cubic", "ctcp", "dctcp", "newreno", "default"); v != "" {
		cmds = append(cmds, []string{"int", "tcp", "set", "supplemental", "template=internet", "congestionprovider=" + v})
	}

	var applied int
	var errs []string
	for _, args := range cmds {
		if _, err := runHiddenCmd(ctx, "netsh", args...); err != nil {
			errs = append(errs, fmt.Sprintf("netsh %s: %v", strings.Join(args, " "), err))
		} else {
			applied++
		}
	}
	if applied == 0 && len(errs) > 0 {
		return "", errors.New(strings.Join(errs, "; "))
	}
	if len(errs) > 0 {
		return fmt.Sprintf("Применено %d параметров (часть пропущена системой)", applied), nil
	}
	return fmt.Sprintf("Успешно применено %d параметров TCP/IP (бэкап сохранён)", applied), nil
}

func normalizeNetshOpt(v string, allowed ...string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	for _, a := range allowed {
		if v == a {
			return v
		}
	}
	return ""
}

// ApplyAdapterDNS sets custom IPv4 DNS servers (or resets to DHCP Auto) for the given Windows adapter index.
func ApplyAdapterDNS(ctx context.Context, ifIndex uint32, preset DNSPreset) (string, error) {
	if ifIndex == 0 {
		ifaces, err := ActiveBindableInterfaces()
		if err != nil || len(ifaces) == 0 {
			return "", errors.New("не найден активный сетевой адаптер")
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

	var ps string
	if preset.AutoDHCP {
		ps = fmt.Sprintf("Set-DnsClientServerAddress -InterfaceIndex %d -ResetServerAddresses", ifIndex)
	} else {
		ps = fmt.Sprintf("Set-DnsClientServerAddress -InterfaceIndex %d -ServerAddresses @('%s','%s')", ifIndex, preset.Primary, preset.Secondary)
	}
	if out, err := runHiddenPowerShell(ctx, ps); err != nil {
		return "", fmt.Errorf("ошибка смены DNS: %s (%v)", out, err)
	}
	_, _ = runHiddenCmd(ctx, "ipconfig", "/flushdns")
	if preset.AutoDHCP {
		return "DNS переключён на Авто (DHCP) и кэш DNS очищен", nil
	}
	return fmt.Sprintf("Установлен %s (%s, %s) и кэш DNS очищен", preset.Name, preset.Primary, preset.Secondary), nil
}

// FlushWindowsDNSCache clears the Windows DNS resolver cache.
func FlushWindowsDNSCache(ctx context.Context) (string, error) {
	if _, err := runHiddenCmd(ctx, "ipconfig", "/flushdns"); err != nil {
		return "", err
	}
	return "Кэш DNS Windows успешно очищен", nil
}

// ClearWindowsARPCache clears the local ARP neighbor cache.
func ClearWindowsARPCache(ctx context.Context) (string, error) {
	if _, err := runHiddenCmd(ctx, "netsh", "interface", "ip", "delete", "arpcache"); err != nil {
		return "", err
	}
	return "ARP-таблица Windows очищена", nil
}

// RenewWindowsDHCP refreshes the DHCP IP lease cleanly.
func RenewWindowsDHCP(ctx context.Context) (string, error) {
	if _, err := runHiddenCmd(ctx, "ipconfig", "/renew"); err != nil {
		return "", err
	}
	return "DHCP-аренда IP успешно обновлена", nil
}

// HostsFilePath returns the Windows hosts file path.
func HostsFilePath() string {
	winDir := os.Getenv("WINDIR")
	if winDir == "" {
		winDir = `C:\Windows`
	}
	return filepath.Join(winDir, "System32", "drivers", "etc", "hosts")
}
