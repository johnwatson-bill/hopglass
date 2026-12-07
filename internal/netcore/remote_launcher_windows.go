//go:build windows

package netcore

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"hopglass/internal/i18n"
	"hopglass/internal/platform"
)

// LaunchExternalSSH opens PuTTY (when .ppk is provided or Pageant is running and putty.exe exists)
// or native Windows Terminal / OpenSSH ssh.exe with optional -i keyPath.
func LaunchExternalSSH(host string, port int, user, keyPath string) error {
	host = CleanHostInput(host)
	if host == "" {
		return errors.New(i18n.T("укажите хост", "enter host"))
	}
	if port <= 0 {
		port = 22
	}
	user = strings.TrimSpace(user)
	keyPath = strings.TrimSpace(keyPath)

	if strings.HasSuffix(strings.ToLower(keyPath), ".ppk") || (keyPath == "" && (findPageantWindow() != 0 || len(findPageantPipes()) > 0)) {
		if puttyPath, err := exec.LookPath("putty.exe"); err == nil {
			args := []string{"-ssh", "-P", fmt.Sprintf("%d", port)}
			if user != "" {
				args = append(args, "-l", user)
			}
			if keyPath != "" {
				args = append(args, "-i", keyPath)
			}
			args = append(args, host)
			return exec.Command(puttyPath, args...).Start()
		}
	}

	target := host
	if user != "" {
		target = user + "@" + host
	}
	sshArgs := []string{"ssh", "-p", fmt.Sprintf("%d", port)}
	if keyPath != "" && !strings.HasSuffix(strings.ToLower(keyPath), ".ppk") {
		sshArgs = append(sshArgs, "-i", keyPath)
	}
	sshArgs = append(sshArgs, target)

	if wt, err := exec.LookPath("wt.exe"); err == nil {
		return exec.Command(wt, sshArgs...).Start()
	}
	cmdArgs := append([]string{"/c", "start", "HopGlass SSH"}, sshArgs...)
	cmd := exec.Command("cmd.exe", cmdArgs...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.Start()
}

// LaunchRDP creates a clean temporary .rdp profile (with encrypted password 51 when provided)
// and starts Windows Remote Desktop (mstsc.exe).
func LaunchRDP(cfg RDPConfig) error {
	host := strings.TrimSpace(cfg.Host)
	if host == "" {
		return errors.New(i18n.T("укажите хост или IP для RDP", "enter host or IP for RDP"))
	}
	port := cfg.Port
	if port <= 0 {
		port = 3389
	}
	width, height := cfg.Width, cfg.Height
	if width <= 0 {
		width = 1600
	}
	if height <= 0 {
		height = 900
	}
	screenMode := 1
	if cfg.Fullscreen {
		screenMode = 2
	}

	var b strings.Builder
	fmt.Fprintf(&b, "full address:s:%s:%d\r\n", host, port)
	user := strings.TrimSpace(cfg.Username)
	domain := strings.TrimSpace(cfg.Domain)
	if user != "" {
		if domain != "" && !strings.Contains(user, `\`) && !strings.Contains(user, "@") {
			fmt.Fprintf(&b, "username:s:%s\\%s\r\n", domain, user)
		} else {
			fmt.Fprintf(&b, "username:s:%s\r\n", user)
		}
	}
	if domain != "" {
		fmt.Fprintf(&b, "domain:s:%s\r\n", domain)
	}
	if cfg.Password != "" {
		if encHex, err := platform.EncryptRDPPassword(cfg.Password); err == nil {
			fmt.Fprintf(&b, "password 51:b:%s\r\n", encHex)
			b.WriteString("prompt for credentials:i:0\r\n")
		} else {
			b.WriteString("prompt for credentials:i:1\r\n")
		}
	} else {
		b.WriteString("prompt for credentials:i:1\r\n")
	}

	fmt.Fprintf(&b, "screen mode id:i:%d\r\n", screenMode)
	fmt.Fprintf(&b, "desktopwidth:i:%d\r\n", width)
	fmt.Fprintf(&b, "desktopheight:i:%d\r\n", height)
	b.WriteString("smart sizing:i:1\r\n")
	b.WriteString("authentication level:i:2\r\n")
	b.WriteString("enablecredsspsupport:i:1\r\n")
	if cfg.RedirectClipboard {
		b.WriteString("redirectclipboard:i:1\r\n")
	} else {
		b.WriteString("redirectclipboard:i:0\r\n")
	}
	if cfg.RedirectDrives {
		b.WriteString("drivestoredirect:s:*\r\n")
	}

	tmpFile := filepath.Join(os.TempDir(), fmt.Sprintf("hopglass_%d.rdp", time.Now().UnixNano()))
	if err := os.WriteFile(tmpFile, []byte(b.String()), 0o600); err != nil {
		return err
	}
	args := []string{tmpFile}
	if cfg.AdminMode {
		args = append(args, "/admin")
	}
	cmd := exec.Command("mstsc.exe", args...)
	return cmd.Start()
}
