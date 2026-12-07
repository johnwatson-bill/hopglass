//go:build darwin

package netcore

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"hopglass/internal/i18n"
	"hopglass/internal/platform"
)

func shellQuotePOSIX(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// LaunchExternalSSH opens macOS Terminal.app and starts OpenSSH with optional -i keyPath.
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

	target := host
	if user != "" {
		target = user + "@" + host
	}
	parts := []string{"ssh", "-p", fmt.Sprintf("%d", port)}
	if keyPath != "" && !strings.HasSuffix(strings.ToLower(keyPath), ".ppk") {
		parts = append(parts, "-i", shellQuotePOSIX(keyPath))
	}
	parts = append(parts, shellQuotePOSIX(target))
	cmdLine := strings.Join(parts, " ")

	script := fmt.Sprintf(`tell application "Terminal"
	activate
	do script "%s"
end tell`, platform.EscapeAppleScript(cmdLine))
	return exec.Command("/usr/bin/osascript", "-e", script).Start()
}

// LaunchRDP generates a temporary .rdp file (never storing plaintext passwords) and opens it
// in Windows App / Microsoft Remote Desktop on macOS (or default .rdp handler).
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
	b.WriteString("prompt for credentials:i:1\r\n")
	fmt.Fprintf(&b, "screen mode id:i:%d\r\n", screenMode)
	fmt.Fprintf(&b, "desktopwidth:i:%d\r\n", width)
	fmt.Fprintf(&b, "desktopheight:i:%d\r\n", height)
	b.WriteString("smart sizing:i:1\r\n")
	b.WriteString("authentication level:i:2\r\n")
	b.WriteString("enablecredsspsupport:i:1\r\n")
	if cfg.AdminMode {
		b.WriteString("administrative session:i:1\r\n")
	}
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

	// Try official macOS RDP clients in order: Windows App -> Microsoft Remote Desktop -> OS default handler
	for _, appName := range []string{"Windows App", "Microsoft Remote Desktop"} {
		if _, err := os.Stat("/Applications/" + appName + ".app"); err == nil {
			if err := exec.Command("/usr/bin/open", "-a", appName, tmpFile).Start(); err == nil {
				return nil
			}
		}
	}
	if err := exec.Command("/usr/bin/open", tmpFile).Start(); err != nil {
		return fmt.Errorf(i18n.T("не найден RDP-клиент (установите Windows App из App Store): %w", "RDP client not found (install Windows App from App Store): %w"), err)
	}
	return nil
}
