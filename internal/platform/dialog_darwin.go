//go:build darwin

package platform

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// SaveFileDialog opens a native macOS Save File dialog via osascript safely from any goroutine.
func SaveFileDialog(_ uintptr, title, defaultName, defExt string, _ ...string) (string, bool) {
	script := fmt.Sprintf(`POSIX path of (choose file name with prompt "%s" default name "%s")`,
		EscapeAppleScript(title), EscapeAppleScript(defaultName))
	out, err := exec.Command("/usr/bin/osascript", "-e", script).Output()
	if err != nil {
		return "", false
	}
	path := strings.TrimSpace(string(out))
	if path == "" {
		return "", false
	}
	if defExt != "" && filepath.Ext(path) == "" {
		path += "." + strings.TrimPrefix(defExt, ".")
	}
	return path, true
}

// OpenFileDialog opens a native macOS Open File dialog via osascript safely from any goroutine.
func OpenFileDialog(_ uintptr, title string, _ ...string) (string, bool) {
	script := fmt.Sprintf(`POSIX path of (choose file with prompt "%s")`, EscapeAppleScript(title))
	out, err := exec.Command("/usr/bin/osascript", "-e", script).Output()
	if err != nil {
		return "", false
	}
	path := strings.TrimSpace(string(out))
	if path == "" {
		return "", false
	}
	return path, true
}

// OpenURL opens a URL or file path using macOS open.
func OpenURL(target string) error {
	if strings.TrimSpace(target) == "" {
		return errors.New("пустой URL")
	}
	return exec.Command("/usr/bin/open", target).Start()
}

// OpenTextFile opens a plain text file (such as /etc/hosts) in the default macOS text editor.
func OpenTextFile(path string) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("пустой путь к файлу")
	}
	return exec.Command("/usr/bin/open", "-t", path).Start()
}

// CopyToClipboard copies UTF-8 text into the macOS clipboard using pbcopy.
func CopyToClipboard(text string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/pbcopy")
	cmd.Stdin = strings.NewReader(text)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("pbcopy: %w", err)
	}
	return nil
}

// ReadClipboard reads UTF-8 text from the macOS clipboard using pbpaste (capped at 512 KB).
func ReadClipboard() (string, error) {
	const maxBytes = 512 * 1024
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/pbpaste")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return "", err
	}
	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("pbpaste: %w", err)
	}
	var buf bytes.Buffer
	n, _ := io.Copy(&buf, io.LimitReader(stdout, maxBytes+1))
	_ = stdout.Close()
	truncated := n > maxBytes
	if truncated {
		buf.Truncate(maxBytes)
		cancel() // Stop pbpaste immediately instead of waiting for 3s timeout on SIGPIPE
		_ = cmd.Wait()
		return buf.String(), nil
	}
	if err := cmd.Wait(); err != nil {
		return "", fmt.Errorf("pbpaste: %w", err)
	}
	return buf.String(), nil
}
