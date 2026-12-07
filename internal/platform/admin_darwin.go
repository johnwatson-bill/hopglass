//go:build darwin

package platform

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"
)

var (
	macosVerOnce sync.Once
	macosVerStr  string
)

// WindowsBuild returns 0 on macOS (kept for cross-platform call compatibility).
func WindowsBuild() uint32 {
	return 0
}

// IsWindows11 returns false on macOS.
func IsWindows11() bool {
	return false
}

// SupportsSystemBackdrop reports whether native translucent/appearance window styling is supported.
func SupportsSystemBackdrop() bool {
	return true
}

// IsElevated reports whether the current process runs with root (sudo) privileges.
func IsElevated() bool {
	return os.Geteuid() == 0
}

// IsMacOS reports whether the host OS is macOS.
func IsMacOS() bool {
	return true
}

// OSDisplayName returns a human-readable macOS version string, e.g. "macOS 15.2 (arm64)".
func OSDisplayName() string {
	macosVerOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "/usr/bin/sw_vers", "-productVersion").Output()
		if err == nil {
			v := strings.TrimSpace(string(out))
			if v != "" {
				macosVerStr = fmt.Sprintf("macOS %s (%s)", v, runtime.GOARCH)
				return
			}
		}
		macosVerStr = fmt.Sprintf("macOS (%s)", runtime.GOARCH)
	})
	return macosVerStr
}
