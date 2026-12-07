//go:build darwin

package i18n

import (
	"context"
	"os"
	"os/exec"
	"time"
)

func detectSystemLang() string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	out, err := exec.CommandContext(ctx, "defaults", "read", "-g", "AppleLanguages").Output()
	if err == nil {
		if lang := ParseAppleLanguages(string(out)); lang != "" {
			return lang
		}
	}
	if lang := DetectEnvLang(os.Getenv); lang != "" {
		return lang
	}
	return LangEN
}
