//go:build !windows && !darwin

package i18n

import "os"

func detectSystemLang() string {
	if lang := DetectEnvLang(os.Getenv); lang != "" {
		return lang
	}
	return LangEN
}
