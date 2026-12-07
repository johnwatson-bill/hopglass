package i18n

import (
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
)

const (
	// ModeAuto selects language automatically from the OS locale.
	ModeAuto = "auto"
	// ModeRU forces Russian UI strings.
	ModeRU = "ru"
	// ModeEN forces English UI strings.
	ModeEN = "en"

	// LangRU is the Russian resolved language code.
	LangRU = "ru"
	// LangEN is the English resolved language code.
	LangEN = "en"

	winPrimaryLangRussian = 0x19
)

var (
	stateMu    sync.RWMutex
	initOnce   sync.Once
	modeVal    = ModeAuto
	sysLangVal = LangEN
	isENAtom   atomic.Bool
)

func ensureInit() {
	initOnce.Do(func() {
		detected := detectSystemLang()
		if detected != LangRU {
			detected = LangEN
		}
		stateMu.Lock()
		sysLangVal = detected
		applyLocked()
		stateMu.Unlock()
	})
}

func applyLocked() {
	active := sysLangVal
	switch modeVal {
	case ModeRU:
		active = LangRU
	case ModeEN:
		active = LangEN
	}
	isENAtom.Store(active == LangEN)
}

// NormalizeMode validates a user language mode ("auto" | "ru" | "en").
// Unknown or empty values fall back to ModeAuto.
func NormalizeMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case ModeRU:
		return ModeRU
	case ModeEN:
		return ModeEN
	default:
		return ModeAuto
	}
}

// SetMode validates and applies the selected language mode immediately.
func SetMode(mode string) {
	ensureInit()
	norm := NormalizeMode(mode)
	stateMu.Lock()
	modeVal = norm
	applyLocked()
	stateMu.Unlock()
}

// Mode returns the currently selected language mode ("auto", "ru", or "en").
func Mode() string {
	ensureInit()
	stateMu.RLock()
	defer stateMu.RUnlock()
	return modeVal
}

// SystemLang returns the detected OS language ("ru" or "en").
func SystemLang() string {
	ensureInit()
	stateMu.RLock()
	defer stateMu.RUnlock()
	return sysLangVal
}

// Current returns the active resolved UI language ("ru" or "en").
func Current() string {
	ensureInit()
	if isENAtom.Load() {
		return LangEN
	}
	return LangRU
}

// IsEnglish reports whether the active UI language is English.
func IsEnglish() bool {
	ensureInit()
	return isENAtom.Load()
}

// T returns either ru or en depending on the currently active UI language.
func T(ru, en string) string {
	ensureInit()
	if isENAtom.Load() {
		return en
	}
	return ru
}

// Tf formats either the ru or en format string depending on the active UI language.
func Tf(ru, en string, args ...any) string {
	return fmt.Sprintf(T(ru, en), args...)
}

// ParseLocaleTag maps a locale tag (e.g. "ru-RU", "ru_RU.UTF-8", "en-US")
// to LangRU or LangEN. Returns "" for empty, C, POSIX, or invalid inputs.
func ParseLocaleTag(tag string) string {
	s := strings.TrimSpace(tag)
	if s == "" {
		return ""
	}
	if idx := strings.IndexAny(s, ".@"); idx >= 0 {
		s = s[:idx]
	}
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" || s == "c" || s == "posix" {
		return ""
	}
	primary := s
	if idx := strings.IndexAny(s, "-_"); idx >= 0 {
		primary = s[:idx]
	}
	if len(primary) < 2 || len(primary) > 3 {
		return ""
	}
	for i := 0; i < len(primary); i++ {
		if primary[i] < 'a' || primary[i] > 'z' {
			return ""
		}
	}
	if primary == LangRU {
		return LangRU
	}
	return LangEN
}

// ParseAppleLanguages parses the output of macOS `defaults read -g AppleLanguages`
// (e.g. `(\n    "ru-RU",\n    "en-US"\n)`). Kept cross-platform so tests run on Windows.
func ParseAppleLanguages(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) < 2 || s[0] != '(' || s[len(s)-1] != ')' {
		return ""
	}
	inner := s[1 : len(s)-1]
	fields := strings.FieldsFunc(inner, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r'
	})
	for _, f := range fields {
		tok := strings.TrimSpace(f)
		tok = strings.Trim(tok, `"`)
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if lang := ParseLocaleTag(tok); lang != "" {
			return lang
		}
	}
	return ""
}

// DetectEnvLang resolves language from POSIX environment variables LC_ALL, LC_MESSAGES, LANG.
func DetectEnvLang(getenv func(string) string) string {
	if getenv == nil {
		return ""
	}
	for _, key := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
		if lang := ParseLocaleTag(getenv(key)); lang != "" {
			return lang
		}
	}
	return ""
}

// resolveWindowsLang maps Win32 UI LANGID + locale name + env fallback to LangRU or LangEN.
func resolveWindowsLang(langID uint16, localeName string, getenv func(string) string) string {
	if langID != 0 {
		if (langID & 0x03FF) == winPrimaryLangRussian {
			return LangRU
		}
		return LangEN
	}
	if lang := ParseLocaleTag(localeName); lang != "" {
		return lang
	}
	if lang := DetectEnvLang(getenv); lang != "" {
		return lang
	}
	return LangEN
}

func setSystemLangForTest(lang string) {
	ensureInit()
	if lang != LangRU {
		lang = LangEN
	}
	stateMu.Lock()
	sysLangVal = lang
	applyLocked()
	stateMu.Unlock()
}
