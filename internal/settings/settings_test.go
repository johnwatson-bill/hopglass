package settings

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"hopglass/internal/i18n"
)

func isolateConfigDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("AppData", dir)
	t.Setenv("APPDATA", dir)
	t.Setenv("HOME", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
	return dir
}

func TestLanguageSettingDefaultRoundtripAndMigration(t *testing.T) {
	isolateConfigDir(t)

	// 1. Default when file does not exist
	def := Default()
	if def.Language != i18n.ModeAuto {
		t.Fatalf("Default().Language = %q, want %q", def.Language, i18n.ModeAuto)
	}
	loaded := Load()
	if loaded.Language != i18n.ModeAuto {
		t.Fatalf("Load() on missing file Language = %q, want %q", loaded.Language, i18n.ModeAuto)
	}

	// 2. Roundtrip for each valid mode
	for _, mode := range []string{i18n.ModeRU, i18n.ModeEN, i18n.ModeAuto} {
		cfg := Default()
		cfg.Language = mode
		if err := Save(cfg); err != nil {
			t.Fatalf("Save(%q) error: %v", mode, err)
		}
		got := Load()
		if got.Language != mode {
			t.Fatalf("Load() after Save(%q) = %q, want %q", mode, got.Language, mode)
		}
	}

	// 3. Legacy settings.json without "language" field migrates to "auto"
	p := configPath()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	legacyJSON := `{"dark_mode": false, "auto_check_updates": true}`
	if err := os.WriteFile(p, []byte(legacyJSON), 0o644); err != nil {
		t.Fatalf("WriteFile legacy: %v", err)
	}
	gotLegacy := Load()
	if gotLegacy.Language != i18n.ModeAuto {
		t.Fatalf("legacy settings Language = %q, want %q", gotLegacy.Language, i18n.ModeAuto)
	}
	if gotLegacy.DarkMode {
		t.Fatalf("legacy settings DarkMode = true, want false")
	}

	// 4. Invalid language value in JSON normalizes to "auto"
	invalidJSON := `{"dark_mode": true, "language": "klingon"}`
	if err := os.WriteFile(p, []byte(invalidJSON), 0o644); err != nil {
		t.Fatalf("WriteFile invalid lang: %v", err)
	}
	gotInvalid := Load()
	if gotInvalid.Language != i18n.ModeAuto {
		t.Fatalf("invalid language value = %q, want %q", gotInvalid.Language, i18n.ModeAuto)
	}

	// 5. Corrupt JSON falls back to Default() with "auto"
	if err := os.WriteFile(p, []byte("{corrupt"), 0o644); err != nil {
		t.Fatalf("WriteFile corrupt: %v", err)
	}
	gotCorrupt := Load()
	if gotCorrupt.Language != i18n.ModeAuto {
		t.Fatalf("corrupt settings Language = %q, want %q", gotCorrupt.Language, i18n.ModeAuto)
	}

	// 6. Save normalizes invalid/untrimmed Language directly on disk (raw JSON check)
	cfgDirty := Default()
	cfgDirty.Language = "bad_lang"
	if err := Save(cfgDirty); err != nil {
		t.Fatalf("Save(dirty) error: %v", err)
	}
	rawBytes, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("ReadFile after Save(dirty): %v", err)
	}
	if !strings.Contains(string(rawBytes), `"language": "auto"`) {
		t.Fatalf("raw settings.json did not normalize invalid language to auto: %s", string(rawBytes))
	}
}
