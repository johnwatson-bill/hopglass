package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"hopglass/internal/i18n"
)

func TestIsNewer(t *testing.T) {
	cases := []struct {
		remote, current string
		want            bool
	}{
		{"1.0.1", "1.0.0", true},
		{"1.1.0", "1.0.9", true},
		{"2.0.0", "1.9.9", true},
		{"1.0.0", "1.0.0", false},
		{"v1.0.0", "1.0.0", false},
		{"0.9.9", "1.0.0", false},
	}
	for _, tc := range cases {
		if got := IsNewer(tc.remote, tc.current); got != tc.want {
			t.Errorf("IsNewer(%q, %q) = %v, want %v", tc.remote, tc.current, got, tc.want)
		}
	}
}

func TestCheckUnreachableAndMockUpdate(t *testing.T) {
	// 1. Live unreachable endpoint check (update.pcheck.info)
	live := Check(context.Background(), "1.0.0", Endpoint)
	t.Logf("Live update.pcheck.info check: available=%v upToDate=%v unreachable=%v msg=%q",
		live.Available, live.UpToDate, live.Unreachable, live.Message)

	// 2. Local TLS mock server with newer version & SHA-256 verification
	payload := []byte("HopGlass-test-binary-payload")
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/latest.json" {
			_ = json.NewEncoder(w).Encode(Manifest{
				Version:     "1.2.0",
				ReleaseDate: "2026-12-07",
				DownloadURL: srv.URL + "/bin.exe",
				SHA256:      hexSum,
				Changelog:   []string{"New release"},
			})
			return
		}
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	res := Check(context.Background(), "1.0.0", srv.URL+"/latest.json")
	if !res.Available || res.Manifest == nil || res.Manifest.Version != "1.2.0" {
		t.Fatalf("expected update available 1.2.0, got %+v", res)
	}

	dest := filepath.Join(t.TempDir(), "HopGlass-new.exe")
	if err := DownloadAndVerify(context.Background(), res.Manifest.DownloadURL, res.Manifest.SHA256, dest); err != nil {
		t.Fatalf("DownloadAndVerify failed: %v", err)
	}
	got, err := os.ReadFile(dest)
	if err != nil || string(got) != string(payload) {
		t.Fatalf("downloaded file mismatch: err=%v len=%d", err, len(got))
	}
}

func TestManifestAssetForPlatformSelectionAndIsolation(t *testing.T) {
	m := &Manifest{
		Version:     "2.5.0",
		DownloadURL: "https://update.pcheck.info/hopglass/HopGlass-2.5.0-win64.exe",
		SHA256:      "win_top_sha",
		Platforms: map[string]PlatformAsset{
			"windows_amd64": {
				DownloadURL: "https://update.pcheck.info/hopglass/HopGlass-2.5.0-win64.exe",
				SHA256:      "win_plat_sha",
				Filename:    "HopGlass-2.5.0-win64.exe",
			},
			"darwin_universal": {
				DownloadURL: "https://update.pcheck.info/hopglass/HopGlass-2.5.0-macos-universal.dmg",
				SHA256:      "mac_univ_sha",
				Filename:    "HopGlass-2.5.0-macos-universal.dmg",
			},
		},
	}

	u, s, f := m.AssetForPlatform("darwin", "arm64")
	if u != "https://update.pcheck.info/hopglass/HopGlass-2.5.0-macos-universal.dmg" || s != "mac_univ_sha" || f != "HopGlass-2.5.0-macos-universal.dmg" {
		t.Fatalf("darwin/arm64 mismatch: url=%q sha=%q file=%q", u, s, f)
	}

	u, s, f = m.AssetForPlatform("windows", "amd64")
	if u != "https://update.pcheck.info/hopglass/HopGlass-2.5.0-win64.exe" || s != "win_plat_sha" || f != "HopGlass-2.5.0-win64.exe" {
		t.Fatalf("windows/amd64 mismatch: url=%q sha=%q file=%q", u, s, f)
	}

	// Legacy Windows-only manifest must fall back for Windows, but MUST NOT serve .exe on macOS
	legacy := &Manifest{
		Version:     "2.4.3",
		DownloadURL: "https://update.pcheck.info/hopglass/HopGlass-2.4.3-win64.exe",
		SHA256:      "legacy_sha",
	}
	u, s, f = legacy.AssetForPlatform("windows", "amd64")
	if u != legacy.DownloadURL || s != "legacy_sha" || f != "HopGlass-2.4.3-win64.exe" {
		t.Fatalf("legacy windows fallback mismatch: url=%q sha=%q file=%q", u, s, f)
	}
	u, s, _ = legacy.AssetForPlatform("darwin", "arm64")
	if u != "" || s != "" {
		t.Fatalf("legacy manifest must not return Windows .exe URL on macOS: got url=%q sha=%q", u, s)
	}

	// Nil manifest safety
	var nilM *Manifest
	if u, s, f := nilM.AssetForPlatform("darwin", "arm64"); u != "" || s != "" || f != "" {
		t.Fatalf("nil manifest expected empty strings, got %q %q %q", u, s, f)
	}
}

func TestUpdaterLocalizedMessagesAndChangelog(t *testing.T) {
	origMode := i18n.Mode()
	t.Cleanup(func() { i18n.SetMode(origMode) })

	// 1. LocalizedChangelog selection & backward-compatibility fallback
	m := &Manifest{
		Version:     "2.6.0",
		Changelog:   []string{"Мультиязычность RU/EN"},
		ChangelogEN: []string{"Full RU/EN localization"},
	}
	i18n.SetMode(i18n.ModeRU)
	if got := m.LocalizedChangelog(); len(got) != 1 || got[0] != "Мультиязычность RU/EN" {
		t.Fatalf("RU LocalizedChangelog = %v, want RU slice", got)
	}
	i18n.SetMode(i18n.ModeEN)
	if got := m.LocalizedChangelog(); len(got) != 1 || got[0] != "Full RU/EN localization" {
		t.Fatalf("EN LocalizedChangelog = %v, want EN slice", got)
	}

	legacy := &Manifest{Version: "2.5.1", Changelog: []string{"Только RU"}}
	if got := legacy.LocalizedChangelog(); len(got) != 1 || got[0] != "Только RU" {
		t.Fatalf("EN fallback when ChangelogEN empty = %v, want RU fallback", got)
	}
	var nilM *Manifest
	if got := nilM.LocalizedChangelog(); got != nil {
		t.Fatalf("nil manifest LocalizedChangelog = %v, want nil", got)
	}

	// 2. Check() localized messages (available, up-to-date, unreachable)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fail" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(Manifest{
			Version:     "2.6.0",
			Changelog:   []string{"Рус"},
			ChangelogEN: []string{"Eng"},
		})
	}))
	defer srv.Close()

	i18n.SetMode(i18n.ModeRU)
	if res := Check(context.Background(), "2.5.1", srv.URL+"/ok"); res.Message != "Доступна новая версия v2.6.0" {
		t.Fatalf("RU available msg = %q", res.Message)
	}
	if res := Check(context.Background(), "2.6.0", srv.URL+"/ok"); res.Message != "Установлена актуальная версия (v2.6.0)" {
		t.Fatalf("RU up-to-date msg = %q", res.Message)
	}
	if res := Check(context.Background(), "2.6.0", srv.URL+"/fail"); res.Message != "Сервер обновлений недоступен" {
		t.Fatalf("RU unreachable msg = %q", res.Message)
	}

	i18n.SetMode(i18n.ModeEN)
	if res := Check(context.Background(), "2.5.1", srv.URL+"/ok"); res.Message != "Update available: v2.6.0" {
		t.Fatalf("EN available msg = %q", res.Message)
	}
	if res := Check(context.Background(), "2.6.0", srv.URL+"/ok"); res.Message != "Up to date (v2.6.0)" {
		t.Fatalf("EN up-to-date msg = %q", res.Message)
	}
	if res := Check(context.Background(), "2.6.0", srv.URL+"/fail"); res.Message != "Update server unreachable" {
		t.Fatalf("EN unreachable msg = %q", res.Message)
	}

	// 3. DownloadAndVerify error localization (empty URL, non-200 status, SHA-256 mismatch)
	if err := DownloadAndVerify(context.Background(), "", "", filepath.Join(t.TempDir(), "x")); err == nil || !strings.Contains(err.Error(), "empty download_url") {
		t.Fatalf("EN empty download_url err = %v", err)
	}
	if err := DownloadAndVerify(context.Background(), srv.URL+"/fail", "", filepath.Join(t.TempDir(), "x")); err == nil || !strings.Contains(err.Error(), "server returned status 500") {
		t.Fatalf("EN HTTP 500 err = %v", err)
	}
	if err := DownloadAndVerify(context.Background(), srv.URL+"/ok", "0000000000000000000000000000000000000000000000000000000000000000", filepath.Join(t.TempDir(), "x")); err == nil || !strings.Contains(err.Error(), "SHA-256 checksum mismatch") {
		t.Fatalf("EN SHA mismatch err = %v", err)
	}

	i18n.SetMode(i18n.ModeRU)
	if err := DownloadAndVerify(context.Background(), "", "", filepath.Join(t.TempDir(), "x")); err == nil || !strings.Contains(err.Error(), "пустой download_url") {
		t.Fatalf("RU empty download_url err = %v", err)
	}
	if err := DownloadAndVerify(context.Background(), srv.URL+"/fail", "", filepath.Join(t.TempDir(), "x")); err == nil || !strings.Contains(err.Error(), "сервер вернул статус 500") {
		t.Fatalf("RU HTTP 500 err = %v", err)
	}
	if err := DownloadAndVerify(context.Background(), srv.URL+"/ok", "0000000000000000000000000000000000000000000000000000000000000000", filepath.Join(t.TempDir(), "x")); err == nil || !strings.Contains(err.Error(), "контрольная сумма SHA-256 не совпала") {
		t.Fatalf("RU SHA mismatch err = %v", err)
	}
}
