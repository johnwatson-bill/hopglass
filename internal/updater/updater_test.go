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
	"testing"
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
