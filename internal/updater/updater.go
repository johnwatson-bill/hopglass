package updater

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Endpoint is the production manifest URL for HopGlass updates.
const Endpoint = "https://update.pcheck.info/hopglass/latest.json"

// PlatformAsset describes a downloadable release artifact for a specific OS/architecture.
type PlatformAsset struct {
	DownloadURL string `json:"download_url"`
	SHA256      string `json:"sha256"`
	Filename    string `json:"filename,omitempty"`
}

// Manifest mirrors server-templates/latest.json.
// Top-level download_url and sha256 remain for backward compatibility with older Windows clients.
type Manifest struct {
	Version     string                   `json:"version"`
	ReleaseDate string                   `json:"release_date"`
	DownloadURL string                   `json:"download_url"`
	SHA256      string                   `json:"sha256"`
	Platforms   map[string]PlatformAsset `json:"platforms,omitempty"`
	Changelog   []string                 `json:"changelog"`
}

// AssetForPlatform returns the download URL, expected SHA-256, and suggested filename for goos/goarch.
// Never falls back to a Windows .exe URL on macOS to avoid downloading the wrong OS binary.
func (m *Manifest) AssetForPlatform(goos, goarch string) (downloadURL, sha256Hex, filename string) {
	if m == nil {
		return "", "", ""
	}
	ver := strings.TrimPrefix(strings.TrimSpace(m.Version), "v")
	if goos == "darwin" {
		defName := fmt.Sprintf("HopGlass-%s-macos-universal.dmg", ver)
		for _, key := range []string{"darwin_" + goarch, "darwin_universal", "darwin"} {
			if a, ok := m.Platforms[key]; ok && strings.TrimSpace(a.DownloadURL) != "" {
				fn := strings.TrimSpace(a.Filename)
				if fn == "" {
					fn = defName
				}
				return strings.TrimSpace(a.DownloadURL), strings.TrimSpace(a.SHA256), fn
			}
		}
		return "", "", defName
	}

	defName := fmt.Sprintf("HopGlass-%s-win64.exe", ver)
	for _, key := range []string{"windows_" + goarch, "windows_amd64", "windows"} {
		if a, ok := m.Platforms[key]; ok && strings.TrimSpace(a.DownloadURL) != "" {
			fn := strings.TrimSpace(a.Filename)
			if fn == "" {
				fn = defName
			}
			return strings.TrimSpace(a.DownloadURL), strings.TrimSpace(a.SHA256), fn
		}
	}
	return strings.TrimSpace(m.DownloadURL), strings.TrimSpace(m.SHA256), defName
}

// AssetForCurrentOS resolves the manifest download target for the running OS/architecture.
func (m *Manifest) AssetForCurrentOS() (downloadURL, sha256Hex, filename string) {
	return m.AssetForPlatform(runtime.GOOS, runtime.GOARCH)
}

// CheckResult describes the outcome of checking for updates.
type CheckResult struct {
	Available   bool
	UpToDate    bool
	Unreachable bool
	Manifest    *Manifest
	Message     string
}

func strictHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS12,
				InsecureSkipVerify: false,
			},
		},
	}
}

// Check queries the update manifest endpoint with a strict 5-second timeout and strict TLS.
func Check(ctx context.Context, currentVersion string, endpoint string) CheckResult {
	if endpoint == "" {
		endpoint = Endpoint
	}
	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return CheckResult{Unreachable: true, Message: "Сервер обновлений недоступен"}
	}
	req.Header.Set("User-Agent", "HopGlass/"+strings.TrimPrefix(currentVersion, "v"))
	req.Header.Set("Accept", "application/json")

	resp, err := strictHTTPClient(5 * time.Second).Do(req)
	if err != nil {
		return CheckResult{Unreachable: true, Message: "Сервер обновлений недоступен"}
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return CheckResult{Unreachable: true, Message: "Сервер обновлений недоступен"}
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	if err != nil {
		return CheckResult{Unreachable: true, Message: "Сервер обновлений недоступен"}
	}

	var m Manifest
	if err := json.Unmarshal(body, &m); err != nil || strings.TrimSpace(m.Version) == "" {
		return CheckResult{Unreachable: true, Message: "Сервер обновлений недоступен"}
	}

	if IsNewer(m.Version, currentVersion) {
		return CheckResult{
			Available: true,
			Manifest:  &m,
			Message:   fmt.Sprintf("Доступна новая версия v%s", strings.TrimPrefix(m.Version, "v")),
		}
	}

	return CheckResult{
		UpToDate: true,
		Manifest: &m,
		Message:  fmt.Sprintf("Установлена актуальная версия (v%s)", strings.TrimPrefix(currentVersion, "v")),
	}
}

// IsNewer returns true if remote semver is strictly greater than current semver.
func IsNewer(remote, current string) bool {
	r := parseSemver(remote)
	c := parseSemver(current)
	for i := 0; i < 3; i++ {
		if r[i] > c[i] {
			return true
		}
		if r[i] < c[i] {
			return false
		}
	}
	return false
}

func parseSemver(v string) [3]int {
	v = strings.TrimSpace(strings.TrimPrefix(strings.ToLower(v), "v"))
	if idx := strings.IndexAny(v, "-+"); idx >= 0 {
		v = v[:idx]
	}
	parts := strings.Split(v, ".")
	var out [3]int
	for i := 0; i < 3 && i < len(parts); i++ {
		n, _ := strconv.Atoi(parts[i])
		out[i] = n
	}
	return out
}

// DownloadAndVerify downloads the release binary to destPath and checks its SHA-256 hash.
func DownloadAndVerify(ctx context.Context, downloadURL, expectedSHA256, destPath string) error {
	if strings.TrimSpace(downloadURL) == "" {
		return errors.New("пустой download_url в манифесте обновления")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, downloadURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "HopGlass-Updater")

	resp, err := strictHTTPClient(2 * time.Minute).Do(req)
	if err != nil {
		return fmt.Errorf("ошибка скачивания: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("сервер вернул статус %s", resp.Status)
	}

	tmpPath := destPath + ".download"
	f, err := os.Create(tmpPath)
	if err != nil {
		return err
	}

	hasher := sha256.New()
	_, copyErr := io.Copy(io.MultiWriter(f, hasher), io.LimitReader(resp.Body, 200*1024*1024))
	closeErr := f.Close()
	if copyErr != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("ошибка записи файла: %w", copyErr)
	}
	if closeErr != nil {
		_ = os.Remove(tmpPath)
		return closeErr
	}

	actualHash := hex.EncodeToString(hasher.Sum(nil))
	expected := strings.ToLower(strings.TrimSpace(expectedSHA256))
	if expected != "" && expected != "..." && expected != "pending_release_build" && actualHash != expected {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("контрольная сумма SHA-256 не совпала (получено %s, ожидалось %s)", actualHash, expected)
	}

	_ = os.Remove(destPath)
	if err := os.Rename(tmpPath, destPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}
