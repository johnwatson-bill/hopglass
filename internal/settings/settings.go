package settings

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"hopglass/internal/i18n"
)

// RemoteProfile stores a saved SSH / RDP / VNC / Telnet server session.
// Passwords are stored encrypted via Windows DPAPI ("dpapi:...") — never plaintext on disk.
type RemoteProfile struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Group         string `json:"group,omitempty"`
	Protocol      string `json:"protocol"` // SSH, RDP, VNC, Telnet
	Host          string `json:"host"`
	Port          int    `json:"port"`
	Username      string `json:"username,omitempty"`
	Domain        string `json:"domain,omitempty"`
	PasswordEnc   string `json:"password_enc,omitempty"`
	KeyPath       string `json:"key_path,omitempty"`
	RDPResolution int    `json:"rdp_res,omitempty"` // 0: 1280x720, 1: 1600x900, 2: 1920x1080, 3: Fullscreen
	RDPAdmin      bool   `json:"rdp_admin,omitempty"`
	RDPClipboard  bool   `json:"rdp_clipboard,omitempty"`
	RDPDrives     bool   `json:"rdp_drives,omitempty"`
	Notes         string `json:"notes,omitempty"`
}

// NewProfileID generates a lightweight unique profile ID.
func NewProfileID() string {
	return fmt.Sprintf("srv_%d", time.Now().UnixNano())
}

// SpeedHistoryEntry persists one completed speedtest record across app restarts.
type SpeedHistoryEntry struct {
	Timestamp    time.Time `json:"timestamp"`
	ProviderName string    `json:"provider_name"`
	ServerHost   string    `json:"server_host"`
	ClientIP     string    `json:"client_ip"`
	DownloadMbps float64   `json:"download_mbps"`
	UploadMbps   float64   `json:"upload_mbps"`
	PingMs       float64   `json:"ping_ms"`
	JitterMs     float64   `json:"jitter_ms"`
	TotalBytes   uint64    `json:"total_bytes"`
}

// Config holds persistent user preferences for HopGlass.
type Config struct {
	DarkMode         bool                `json:"dark_mode"`
	Language         string              `json:"language,omitempty"`
	AutoCheckUpdates bool                `json:"auto_check_updates"`
	LastInterface    string              `json:"last_interface"`
	MTRHistory       []string            `json:"mtr_history"`
	PingTargets      []string            `json:"ping_targets"`
	RemoteProfiles   []RemoteProfile     `json:"remote_profiles"`
	SpeedHistory     []SpeedHistoryEntry `json:"speed_history,omitempty"`
}

var mu sync.Mutex

// Default returns sensible Apple-inspired defaults.
func Default() Config {
	return Config{
		DarkMode:         true,
		Language:         i18n.ModeAuto,
		AutoCheckUpdates: true,
		LastInterface:    "",
		MTRHistory:       []string{"1.1.1.1", "8.8.8.8", "cloudflare.com", "google.com"},
		PingTargets:      []string{"1.1.1.1", "8.8.8.8", "9.9.9.9"},
		RemoteProfiles: []RemoteProfile{
			{ID: "def_ssh_router", Name: "Router SSH", Group: "LAN", Protocol: "SSH", Host: "192.168.1.1", Port: 22, Username: "admin"},
			{ID: "def_rdp_win", Name: "Windows Server RDP", Group: "Office", Protocol: "RDP", Host: "192.168.1.10", Port: 3389, Username: "Administrator", RDPResolution: 1, RDPClipboard: true},
			{ID: "def_vnc_desk", Name: "Desktop VNC", Group: "LAN", Protocol: "VNC", Host: "192.168.1.10", Port: 5900},
		},
	}
}

func configPath() string {
	dir, err := os.UserConfigDir()
	if err != nil || dir == "" {
		dir = "."
	}
	return filepath.Join(dir, "HopGlass", "settings.json")
}

// Load reads settings from disk, falling back to Default on missing/corrupt file.
func Load() Config {
	mu.Lock()
	defer mu.Unlock()

	cfg := Default()
	data, err := os.ReadFile(configPath())
	if err != nil {
		return cfg
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Default()
	}
	cfg.Language = i18n.NormalizeMode(cfg.Language)
	if len(cfg.MTRHistory) == 0 {
		cfg.MTRHistory = Default().MTRHistory
	}
	if len(cfg.PingTargets) == 0 {
		cfg.PingTargets = Default().PingTargets
	}
	if len(cfg.RemoteProfiles) == 0 {
		cfg.RemoteProfiles = Default().RemoteProfiles
	}
	// Backfill IDs for profiles saved by v1.1.0
	for i := range cfg.RemoteProfiles {
		if cfg.RemoteProfiles[i].ID == "" {
			cfg.RemoteProfiles[i].ID = fmt.Sprintf("migrated_%d", i+1)
		}
	}
	return cfg
}

// Save writes settings to disk.
func Save(cfg Config) error {
	mu.Lock()
	defer mu.Unlock()

	cfg.Language = i18n.NormalizeMode(cfg.Language)
	p := configPath()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(p, data, 0o644)
}

// AddMTRHistory inserts host at the front of MTRHistory without duplicates (max 12).
func (c *Config) AddMTRHistory(host string) {
	host = strings.TrimSpace(host)
	if host == "" {
		return
	}
	out := []string{host}
	for _, h := range c.MTRHistory {
		if !strings.EqualFold(h, host) {
			out = append(out, h)
		}
		if len(out) >= 12 {
			break
		}
	}
	c.MTRHistory = out
}

// UpsertRemoteProfile updates an existing profile by ID or inserts a new one at the top.
func (c *Config) UpsertRemoteProfile(pr RemoteProfile) {
	if pr.ID == "" {
		pr.ID = NewProfileID()
	}
	for i := range c.RemoteProfiles {
		if c.RemoteProfiles[i].ID == pr.ID {
			c.RemoteProfiles[i] = pr
			return
		}
	}
	c.RemoteProfiles = append([]RemoteProfile{pr}, c.RemoteProfiles...)
}

// DeleteRemoteProfile removes a profile by ID.
func (c *Config) DeleteRemoteProfile(id string) {
	out := c.RemoteProfiles[:0]
	for _, p := range c.RemoteProfiles {
		if p.ID != id {
			out = append(out, p)
		}
	}
	c.RemoteProfiles = out
}
