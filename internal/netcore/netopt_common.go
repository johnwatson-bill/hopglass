package netcore

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"hopglass/internal/i18n"
)

// TCPStackState represents the official, safe OS TCP/IP & offload settings (Windows netsh / macOS sysctl).
type TCPStackState struct {
	AutoTuning         string    `json:"auto_tuning"`         // normal, disabled, restricted, highlyrestricted, experimental
	CongestionProvider string    `json:"congestion_provider"` // cubic, ctcp, dctcp, newreno, default
	ECN                string    `json:"ecn"`                 // disabled, enabled, default
	Heuristics         string    `json:"heuristics"`          // disabled, enabled
	Timestamps         string    `json:"timestamps"`          // disabled, enabled, default
	RSS                string    `json:"rss"`                 // enabled, disabled
	RSC                string    `json:"rsc"`                 // enabled, disabled
	CapturedAt         time.Time `json:"captured_at"`
}

// DNSPreset defines one fast public DNS provider or automatic DHCP mode.
type DNSPreset struct {
	ID        string
	Name      string
	Desc      string
	Primary   string
	Secondary string
	AutoDHCP  bool
}

// LocalizedName returns the preset name in the current UI language.
func (p DNSPreset) LocalizedName() string {
	switch p.ID {
	case "dhcp":
		return i18n.T("Авто (DHCP роутера)", "Auto (Router DHCP)")
	case "yandex":
		return i18n.T("Яндекс DNS", "Yandex DNS")
	case "cloudflare":
		return "Cloudflare DNS"
	case "google":
		return "Google Public DNS"
	case "quad9":
		return i18n.T("Quad9 (защита)", "Quad9 (Security)")
	case "adguard":
		return "AdGuard DNS"
	default:
		return p.Name
	}
}

// LocalizedDesc returns the preset description in the current UI language.
func (p DNSPreset) LocalizedDesc() string {
	switch p.ID {
	case "dhcp":
		return i18n.T("Получать DNS автоматически от роутера/провайдера", "Obtain DNS automatically from router/ISP")
	case "yandex":
		return i18n.T("Быстрый базовый DNS по РФ и СНГ", "Fast base DNS for RU & CIS")
	case "cloudflare":
		return i18n.T("Минимальный пинг по миру, без фильтрации", "Lowest global ping, unfiltered")
	case "google":
		return i18n.T("Надёжный глобальный DNS", "Reliable global DNS")
	case "quad9":
		return i18n.T("Блокирует фишинг и вредоносные домены", "Blocks phishing and malicious domains")
	case "adguard":
		return i18n.T("Блокировка рекламы и трекеров на уровне DNS", "DNS-level ad and tracker blocking")
	default:
		return p.Desc
	}
}

// GetBuiltinDNSPresets returns all built-in DNS presets with live localized names and descriptions.
func GetBuiltinDNSPresets() []DNSPreset {
	out := make([]DNSPreset, len(BuiltinDNSPresets))
	for i, p := range BuiltinDNSPresets {
		p.Name = p.LocalizedName()
		p.Desc = p.LocalizedDesc()
		out[i] = p
	}
	return out
}

// BuiltinDNSPresets lists trusted DNS presets for 1-click switching & live benchmarking.
var BuiltinDNSPresets = []DNSPreset{
	{ID: "dhcp", Name: i18n.T("Авто (DHCP роутера)", "Auto (Router DHCP)"), Desc: i18n.T("Получать DNS автоматически от роутера/провайдера", "Obtain DNS automatically from router/ISP"), AutoDHCP: true},
	{ID: "yandex", Name: i18n.T("Яндекс DNS", "Yandex DNS"), Desc: i18n.T("Быстрый базовый DNS по РФ и СНГ", "Fast base DNS for RU & CIS"), Primary: "77.88.8.8", Secondary: "77.88.8.1"},
	{ID: "cloudflare", Name: "Cloudflare DNS", Desc: i18n.T("Минимальный пинг по миру, без фильтрации", "Lowest global ping, unfiltered"), Primary: "1.1.1.1", Secondary: "1.0.0.1"},
	{ID: "google", Name: "Google Public DNS", Desc: i18n.T("Надёжный глобальный DNS", "Reliable global DNS"), Primary: "8.8.8.8", Secondary: "8.8.4.4"},
	{ID: "quad9", Name: i18n.T("Quad9 (защита)", "Quad9 (Security)"), Desc: i18n.T("Блокирует фишинг и вредоносные домены", "Blocks phishing and malicious domains"), Primary: "9.9.9.9", Secondary: "149.112.112.112"},
	{ID: "adguard", Name: "AdGuard DNS", Desc: i18n.T("Блокировка рекламы и трекеров на уровне DNS", "DNS-level ad and tracker blocking"), Primary: "94.140.14.14", Secondary: "94.140.15.15"},
}

// DNSBenchResult holds live benchmark latency for one DNS preset.
type DNSBenchResult struct {
	PresetID  string
	LatencyMs float64
	OK        bool
}

// HostsEntry represents one active non-comment line in the OS hosts file.
type HostsEntry struct {
	IP   string
	Host string
}

func tcpBackupPath() string {
	dir, err := os.UserConfigDir()
	if err != nil || dir == "" {
		dir = "."
	}
	return filepath.Join(dir, "HopGlass", "net_stack_backup.json")
}

// LoadTCPStackBackup reads the saved pre-optimization TCP/IP snapshot, if it exists.
func LoadTCPStackBackup() (*TCPStackState, bool) {
	raw, err := os.ReadFile(tcpBackupPath())
	if err != nil {
		return nil, false
	}
	var st TCPStackState
	if err := json.Unmarshal(raw, &st); err != nil || st.AutoTuning == "" {
		return nil, false
	}
	return &st, true
}

// EnsureTCPStackBackup saves the original OS TCP/IP state on disk once before any modification.
func EnsureTCPStackBackup(ctx context.Context) (*TCPStackState, error) {
	if existing, ok := LoadTCPStackBackup(); ok {
		return existing, nil
	}
	cur, err := ReadTCPStackState(ctx)
	if err != nil {
		return nil, err
	}
	p := tcpBackupPath()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return nil, err
	}
	raw, err := json.MarshalIndent(cur, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(p, raw, 0o644); err != nil {
		return nil, err
	}
	return &cur, nil
}

// RollbackTCPStack restores the exact TCP/IP settings from the saved pre-optimization snapshot.
func RollbackTCPStack(ctx context.Context) (string, error) {
	bak, ok := LoadTCPStackBackup()
	if !ok {
		return "", errors.New(i18n.T("резервная копия не найдена — изменения ещё не применялись", "backup not found — no changes have been applied yet"))
	}
	_, err := ApplyTCPStackState(ctx, *bak)
	if err != nil {
		return "", err
	}
	return i18n.Tf("Откат выполнен к исходному снимку от %s", "Rolled back to original snapshot from %s", bak.CapturedAt.Format("02.01.2006 15:04")), nil
}

// PresetLowLatencyTCP returns the safe gaming/low-latency profile.
func PresetLowLatencyTCP() TCPStackState {
	return TCPStackState{
		AutoTuning:         "normal",
		CongestionProvider: "cubic",
		ECN:                "disabled",
		Heuristics:         "disabled",
		Timestamps:         "disabled",
		RSS:                "enabled",
		RSC:                "disabled",
	}
}

// PresetWindowsDefaultTCP returns clean OS defaults (Windows 10/11 & macOS).
func PresetWindowsDefaultTCP() TCPStackState {
	return TCPStackState{
		AutoTuning:         "normal",
		CongestionProvider: "cubic",
		ECN:                "disabled",
		Heuristics:         "disabled",
		Timestamps:         "disabled",
		RSS:                "enabled",
		RSC:                "enabled",
	}
}

// BenchmarkDNSPresets measures real DNS UDP query latency (ms) to all public DNS presets in parallel.
func BenchmarkDNSPresets(ctx context.Context, bind SourceBinding) map[string]DNSBenchResult {
	results := make(map[string]DNSBenchResult)
	var mu sync.Mutex
	var wg sync.WaitGroup

	for _, pr := range BuiltinDNSPresets {
		if pr.AutoDHCP || pr.Primary == "" {
			continue
		}
		wg.Add(1)
		go func(p DNSPreset) {
			defer wg.Done()
			bCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
			defer cancel()
			res := LookupDNS(bCtx, "ya.ru", "A", p.Primary, bind)
			ok := res.Error == "" && res.LatencyMs > 0
			mu.Lock()
			results[p.ID] = DNSBenchResult{PresetID: p.ID, LatencyMs: res.LatencyMs, OK: ok}
			mu.Unlock()
		}(pr)
	}
	wg.Wait()
	return results
}

// ReadActiveHostsEntries parses active non-comment IP->Host mappings from the OS hosts file.
func ReadActiveHostsEntries() ([]HostsEntry, error) {
	raw, err := os.ReadFile(HostsFilePath())
	if err != nil {
		return nil, err
	}
	return parseHostsEntries(string(raw)), nil
}

func parseHostsEntries(raw string) []HostsEntry {
	var out []HostsEntry
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && net.ParseIP(fields[0]) != nil {
			for _, h := range fields[1:] {
				out = append(out, HostsEntry{IP: fields[0], Host: h})
			}
		}
	}
	return out
}
