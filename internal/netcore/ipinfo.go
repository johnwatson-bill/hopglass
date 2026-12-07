package netcore

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"

	"hopglass/internal/i18n"
)

// PublicIPInfo aggregates the machine's current external IP, geolocation, ASN/ISP, PTR,
// Yandex-observed IP (for Split-VPN / Double-VPN detection), and active local network details.
type PublicIPInfo struct {
	IP            string
	YandexIP      string // IP observed specifically by yandex.ru (detects Split-VPN / Double-VPN!)
	IPType        string // IPv4 / IPv6
	PTR           string // Reverse DNS hostname
	Country       string
	CountryCode   string
	Region        string
	City          string
	Postal        string
	Latitude      float64
	Longitude     float64
	ASN           string // e.g. "AS216154"
	ISP           string
	Org           string
	Domain        string
	Timezone      string
	UTC           string
	LocalIP       string
	Gateway       string
	InterfaceName string
	MAC           string
	Source        string
	FetchedAt     time.Time
	Error         string
}

// LocationSummary formats "City, Region, Country (CC)" cleanly without empty commas.
func (p PublicIPInfo) LocationSummary() string {
	var parts []string
	if p.City != "" {
		parts = append(parts, p.City)
	}
	if p.Region != "" && !strings.EqualFold(p.Region, p.City) {
		parts = append(parts, p.Region)
	}
	if p.Country != "" {
		c := p.Country
		if p.CountryCode != "" {
			c += " (" + p.CountryCode + ")"
		}
		parts = append(parts, c)
	} else if p.CountryCode != "" {
		parts = append(parts, p.CountryCode)
	}
	if len(parts) == 0 {
		return "—"
	}
	return strings.Join(parts, ", ")
}

// ProviderSummary formats "ASxxxx · Provider / Org".
func (p PublicIPInfo) ProviderSummary() string {
	prov := p.ISP
	if prov == "" {
		prov = p.Org
	}
	if p.ASN != "" && prov != "" {
		if strings.HasPrefix(strings.ToUpper(prov), strings.ToUpper(p.ASN)) {
			return prov
		}
		return p.ASN + " · " + prov
	}
	if prov != "" {
		return prov
	}
	if p.ASN != "" {
		return p.ASN
	}
	return "—"
}

// CoordsAndTZ formats coordinates + timezone/UTC offset compactly.
func (p PublicIPInfo) CoordsAndTZ() string {
	var parts []string
	if p.Latitude != 0 || p.Longitude != 0 {
		parts = append(parts, fmt.Sprintf("%.4f, %.4f", p.Latitude, p.Longitude))
	}
	if p.Timezone != "" {
		tz := p.Timezone
		if p.UTC != "" {
			tz += " (UTC" + p.UTC + ")"
		}
		parts = append(parts, tz)
	}
	if p.Postal != "" {
		parts = append(parts, i18n.T("индекс ", "ZIP ")+p.Postal)
	}
	if len(parts) == 0 {
		return "—"
	}
	return strings.Join(parts, " · ")
}

// LocalSummary formats active local adapter details.
func (p PublicIPInfo) LocalSummary() string {
	var parts []string
	if p.LocalIP != "" {
		parts = append(parts, p.LocalIP)
	}
	if p.Gateway != "" {
		parts = append(parts, i18n.T("шлюз ", "gw ")+p.Gateway)
	}
	if p.InterfaceName != "" {
		parts = append(parts, p.InterfaceName)
	}
	if p.MAC != "" {
		parts = append(parts, p.MAC)
	}
	if len(parts) == 0 {
		return "—"
	}
	return strings.Join(parts, " · ")
}

// FetchPublicIPInfo resolves external IP + full metadata bound to the given network interface,
// with automatic fallback across ipwho.is, ipinfo.io, and ip-api.com.
func FetchPublicIPInfo(ctx context.Context, bind SourceBinding) PublicIPInfo {
	info := PublicIPInfo{FetchedAt: time.Now()}
	fillLocalNetworkDetails(&info, bind)

	dialer := MakeTCPDialer(bind, 6*time.Second, 0)
	client := &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			DialContext:         dialer.DialContext,
			ForceAttemptHTTP2:   true,
			TLSHandshakeTimeout: 5 * time.Second,
			DisableKeepAlives:   true,
		},
	}

	// Start Yandex observed-IP probe in parallel to detect Split-VPN / Double-VPN!
	yaCh := make(chan string, 1)
	go func() {
		yCtx, yCancel := context.WithTimeout(ctx, 4*time.Second)
		defer yCancel()
		yaCh <- FetchYandexObservedIP(yCtx, bind)
	}()

	var lastErr error
	if err := fetchFromIPWhois(ctx, client, &info); err == nil && info.IP != "" {
		info.Source = "ipwho.is"
	} else {
		lastErr = err
		if err2 := fetchFromIPInfo(ctx, client, &info); err2 == nil && info.IP != "" {
			info.Source = "ipinfo.io"
		} else {
			lastErr = err2
			if err3 := fetchFromIPAPI(ctx, client, &info); err3 == nil && info.IP != "" {
				info.Source = "ip-api.com"
			} else if err3 != nil {
				lastErr = err3
			}
		}
	}

	select {
	case yip := <-yaCh:
		info.YandexIP = yip
	case <-time.After(1500 * time.Millisecond):
	}
	if info.IP == "" && info.YandexIP != "" {
		info.IP = info.YandexIP
		info.Source = "yandex.ru"
	}

	if info.IP == "" {
		if lastErr != nil {
			info.Error = i18n.T("Не удалось определить внешний IP: ", "Failed to detect external IP: ") + lastErr.Error()
		} else {
			info.Error = i18n.T("Не удалось определить внешний IP (нет доступа в интернет)", "Failed to detect external IP (no internet access)")
		}
		return info
	}

	if info.IPType == "" {
		if strings.Contains(info.IP, ":") {
			info.IPType = "IPv6"
		} else {
			info.IPType = "IPv4"
		}
	}

	// Resolve PTR (reverse DNS) if provider didn't already include hostname
	if info.PTR == "" {
		rCtx, cancel := context.WithTimeout(ctx, 1800*time.Millisecond)
		names, err := net.DefaultResolver.LookupAddr(rCtx, info.IP)
		cancel()
		if err == nil && len(names) > 0 {
			info.PTR = strings.TrimSuffix(names[0], ".")
		}
	}

	return info
}

func fillLocalNetworkDetails(info *PublicIPInfo, bind SourceBinding) {
	ifaces, err := ActiveBindableInterfaces()
	if err != nil || len(ifaces) == 0 {
		return
	}
	firstGW := func(inf InterfaceInfo) string {
		for _, g := range inf.Gateways {
			if g != "" && g != "0.0.0.0" {
				return g
			}
		}
		return ""
	}
	var chosen *InterfaceInfo
	if !bind.IsAuto() {
		for i := range ifaces {
			if ifaces[i].Index == bind.IfIndex || (bind.LocalIP != nil && ifaces[i].IPv4Addr == bind.LocalIP.String()) {
				chosen = &ifaces[i]
				break
			}
		}
	}
	if chosen == nil {
		// Prefer interface with default gateway
		for i := range ifaces {
			if firstGW(ifaces[i]) != "" {
				chosen = &ifaces[i]
				break
			}
		}
	}
	if chosen == nil {
		chosen = &ifaces[0]
	}
	info.LocalIP = chosen.IPv4Addr
	info.Gateway = firstGW(*chosen)
	info.InterfaceName = chosen.Name
	info.MAC = chosen.MAC
}

func doJSONGet(ctx context.Context, client *http.Client, url string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "HopGlass/1.5 (+https://update.pcheck.info)")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	if err != nil {
		return err
	}
	return json.Unmarshal(body, dst)
}

type ipWhoisAPIResponse struct {
	IP          string  `json:"ip"`
	Success     bool    `json:"success"`
	Message     string  `json:"message"`
	Type        string  `json:"type"`
	Country     string  `json:"country"`
	CountryCode string  `json:"country_code"`
	Region      string  `json:"region"`
	City        string  `json:"city"`
	Postal      string  `json:"postal"`
	Latitude    float64 `json:"latitude"`
	Longitude   float64 `json:"longitude"`
	Connection  struct {
		ASN    int    `json:"asn"`
		Org    string `json:"org"`
		ISP    string `json:"isp"`
		Domain string `json:"domain"`
	} `json:"connection"`
	Timezone struct {
		ID  string `json:"id"`
		UTC string `json:"utc"`
	} `json:"timezone"`
}

type ipInfoAPIResponse struct {
	IP       string `json:"ip"`
	Hostname string `json:"hostname"`
	City     string `json:"city"`
	Region   string `json:"region"`
	Country  string `json:"country"`
	Loc      string `json:"loc"`
	Org      string `json:"org"`
	Postal   string `json:"postal"`
	Timezone string `json:"timezone"`
}

func splitASNOrg(raw string) (asn, org string) {
	if parts := strings.SplitN(strings.TrimSpace(raw), " ", 2); len(parts) == 2 && strings.HasPrefix(strings.ToUpper(parts[0]), "AS") {
		return strings.ToUpper(parts[0]), parts[1]
	}
	return "", strings.TrimSpace(raw)
}

func parseLocPair(loc string) (lat, lon float64, ok bool) {
	ll := strings.Split(loc, ",")
	if len(ll) != 2 {
		return 0, 0, false
	}
	if _, err := fmt.Sscanf(strings.TrimSpace(ll[0]), "%f", &lat); err != nil {
		return 0, 0, false
	}
	if _, err := fmt.Sscanf(strings.TrimSpace(ll[1]), "%f", &lon); err != nil {
		return 0, 0, false
	}
	return lat, lon, true
}

func fetchFromIPWhois(ctx context.Context, client *http.Client, out *PublicIPInfo) error {
	var resp ipWhoisAPIResponse
	if err := doJSONGet(ctx, client, "https://ipwho.is/?lang="+i18n.T("ru", "en"), &resp); err != nil {
		return err
	}
	if !resp.Success || resp.IP == "" {
		return fmt.Errorf("ipwho.is returned empty")
	}
	out.IP = resp.IP
	out.IPType = resp.Type
	out.Country = resp.Country
	out.CountryCode = resp.CountryCode
	out.Region = resp.Region
	out.City = resp.City
	out.Postal = resp.Postal
	out.Latitude = resp.Latitude
	out.Longitude = resp.Longitude
	if resp.Connection.ASN > 0 {
		out.ASN = fmt.Sprintf("AS%d", resp.Connection.ASN)
	}
	out.ISP = resp.Connection.ISP
	out.Org = resp.Connection.Org
	out.Domain = resp.Connection.Domain
	out.Timezone = resp.Timezone.ID
	out.UTC = resp.Timezone.UTC
	return nil
}

func fetchFromIPInfo(ctx context.Context, client *http.Client, out *PublicIPInfo) error {
	var resp ipInfoAPIResponse
	if err := doJSONGet(ctx, client, "https://ipinfo.io/json", &resp); err != nil {
		return err
	}
	if resp.IP == "" {
		return fmt.Errorf("ipinfo.io returned empty")
	}
	out.IP = resp.IP
	out.PTR = resp.Hostname
	out.City = resp.City
	out.Region = resp.Region
	out.CountryCode = resp.Country
	out.Postal = resp.Postal
	out.Timezone = resp.Timezone
	out.ASN, out.ISP = splitASNOrg(resp.Org)
	out.Org = out.ISP
	if lat, lon, ok := parseLocPair(resp.Loc); ok {
		out.Latitude = lat
		out.Longitude = lon
	}
	return nil
}

func fetchFromIPAPI(ctx context.Context, client *http.Client, out *PublicIPInfo) error {
	var resp struct {
		Status      string  `json:"status"`
		Query       string  `json:"query"`
		Country     string  `json:"country"`
		CountryCode string  `json:"countryCode"`
		RegionName  string  `json:"regionName"`
		City        string  `json:"city"`
		Zip         string  `json:"zip"`
		Lat         float64 `json:"lat"`
		Lon         float64 `json:"lon"`
		Timezone    string  `json:"timezone"`
		ISP         string  `json:"isp"`
		Org         string  `json:"org"`
		AS          string  `json:"as"`
	}
	if err := doJSONGet(ctx, client, "http://ip-api.com/json/?lang="+i18n.T("ru", "en"), &resp); err != nil {
		return err
	}
	if resp.Status != "success" || resp.Query == "" {
		return fmt.Errorf("ip-api returned %s", resp.Status)
	}
	out.IP = resp.Query
	out.Country = resp.Country
	out.CountryCode = resp.CountryCode
	out.Region = resp.RegionName
	out.City = resp.City
	out.Postal = resp.Zip
	out.Latitude = resp.Lat
	out.Longitude = resp.Lon
	out.Timezone = resp.Timezone
	out.ISP = resp.ISP
	out.Org = resp.Org
	if fields := strings.Fields(resp.AS); len(fields) > 0 && strings.HasPrefix(fields[0], "AS") {
		out.ASN = fields[0]
	}
	return nil
}

var reYandexInternetIP = regexp.MustCompile(`(?is)IPv4[^<]{0,40}</div[^>]*></div[^>]*><div[^>]*general-info__parameter-value[^>]*>\s*([0-9]{1,3}(?:\.[0-9]{1,3}){3})\s*<`)

// FetchYandexObservedIP returns the exact external IPv4 address seen by Yandex Internetometer
// (https://yandex.ru/internet), which accurately reflects split-tunneling / double-VPN routing!
func FetchYandexObservedIP(ctx context.Context, bind SourceBinding) string {
	dialer := MakeTCPDialer(bind, 5*time.Second, 0)
	client := &http.Client{
		Timeout: 6 * time.Second,
		Transport: &http.Transport{
			DialContext:         dialer.DialContext,
			TLSHandshakeTimeout: 4 * time.Second,
			DisableKeepAlives:   true,
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://yandex.ru/internet", nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36")
	req.Header.Set("Accept-Language", "ru-RU,ru;q=0.9")
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return ""
	}
	if m := reYandexInternetIP.FindSubmatch(body); len(m) == 2 {
		cand := strings.TrimSpace(string(m[1]))
		if ip := net.ParseIP(cand); ip != nil && !ip.IsLoopback() && !ip.IsPrivate() {
			return ip.String()
		}
	}
	return ""
}

// FetchCloudflareObservedIP returns the exact external IP and edge city seen by speed.cloudflare.com.
func FetchCloudflareObservedIP(ctx context.Context, bind SourceBinding) (clientIP, edgeCity string) {
	dialer := MakeTCPDialer(bind, 5*time.Second, 0)
	client := &http.Client{
		Timeout: 6 * time.Second,
		Transport: &http.Transport{
			DialContext:         dialer.DialContext,
			TLSHandshakeTimeout: 4 * time.Second,
			DisableKeepAlives:   true,
		},
	}
	// 1. Primary: speed.cloudflare.com/meta (with browser User-Agent & Referer)
	if req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://speed.cloudflare.com/meta", nil); err == nil {
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36")
		req.Header.Set("Referer", "https://speed.cloudflare.com/")
		req.Header.Set("Accept", "application/json")
		if resp, err := client.Do(req); err == nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
			_ = resp.Body.Close()
			if resp.StatusCode == 200 {
				var meta struct {
					ClientIP string `json:"clientIp"`
					Colo     struct {
						IATA string `json:"iata"`
						City string `json:"city"`
					} `json:"colo"`
				}
				if json.Unmarshal(body, &meta) == nil && meta.ClientIP != "" {
					if ip := net.ParseIP(strings.TrimSpace(meta.ClientIP)); ip != nil && !ip.IsLoopback() {
						clientIP = ip.String()
					}
					if meta.Colo.City != "" {
						edgeCity = meta.Colo.City
						if meta.Colo.IATA != "" {
							edgeCity += " (" + meta.Colo.IATA + ")"
						}
					}
				}
			}
		}
	}
	if clientIP != "" {
		return clientIP, edgeCity
	}

	// 2. Rock-solid fallback: speed.cloudflare.com/cdn-cgi/trace (always served directly by Cloudflare edge)
	if req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://speed.cloudflare.com/cdn-cgi/trace", nil); err == nil {
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
		if resp, err := client.Do(req); err == nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
			_ = resp.Body.Close()
			for _, line := range strings.Split(string(body), "\n") {
				if strings.HasPrefix(line, "ip=") {
					cand := strings.TrimSpace(strings.TrimPrefix(line, "ip="))
					if ip := net.ParseIP(cand); ip != nil && !ip.IsLoopback() {
						clientIP = ip.String()
					}
				} else if strings.HasPrefix(line, "colo=") {
					edgeCity = strings.TrimSpace(strings.TrimPrefix(line, "colo="))
				}
			}
		}
	}
	return clientIP, edgeCity
}
