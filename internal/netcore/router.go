package netcore

import (
	"context"
	"crypto/tls"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"hopglass/internal/i18n"
)

// RouterInfo describes the detected local gateway / Wi-Fi router.
type RouterInfo struct {
	GatewayIP     string
	MAC           string
	Vendor        string
	Model         string
	FirmwareHint  string
	AdminURL      string
	OpenPorts     []string
	HasSSH        bool
	PingMs        float64
	Source        string // "UPnP", "HTTP", "OUI"
	InterfaceName string
	CheckedAt     time.Time
	Error         string
}

// DisplayTitle formats the best human-readable router title ("Vendor Model" or "Vendor Router").
func (r RouterInfo) DisplayTitle() string {
	m := strings.TrimSpace(r.Model)
	v := strings.TrimSpace(r.Vendor)
	if m != "" && v != "" {
		if strings.Contains(strings.ToLower(m), strings.ToLower(v)) {
			return m
		}
		return v + " " + m
	}
	if m != "" {
		return m
	}
	if v != "" {
		return v + i18n.T(" (роутер / шлюз)", " (router / gateway)")
	}
	if r.GatewayIP != "" {
		return i18n.Tf("Локальный роутер (%s)", "Local router (%s)", r.GatewayIP)
	}
	return i18n.T("Шлюз не обнаружен", "Gateway not detected")
}

// macVendorPrefixes maps common 3-byte MAC OUI prefixes (XX:XX:XX) to router & networking manufacturers.
var macVendorPrefixes = map[string]string{
	// Keenetic / ZyXEL
	"50:FF:20": "Keenetic", "E8:28:C1": "Keenetic", "CC:2D:21": "Keenetic",
	"00:13:49": "ZyXEL", "00:19:CB": "ZyXEL", "00:23:F8": "ZyXEL", "1C:74:0D": "ZyXEL",
	"28:28:5D": "ZyXEL", "40:4A:03": "ZyXEL", "5C:F4:AB": "ZyXEL", "A0:E4:CB": "ZyXEL",
	"B0:B2:DC": "ZyXEL", "C8:6C:87": "ZyXEL", "CC:5D:4E": "ZyXEL", "EC:43:F6": "ZyXEL",
	// MikroTik
	"00:0C:42": "MikroTik", "08:55:31": "MikroTik", "18:FD:74": "MikroTik", "2C:C8:1B": "MikroTik",
	"48:8F:5A": "MikroTik", "48:A9:8A": "MikroTik", "4C:5E:0C": "MikroTik", "64:D1:54": "MikroTik",
	"6C:3B:6B": "MikroTik", "74:4D:28": "MikroTik", "78:9A:18": "MikroTik", "B8:69:F4": "MikroTik",
	"C4:AD:34": "MikroTik", "CC:2D:E0": "MikroTik", "D4:01:C3": "MikroTik", "D4:CA:6D": "MikroTik",
	"DC:2C:6E": "MikroTik", "E4:8D:8C": "MikroTik",
	// TP-Link / Mercusys
	"00:27:19": "TP-Link", "10:FE:ED": "TP-Link", "14:CC:20": "TP-Link", "18:A6:F7": "TP-Link",
	"1C:3B:F3": "TP-Link", "30:B5:C2": "TP-Link", "34:60:F9": "TP-Link", "3C:84:6A": "TP-Link",
	"50:C7:BF": "TP-Link", "54:AF:97": "TP-Link", "5C:A6:E6": "TP-Link", "60:32:B1": "TP-Link",
	"64:70:02": "TP-Link", "6C:5A:B0": "TP-Link", "74:DA:88": "TP-Link", "78:44:76": "TP-Link",
	"84:16:F9": "TP-Link", "90:F6:52": "TP-Link", "98:DA:C4": "TP-Link", "A4:2B:B0": "TP-Link",
	"AC:84:C6": "TP-Link", "B0:4E:26": "TP-Link", "B0:95:75": "TP-Link", "B4:B0:24": "TP-Link",
	"C0:06:C3": "TP-Link", "C0:25:E9": "TP-Link", "C4:E9:84": "TP-Link", "CC:32:E5": "TP-Link",
	"D8:07:B6": "TP-Link", "E4:C3:2A": "TP-Link", "E8:94:F6": "TP-Link", "EC:08:6B": "TP-Link",
	"F4:F2:6D": "TP-Link", "F8:1A:67": "TP-Link",
	// ASUS
	"04:92:26": "ASUS", "04:D4:C4": "ASUS", "08:60:6E": "ASUS", "10:7B:44": "ASUS",
	"14:DA:E9": "ASUS", "1C:87:2C": "ASUS", "24:4B:FE": "ASUS", "2C:4D:54": "ASUS",
	"2C:56:DC": "ASUS", "30:5A:3A": "ASUS", "38:D5:47": "ASUS", "40:B0:76": "ASUS",
	"50:46:5D": "ASUS", "54:A0:50": "ASUS", "60:45:CB": "ASUS", "70:4D:7B": "ASUS",
	"74:D0:2B": "ASUS", "9C:5C:8E": "ASUS", "A8:5E:45": "ASUS", "AC:22:0B": "ASUS",
	"AC:9E:17": "ASUS", "B0:6E:BF": "ASUS", "BC:EE:7B": "ASUS", "C8:60:00": "ASUS",
	"D4:5D:64": "ASUS", "E0:3F:49": "ASUS", "F0:2F:74": "ASUS", "F4:6D:04": "ASUS",
	// Xiaomi / Redmi
	"04:CF:8C": "Xiaomi", "0C:1D:AF": "Xiaomi", "14:F6:5A": "Xiaomi", "28:6C:07": "Xiaomi",
	"34:CE:00": "Xiaomi", "50:64:2B": "Xiaomi", "58:44:98": "Xiaomi", "64:09:80": "Xiaomi",
	"64:B4:73": "Xiaomi", "64:CC:2E": "Xiaomi", "78:11:DC": "Xiaomi", "88:C3:97": "Xiaomi",
	"9C:9D:7E": "Xiaomi", "AC:C1:EE": "Xiaomi", "C4:0B:CB": "Xiaomi", "D4:97:0B": "Xiaomi",
	"E4:46:DA": "Xiaomi", "F0:B4:29": "Xiaomi", "F8:A4:5F": "Xiaomi",
	// Huawei / Honor
	"00:18:82": "Huawei", "00:25:9E": "Huawei", "00:46:4B": "Huawei", "04:C0:6F": "Huawei",
	"10:47:80": "Huawei", "20:08:ED": "Huawei", "28:31:52": "Huawei", "34:6B:D3": "Huawei",
	"48:46:FB": "Huawei", "4C:54:99": "Huawei", "54:25:EA": "Huawei", "64:3E:8C": "Huawei",
	"70:72:3C": "Huawei", "80:B6:86": "Huawei", "88:28:B3": "Huawei", "9C:28:EF": "Huawei",
	"AC:E2:15": "Huawei", "C8:D1:5E": "Huawei", "D4:6A:A8": "Huawei", "E0:24:7F": "Huawei",
	"F4:E3:FB": "Huawei",
	// D-Link
	"00:1B:11": "D-Link", "00:21:91": "D-Link", "00:26:5A": "D-Link", "14:D6:4D": "D-Link",
	"1C:7E:E5": "D-Link", "28:10:7B": "D-Link", "34:08:04": "D-Link", "5C:D9:98": "D-Link",
	"78:54:2E": "D-Link", "84:C9:B2": "D-Link", "90:94:E4": "D-Link", "B8:A3:86": "D-Link",
	"C8:BE:19": "D-Link", "CC:B2:55": "D-Link", "F0:7D:68": "D-Link",
	// Netgear / Ubiquiti / Linksys / Tenda / Eltex / Cisco / Apple
	"00:14:6C": "Netgear", "20:4E:7F": "Netgear", "28:C6:8E": "Netgear", "44:94:FC": "Netgear",
	"6C:B0:CE": "Netgear", "84:1B:5E": "Netgear", "A0:40:A0": "Netgear", "C0:3F:0E": "Netgear",
	"00:15:6D": "Ubiquiti", "04:18:D6": "Ubiquiti", "18:E8:29": "Ubiquiti", "24:A4:3C": "Ubiquiti",
	"44:D9:E7": "Ubiquiti", "68:72:51": "Ubiquiti", "74:83:C2": "Ubiquiti", "78:8A:20": "Ubiquiti",
	"80:2A:A8": "Ubiquiti", "B4:FB:E4": "Ubiquiti", "DC:9F:DB": "Ubiquiti", "F0:9F:C2": "Ubiquiti",
	"00:14:BF": "Linksys", "00:1A:70": "Linksys", "20:AA:4B": "Linksys", "C0:56:27": "Linksys",
	"C8:3A:35": "Tenda", "D8:32:14": "Tenda", "E8:65:D4": "Tenda",
	"A8:F9:4B": "Eltex", "E0:D9:E3": "Eltex",
	"00:1A:A1": "Cisco", "00:24:14": "Cisco", "34:BD:C8": "Cisco", "F4:CF:E2": "Cisco",
	"00:17:F2": "Apple", "28:CF:DA": "Apple", "3C:07:54": "Apple", "F0:99:BF": "Apple",
	"4C:44:5B": "Intel", "00:1B:21": "Intel", "3C:F0:11": "Intel", "8C:8D:28": "Intel",
	// Drones (DJI / Parrot / Autel)
	"60:60:1F": "DJI", "34:D2:62": "DJI", "48:1C:B9": "DJI", "E4:7A:2C": "DJI", "04:A8:5A": "DJI",
	"90:03:B7": "Parrot", "A0:14:3D": "Parrot", "00:12:1C": "Parrot", "00:26:7E": "Parrot",
	"EC:5B:CD": "Autel", "70:88:6B": "Autel",
	// Cameras (Hikvision / Dahua)
	"44:19:B6": "Hikvision", "C0:56:E3": "Hikvision", "28:57:BE": "Hikvision", "54:C4:15": "Hikvision", "BC:AD:28": "Hikvision",
	"3C:EF:8C": "Dahua", "4C:11:BF": "Dahua", "A0:BD:1D": "Dahua", "E0:50:8B": "Dahua",
	// IoT / Smart Home (Espressif / Tuya / Shelly / Raspberry Pi)
	"24:0A:C4": "Espressif", "30:AE:A4": "Espressif", "84:CC:A8": "Espressif", "A4:CF:12": "Espressif", "C4:4F:33": "Espressif", "EC:FA:BC": "Espressif", "7C:9E:BD": "Espressif",
	"D8:F1:5B": "Tuya", "10:D5:61": "Tuya", "50:8A:06": "Tuya",
	"B8:27:EB": "Raspberry Pi", "DC:A6:32": "Raspberry Pi", "E4:5F:01": "Raspberry Pi", "28:CD:C1": "Raspberry Pi",
	// Printers & TVs (HP / Canon / Epson / Samsung / LG / Sony)
	"00:1E:0B": "HP", "3C:D9:2B": "HP", "9C:8E:99": "HP", "D4:C9:EF": "HP", "F4:39:09": "HP",
	"00:1E:8F": "Canon", "18:0C:AC": "Canon", "88:87:17": "Canon",
	"00:26:AB": "Epson", "44:D2:44": "Epson", "64:EB:8C": "Epson",
	"00:12:FB": "Samsung", "38:01:97": "Samsung", "78:47:1D": "Samsung", "BC:14:85": "Samsung",
	"00:1E:75": "LG", "34:4D:F7": "LG", "A8:23:FE": "LG", "C4:36:6C": "LG",
	"00:13:A9": "Sony", "30:17:C8": "Sony", "FC:F1:52": "Sony",
}

// LookupMACVendor returns the manufacturer name for a MAC address (AA:BB:CC:DD:EE:FF), or "".
func LookupMACVendor(mac string) string {
	norm := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(mac), "-", ":"))
	if len(norm) < 8 {
		return ""
	}
	if v := macVendorPrefixes[norm[:8]]; v != "" {
		return v
	}
	if v := LookupOUIVendor(norm); v != "" && v != "—" {
		return v
	}
	return ""
}

// DiscoverRouter identifies the local default gateway router via ARP/OUI, UPnP SSDP XML,
// HTTP/HTTPS web-panel fingerprinting, management port probing, and ICMP latency.
func DiscoverRouter(ctx context.Context, bind SourceBinding) RouterInfo {
	info := RouterInfo{CheckedAt: time.Now()}

	// 1. Determine active gateway IP & adapter
	ifaces, err := ActiveBindableInterfaces()
	if err == nil {
		for _, inf := range ifaces {
			if !bind.IsAuto() && inf.Index != bind.IfIndex {
				continue
			}
			for _, gw := range inf.Gateways {
				if gw != "" && gw != "0.0.0.0" {
					info.GatewayIP = gw
					info.InterfaceName = inf.Name
					break
				}
			}
			if info.GatewayIP != "" {
				break
			}
		}
		if info.GatewayIP == "" {
			for _, inf := range ifaces {
				for _, gw := range inf.Gateways {
					if gw != "" && gw != "0.0.0.0" {
						info.GatewayIP = gw
						info.InterfaceName = inf.Name
						break
					}
				}
				if info.GatewayIP != "" {
					break
				}
			}
		}
	}
	if info.GatewayIP == "" {
		if routes, rErr := ListRoutes(); rErr == nil {
			for _, rt := range routes {
				if rt.Destination == "0.0.0.0/0" && rt.Gateway != "" && rt.Gateway != "0.0.0.0" {
					info.GatewayIP = rt.Gateway
					info.InterfaceName = rt.Interface
					break
				}
			}
		}
	}
	if info.GatewayIP == "" {
		info.Error = i18n.T("Шлюз по умолчанию не найден", "Default gateway not found")
		return info
	}

	info.AdminURL = "http://" + info.GatewayIP + "/"

	// 2. Ping gateway & query exact MAC via Windows SendARPProbe (fast & always up-to-date!)
	if gwIP := net.ParseIP(info.GatewayIP); gwIP != nil {
		res := SendICMPEcho(bind.LocalIPv4(), gwIP, 64, 32, false, 1200*time.Millisecond)
		if res.Reached {
			info.PingMs = float64(res.RTT.Microseconds()) / 1000.0
		}
		if mac, ok := SendARPProbe(gwIP, bind.LocalIPv4()); ok && mac != "" {
			info.MAC = strings.ToUpper(strings.ReplaceAll(mac, "-", ":"))
			info.Vendor = LookupMACVendor(info.MAC)
			if info.Vendor == "" {
				info.Vendor = LookupOUIVendor(info.MAC)
			}
			if info.Vendor != "" {
				info.Source = "OUI"
			}
		}
	}

	// 4. Parallel discovery: UPnP/SSDP + HTTP/HTTPS panel probe + management port scan
	var wg sync.WaitGroup
	var upnpVendor, upnpModel, upnpURL string
	var httpVendor, httpModel, httpHint, httpURL string
	var openPorts []string
	var hasSSH bool
	var mu sync.Mutex

	wg.Add(3)
	go func() {
		defer wg.Done()
		upnpVendor, upnpModel, upnpURL = probeRouterUPnP(ctx, info.GatewayIP)
	}()
	go func() {
		defer wg.Done()
		httpVendor, httpModel, httpHint, httpURL = probeRouterHTTP(ctx, info.GatewayIP)
	}()
	go func() {
		defer wg.Done()
		ports := []struct {
			port int
			name string
		}{
			{80, "HTTP (80)"},
			{443, "HTTPS (443)"},
			{22, "SSH (22)"},
			{23, "Telnet (23)"},
			{8291, "WinBox (8291)"},
			{53, "DNS (53)"},
		}
		var pwg sync.WaitGroup
		for _, pt := range ports {
			pwg.Add(1)
			go func(port int, label string) {
				defer pwg.Done()
				c, dErr := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", info.GatewayIP, port), 650*time.Millisecond)
				if dErr == nil {
					_ = c.Close()
					mu.Lock()
					openPorts = append(openPorts, label)
					if port == 22 {
						hasSSH = true
					}
					mu.Unlock()
				}
			}(pt.port, pt.name)
		}
		pwg.Wait()
	}()
	wg.Wait()

	sort.Strings(openPorts)
	info.OpenPorts = openPorts
	info.HasSSH = hasSSH

	// Merge discovered metadata by priority: UPnP (most exact) > HTTP fingerprint > OUI
	if upnpModel != "" {
		info.Model = upnpModel
		info.Source = "UPnP"
	}
	if upnpVendor != "" {
		info.Vendor = upnpVendor
	}
	if upnpURL != "" {
		info.AdminURL = upnpURL
	}

	if httpHint != "" {
		info.FirmwareHint = httpHint
	}
	if info.Model == "" && httpModel != "" {
		info.Model = httpModel
		if info.Source == "" || info.Source == "OUI" {
			info.Source = "HTTP"
		}
	}
	if info.Vendor == "" && httpVendor != "" {
		info.Vendor = httpVendor
	}
	if upnpURL == "" && httpURL != "" {
		info.AdminURL = httpURL
	}

	return info
}

type upnpRootXML struct {
	Device struct {
		FriendlyName    string `xml:"friendlyName"`
		Manufacturer    string `xml:"manufacturer"`
		ModelName       string `xml:"modelName"`
		ModelNumber     string `xml:"modelNumber"`
		ModelDesc       string `xml:"modelDescription"`
		PresentationURL string `xml:"presentationURL"`
	} `xml:"device"`
}

func probeRouterUPnP(ctx context.Context, gwIP string) (vendor, model, presURL string) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return "", "", ""
	}
	defer conn.Close()

	msearch := "M-SEARCH * HTTP/1.1\r\n" +
		"HOST: 239.255.255.250:1900\r\n" +
		"MAN: \"ssdp:discover\"\r\n" +
		"MX: 1\r\n" +
		"ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n"
	dst := &net.UDPAddr{IP: net.ParseIP("239.255.255.250"), Port: 1900}
	_, _ = conn.WriteToUDP([]byte(msearch), dst)

	// Also send unicast M-SEARCH directly to gateway in case multicast is filtered
	if gip := net.ParseIP(gwIP); gip != nil {
		_, _ = conn.WriteToUDP([]byte(msearch), &net.UDPAddr{IP: gip, Port: 1900})
	}

	_ = conn.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
	buf := make([]byte, 4096)
	var locURL string
	for {
		n, _, rErr := conn.ReadFromUDP(buf)
		if rErr != nil {
			break
		}
		resp := string(buf[:n])
		for _, line := range strings.Split(resp, "\r\n") {
			if strings.HasPrefix(strings.ToLower(line), "location:") {
				cand := strings.TrimSpace(line[len("location:"):])
				if u, uErr := url.Parse(cand); uErr == nil && u.Hostname() == gwIP {
					locURL = cand
					break
				}
			}
		}
		if locURL != "" {
			break
		}
	}
	if locURL == "" {
		return "", "", ""
	}

	client := &http.Client{Timeout: 2 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, locURL, nil)
	if err != nil {
		return "", "", ""
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", "", ""
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	if err != nil {
		return "", "", ""
	}
	var root upnpRootXML
	if err := xml.Unmarshal(raw, &root); err != nil {
		return "", "", ""
	}
	vendor = strings.TrimSpace(root.Device.Manufacturer)
	model = strings.TrimSpace(root.Device.ModelName)
	if model == "" {
		model = strings.TrimSpace(root.Device.FriendlyName)
	}
	if mn := strings.TrimSpace(root.Device.ModelNumber); mn != "" && !strings.Contains(model, mn) {
		if model != "" {
			model += " (" + mn + ")"
		} else {
			model = mn
		}
	}
	if pu := strings.TrimSpace(root.Device.PresentationURL); strings.HasPrefix(pu, "http://") || strings.HasPrefix(pu, "https://") {
		presURL = pu
	}
	return vendor, model, presURL
}

var reHTMLTitle = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func probeRouterHTTP(ctx context.Context, gwIP string) (vendor, model, hint, adminURL string) {
	client := &http.Client{
		Timeout: 2200 * time.Millisecond,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}

	for _, scheme := range []string{"http", "https"} {
		target := fmt.Sprintf("%s://%s/", scheme, gwIP)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "Mozilla/5.0")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		_ = resp.Body.Close()

		adminURL = resp.Request.URL.String()
		srv := resp.Header.Get("Server")
		auth := resp.Header.Get("WWW-Authenticate")
		title := ""
		if m := reHTMLTitle.FindSubmatch(bodyBytes); len(m) == 2 {
			title = strings.TrimSpace(strings.Join(strings.Fields(string(m[1])), " "))
		}
		combined := strings.ToLower(title + " " + srv + " " + auth + " " + string(bodyBytes[:minIntLocal(len(bodyBytes), 2048)]))

		switch {
		case strings.Contains(combined, "keenetic"):
			vendor = "Keenetic"
			hint = "KeeneticOS"
		case strings.Contains(combined, "routeros") || strings.Contains(combined, "mikrotik"):
			vendor = "MikroTik"
			hint = "MikroTik RouterOS"
		case strings.Contains(combined, "openwrt") || strings.Contains(combined, "luci"):
			hint = "OpenWrt / LuCI"
		case strings.Contains(combined, "asus") || strings.Contains(combined, "asuswrt"):
			vendor = "ASUS"
			hint = "ASUSWRT"
		case strings.Contains(combined, "tp-link") || strings.Contains(combined, "tplink"):
			vendor = "TP-Link"
			hint = "TP-Link Web UI"
		case strings.Contains(combined, "miwifi") || strings.Contains(combined, "xiaomi"):
			vendor = "Xiaomi"
			hint = "MiWiFi"
		case strings.Contains(combined, "huawei"):
			vendor = "Huawei"
			hint = "Huawei Web UI"
		case strings.Contains(combined, "eltex"):
			vendor = "Eltex"
			hint = "Eltex Web UI"
		case strings.Contains(combined, "d-link") || strings.Contains(combined, "dlink"):
			vendor = "D-Link"
			hint = "D-Link Web UI"
		case strings.Contains(combined, "zyxel"):
			vendor = "ZyXEL"
			hint = "ZyXEL Web UI"
		case strings.Contains(combined, "netgear"):
			vendor = "Netgear"
			hint = "Netgear Web UI"
		}

		if title != "" && !strings.EqualFold(title, "login") && !strings.EqualFold(title, "router") && !strings.EqualFold(title, "index") && len(title) <= 64 {
			model = title
		} else if srv != "" && hint == "" {
			hint = srv
		}
		if adminURL != "" {
			break
		}
	}
	return vendor, model, hint, adminURL
}

func minIntLocal(a, b int) int {
	if a < b {
		return a
	}
	return b
}
