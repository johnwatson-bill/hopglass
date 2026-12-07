package netcore

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"golang.org/x/net/idna"
	"hopglass/internal/i18n"
)

// Built-in WHOIS registry servers covering all major gTLDs, new gTLDs (including .pro),
// ccTLDs, and special-syntax registries. Any TLD not listed here is dynamically resolved via
// whois.iana.org -> whois.nic.<tld> -> HTTPS RDAP (rdap.org) fallback.
var knownWHOISServers = map[string]string{
	// Classic gTLDs
	"com":    "whois.verisign-grs.com",
	"net":    "whois.verisign-grs.com",
	"org":    "whois.publicinterestregistry.org",
	"info":   "whois.nic.info",
	"biz":    "whois.nic.biz",
	"name":   "whois.nic.name",
	"mobi":   "whois.nic.mobi",
	"pro":    "rdap", // Identity Digital migrated .pro exclusively to RDAP (instant HTTPS query)
	"edu":    "whois.educause.edu",
	"gov":    "whois.dotgov.gov",
	"int":    "whois.iana.org",
	"mil":    "whois.nic.mil",
	"aero":   "whois.aero",
	"asia":   "whois.nic.asia",
	"cat":    "whois.nic.cat",
	"coop":   "whois.nic.coop",
	"jobs":   "whois.nic.jobs",
	"museum": "whois.nic.museum",
	"tel":    "whois.nic.tel",
	"travel": "whois.nic.travel",
	"xxx":    "whois.nic.xxx",

	// Popular new gTLDs (Identity Digital / CentralNic / Google / Radix / XYZ / Cloudflare)
	"ai":        "whois.nic.ai",
	"app":       "whois.nic.google",
	"dev":       "whois.nic.google",
	"page":      "whois.nic.google",
	"new":       "whois.nic.google",
	"how":       "whois.nic.google",
	"day":       "whois.nic.google",
	"io":        "whois.nic.io",
	"co":        "whois.registry.co",
	"me":        "whois.nic.me",
	"tv":        "whois.nic.tv",
	"cc":        "ccwhois.verisign-grs.com",
	"gg":        "whois.gg",
	"je":        "whois.je",
	"sh":        "whois.nic.sh",
	"ac":        "whois.nic.ac",
	"to":        "whois.tonic.to",
	"ly":        "whois.nic.ly",
	"fm":        "whois.nic.fm",
	"im":        "whois.nic.im",
	"xyz":       "whois.nic.xyz",
	"top":       "whois.nic.top",
	"vip":       "whois.nic.vip",
	"icu":       "whois.nic.icu",
	"online":    "whois.nic.online",
	"site":      "whois.nic.site",
	"store":     "whois.nic.store",
	"tech":      "whois.nic.tech",
	"space":     "whois.nic.space",
	"website":   "whois.nic.website",
	"fun":       "whois.nic.fun",
	"host":      "whois.nic.host",
	"press":     "whois.nic.press",
	"pw":        "whois.nic.pw",
	"cloud":     "whois.nic.cloud",
	"club":      "whois.nic.club",
	"shop":      "whois.nic.shop",
	"link":      "whois.uniregistry.net",
	"click":     "whois.tucowsregistry.net",
	"live":      "whois.nic.live",
	"life":      "whois.nic.life",
	"world":     "whois.nic.world",
	"today":     "whois.nic.today",
	"digital":   "whois.nic.digital",
	"network":   "whois.nic.network",
	"systems":   "whois.nic.systems",
	"agency":    "whois.nic.agency",
	"studio":    "whois.nic.studio",
	"design":    "whois.nic.design",
	"media":     "whois.nic.media",
	"news":      "whois.nic.news",
	"email":     "whois.nic.email",
	"tools":     "whois.nic.tools",
	"run":       "whois.nic.run",
	"codes":     "whois.nic.codes",
	"software":  "whois.nic.software",
	"solutions": "whois.nic.solutions",
	"services":  "whois.nic.services",
	"support":   "whois.nic.support",
	"zone":      "whois.nic.zone",
	"center":    "whois.nic.center",
	"group":     "whois.nic.group",
	"team":      "whois.nic.team",
	"company":   "whois.nic.company",
	"expert":    "whois.nic.expert",
	"guru":      "whois.nic.guru",
	"win":       "whois.nic.win",
	"bet":       "whois.nic.bet",
	"game":      "whois.nic.game",
	"games":     "whois.nic.games",
	"art":       "whois.nic.art",
	"blog":      "whois.nic.blog",
	"wiki":      "whois.nic.wiki",
	"work":      "whois.nic.work",
	"one":       "whois.nic.one",

	// CIS & Cyrillic / IDN zones
	"ru":           "whois.tcinet.ru",
	"su":           "whois.tcinet.ru",
	"xn--p1ai":     "whois.tcinet.ru",        // .рф
	"xn--80adxhks": "whois.nic.xn--80adxhks", // .москва
	"xn--d1acj3b":  "whois.nic.xn--d1acj3b",  // .дети
	"xn--p1acf":    "whois.nic.xn--p1acf",    // .рус
	"xn--80asehdb": "whois.nic.xn--80asehdb", // .онлайн
	"xn--80aswg":   "whois.nic.xn--80aswg",   // .сайт
	"by":           "whois.cctld.by",
	"xn--90ais":    "whois.cctld.by", // .бел
	"kz":           "whois.nic.kz",
	"ua":           "whois.ua",
	"uz":           "whois.cctld.uz",
	"kg":           "whois.kg",
	"am":           "whois.amnic.net",
	"ge":           "whois.nic.ge",
	"md":           "whois.nic.md",
	"ee":           "whois.tld.ee",
	"lv":           "whois.nic.lv",
	"lt":           "whois.domreg.lt",

	// Europe
	"eu": "whois.eu",
	"uk": "whois.nic.uk",
	"de": "whois.denic.de",
	"fr": "whois.nic.fr",
	"nl": "whois.domain-registry.nl",
	"it": "whois.nic.it",
	"es": "whois.nic.es",
	"pl": "whois.dns.pl",
	"cz": "whois.nic.cz",
	"sk": "whois.sk-nic.sk",
	"ch": "whois.nic.ch",
	"li": "whois.nic.li",
	"at": "whois.nic.at",
	"be": "whois.dns.be",
	"se": "whois.iis.se",
	"no": "whois.norid.no",
	"fi": "whois.fi",
	"dk": "whois.punktum.dk",
	"ie": "whois.weare.ie",
	"pt": "whois.dns.pt",
	"ro": "whois.rotld.ro",
	"hu": "whois.nic.hu",
	"bg": "whois.register.bg",
	"hr": "whois.dns.hr",
	"si": "whois.register.si",
	"rs": "whois.rnids.rs",
	"is": "whois.isnic.is",
	"lu": "whois.dns.lu",
	"tr": "whois.trabis.gov.tr",

	// Americas, Asia-Pacific, Middle East
	"us": "whois.nic.us",
	"ca": "whois.cira.ca",
	"mx": "whois.mx",
	"br": "whois.registro.br",
	"ar": "whois.nic.ar",
	"cl": "whois.nic.cl",
	"au": "whois.auda.org.au",
	"nz": "whois.irs.net.nz",
	"jp": "whois.jprs.jp",
	"kr": "whois.kr",
	"cn": "whois.cnnic.cn",
	"hk": "whois.hkirc.hk",
	"tw": "whois.twnic.net.tw",
	"sg": "whois.sgnic.sg",
	"in": "whois.registry.in",
	"id": "whois.id",
	"th": "whois.thnic.co.th",
	"my": "whois.mynic.my",
	"il": "whois.isoc.org.il",
	"ae": "whois.aeda.net.ae",
	"ir": "whois.nic.ir",
	"za": "whois.registry.net.za",
}

// cleanWHOISQuery extracts a clean domain, IP, or ASN from raw user input (including full URLs).
func cleanWHOISQuery(raw string) (query string, isIP bool, isASN bool, tld string, err error) {
	q := strings.TrimSpace(raw)
	if q == "" {
		return "", false, false, "", errors.New(i18n.T("введите домен, IP-адрес или ASN (например: example.pro, яндекс.рф, 1.1.1.1, AS13335)", "enter a domain, IP address, or ASN (e.g. example.pro, example.com, 1.1.1.1, AS13335)"))
	}
	// Strip URL scheme / path if user pasted a URL
	if idx := strings.Index(q, "://"); idx >= 0 {
		q = q[idx+3:]
	}
	if idx := strings.IndexAny(q, "/?#"); idx >= 0 {
		q = q[:idx]
	}
	// Strip port if not IPv6
	if strings.Count(q, ":") == 1 {
		if h, _, splitErr := net.SplitHostPort(q); splitErr == nil {
			q = h
		}
	}
	q = strings.TrimSuffix(strings.TrimSpace(q), ".")

	// Check IP
	if ip := net.ParseIP(q); ip != nil {
		return ip.String(), true, false, "", nil
	}
	// Check ASN (e.g. AS13335)
	up := strings.ToUpper(q)
	if strings.HasPrefix(up, "AS") && len(up) > 2 {
		allDigits := true
		for _, r := range up[2:] {
			if r < '0' || r > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			return up, false, true, "", nil
		}
	}

	// Convert internationalized domain names (e.g. президент.рф) to ASCII Punycode
	ascii, err := idna.Lookup.ToASCII(strings.ToLower(q))
	if err != nil || ascii == "" {
		return "", false, false, "", fmt.Errorf(i18n.T("некорректное доменное имя: %q", "invalid domain name: %q"), raw)
	}
	parts := strings.Split(ascii, ".")
	if len(parts) < 2 {
		return "", false, false, "", fmt.Errorf(i18n.T("укажите домен с зоной (например: %s.com или %s.pro)", "specify a domain with TLD (e.g. %s.com or %s.pro)"), ascii, ascii)
	}
	return ascii, false, false, parts[len(parts)-1], nil
}

func dialWHOISServer(ctx context.Context, server, query string, bind SourceBinding) (string, error) {
	d := MakeTCPDialer(bind, 3500*time.Millisecond, 0)
	conn, err := d.DialContext(ctx, "tcp4", net.JoinHostPort(server, "43"))
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	wireQuery := query
	lowSrv := strings.ToLower(server)
	switch {
	case lowSrv == "whois.verisign-grs.com":
		wireQuery = "domain " + query
	case lowSrv == "whois.denic.de":
		wireQuery = "-T dn,ace " + query
	case lowSrv == "whois.jprs.jp":
		wireQuery = query + "/e"
	case lowSrv == "whois.arin.net":
		if net.ParseIP(query) != nil {
			wireQuery = "n + " + query
		}
	}

	if _, err := fmt.Fprintf(conn, "%s\r\n", wireQuery); err != nil {
		return "", err
	}

	var b strings.Builder
	sc := bufio.NewScanner(conn)
	sc.Buffer(make([]byte, 64*1024), 512*1024)
	for sc.Scan() {
		b.WriteString(sc.Text())
		b.WriteByte('\n')
	}
	res := strings.TrimSpace(b.String())
	if res == "" {
		return "", fmt.Errorf(i18n.T("пустой ответ от %s", "empty response from %s"), server)
	}
	return res, nil
}

func extractReferralServer(resp, currentServer string) string {
	for _, line := range strings.Split(resp, "\n") {
		trimmed := strings.TrimSpace(line)
		low := strings.ToLower(trimmed)
		for _, prefix := range []string{
			"refer:",
			"registrar whois server:",
			"whois server:",
			"whois:",
		} {
			if strings.HasPrefix(low, prefix) {
				val := strings.TrimSpace(trimmed[len(prefix):])
				val = strings.TrimPrefix(val, "http://")
				val = strings.TrimPrefix(val, "https://")
				if slash := strings.Index(val, "/"); slash >= 0 {
					val = val[:slash]
				}
				if colon := strings.Index(val, ":"); colon >= 0 {
					val = val[:colon]
				}
				val = strings.TrimSpace(val)
				if val != "" && strings.Contains(val, ".") && !strings.EqualFold(val, currentServer) {
					return val
				}
			}
		}
	}
	return ""
}

// LookupWHOIS performs universal WHOIS lookup across ALL TLDs (including .pro, .рф, .ai, .dev,
// 1500+ ICANN zones), IPv4/IPv6 addresses, and ASNs, with multi-hop referral following and
// automatic HTTPS RDAP (rdap.org) fallback when a registry does not serve port 43.
func LookupWHOIS(ctx context.Context, rawQuery string, bind SourceBinding) (string, string, error) {
	query, isIP, isASN, tld, err := cleanWHOISQuery(rawQuery)
	if err != nil {
		return "", "", err
	}

	// --- Case A: IP or ASN lookup via IANA -> RIR (ARIN/RIPE/APNIC/LACNIC/AFRINIC) -> RDAP fallback ---
	if isIP || isASN {
		ianaResp, ianaErr := dialWHOISServer(ctx, "whois.iana.org", query, bind)
		if ianaErr == nil {
			if rir := extractReferralServer(ianaResp, "whois.iana.org"); rir != "" {
				if rirResp, rErr := dialWHOISServer(ctx, rir, query, bind); rErr == nil {
					return rirResp, rir, nil
				}
			}
			return ianaResp, "whois.iana.org", nil
		}
		// Fallback to RDAP for IP/ASN
		kind := "ip"
		qArg := query
		if isASN {
			kind = "autnum"
			qArg = strings.TrimPrefix(query, "AS")
		}
		if rdapTxt, rdapSrv, rErr := lookupRDAP(ctx, kind, qArg, bind); rErr == nil {
			return rdapTxt, rdapSrv, nil
		}
		return "", "whois.iana.org", fmt.Errorf(i18n.T("ошибка WHOIS: %w", "WHOIS error: %w"), ianaErr)
	}

	// --- Case B: Domain lookup across all TLDs ---
	var candidates []string
	if srv, ok := knownWHOISServers[tld]; ok {
		if srv == "rdap" {
			if rdapTxt, rdapSrv, rErr := lookupRDAP(ctx, "domain", query, bind); rErr == nil {
				return rdapTxt, rdapSrv, nil
			}
		} else {
			candidates = append(candidates, srv)
		}
	}

	// Dynamically discover authoritative WHOIS server from whois.iana.org (querying TLD works for all 1500+ zones!)
	if len(candidates) == 0 {
		if ianaResp, iErr := dialWHOISServer(ctx, "whois.iana.org", tld, bind); iErr == nil {
			if ref := extractReferralServer(ianaResp, "whois.iana.org"); ref != "" {
				candidates = append(candidates, ref)
			}
		}
		// Standard ICANN convention fallback: whois.nic.<tld>
		candidates = append(candidates, "whois.nic."+tld)
	}

	// Try candidate WHOIS servers
	var lastErr error
	for _, srv := range candidates {
		resp, dErr := dialWHOISServer(ctx, srv, query, bind)
		if dErr != nil {
			lastErr = dErr
			continue
		}

		// Follow optional Registrar WHOIS Server referral (e.g. Verisign -> GoDaddy/REG.RU)
		if regSrv := extractReferralServer(resp, srv); regSrv != "" {
			if regResp, rErr := dialWHOISServer(ctx, regSrv, query, bind); rErr == nil {
				combined := fmt.Sprintf("=== Registry (%s) ===\n%s\n\n=== Registrar (%s) ===\n%s", srv, resp, regSrv, regResp)
				return combined, srv + " → " + regSrv, nil
			}
		}
		return resp, srv, nil
	}

	// If known server failed (e.g. registry migrated to RDAP-only or changed host), query IANA once more
	if _, wasKnown := knownWHOISServers[tld]; wasKnown {
		if ianaResp, iErr := dialWHOISServer(ctx, "whois.iana.org", tld, bind); iErr == nil {
			if ref := extractReferralServer(ianaResp, "whois.iana.org"); ref != "" && ref != candidates[0] {
				if resp, dErr := dialWHOISServer(ctx, ref, query, bind); dErr == nil {
					return resp, ref, nil
				}
			}
		}
	}

	// Final Universal Fallback: HTTPS RDAP (official ICANN replacement for port-43 WHOIS, covers 100% of gTLDs incl. .pro!)
	if rdapTxt, rdapSrv, rErr := lookupRDAP(ctx, "domain", query, bind); rErr == nil {
		return rdapTxt, rdapSrv, nil
	}

	if lastErr != nil {
		return "", candidates[0], fmt.Errorf(i18n.T("WHOIS/RDAP для %s недоступен: %w", "WHOIS/RDAP for %s is unavailable: %w"), query, lastErr)
	}
	return "", "", fmt.Errorf(i18n.T("не найден WHOIS/RDAP сервер для зоны .%s", "no WHOIS/RDAP server found for .%s TLD"), tld)
}

// --- Universal HTTPS RDAP Fallback Client (RFC 7483 via rdap.org bootstrap) ---

type rdapResponse struct {
	LDHName   string   `json:"ldhName"`
	Handle    string   `json:"handle"`
	Name      string   `json:"name"`
	Country   string   `json:"country"`
	StartAddr string   `json:"startAddress"`
	EndAddr   string   `json:"endAddress"`
	Status    []string `json:"status"`
	Events    []struct {
		Action string `json:"eventAction"`
		Date   string `json:"eventDate"`
	} `json:"events"`
	Nameservers []struct {
		LDHName string `json:"ldhName"`
	} `json:"nameservers"`
	Entities []struct {
		Handle     string   `json:"handle"`
		Roles      []string `json:"roles"`
		VCardArray []any    `json:"vcardArray"`
	} `json:"entities"`
	SecureDNS *struct {
		DelegationSigned bool `json:"delegationSigned"`
	} `json:"secureDNS"`
	Notices []struct {
		Title       string   `json:"title"`
		Description []string `json:"description"`
	} `json:"notices"`
}

func lookupRDAP(ctx context.Context, kind, query string, bind SourceBinding) (string, string, error) {
	endpoint := fmt.Sprintf("https://rdap.org/%s/%s", kind, query)
	transport := &http.Transport{
		DialContext:     MakeTCPDialer(bind, 8*time.Second, 0).DialContext,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	}
	cli := &http.Client{Transport: transport, Timeout: 10 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")
	req.Header.Set("User-Agent", "HopGlass-WHOIS/1.2")

	resp, err := cli.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return i18n.Tf("Запись %s не найдена в реестре (RDAP 404 Not Found).", "Record %s not found in registry (RDAP 404 Not Found).", query), "RDAP (" + resp.Request.URL.Host + ")", nil
	}
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("RDAP HTTP %d", resp.StatusCode)
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return "", "", err
	}

	var parsed rdapResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return string(raw), "RDAP (" + resp.Request.URL.Host + ")", nil
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Source:          RDAP (%s)\n", resp.Request.URL.Host)
	if parsed.LDHName != "" {
		fmt.Fprintf(&b, "Domain Name:     %s\n", parsed.LDHName)
	}
	if parsed.Name != "" {
		fmt.Fprintf(&b, "Network Name:    %s\n", parsed.Name)
	}
	if parsed.Handle != "" {
		fmt.Fprintf(&b, "Registry ID:     %s\n", parsed.Handle)
	}
	if parsed.StartAddr != "" && parsed.EndAddr != "" {
		fmt.Fprintf(&b, "IP Range:        %s - %s\n", parsed.StartAddr, parsed.EndAddr)
	}
	if parsed.Country != "" {
		fmt.Fprintf(&b, "Country:         %s\n", parsed.Country)
	}
	for _, st := range parsed.Status {
		fmt.Fprintf(&b, "Domain Status:   %s\n", st)
	}
	for _, ev := range parsed.Events {
		fmt.Fprintf(&b, "%-16s %s\n", titleWordsASCII(ev.Action)+":", ev.Date)
	}
	for _, ent := range parsed.Entities {
		role := strings.Join(ent.Roles, ", ")
		fn := extractVCardFN(ent.VCardArray)
		if fn != "" || ent.Handle != "" {
			val := fn
			if ent.Handle != "" && fn != "" {
				val = fmt.Sprintf("%s (ID: %s)", fn, ent.Handle)
			} else if val == "" {
				val = ent.Handle
			}
			fmt.Fprintf(&b, "%-16s %s\n", titleWordsASCII(role)+":", val)
		}
	}
	for _, ns := range parsed.Nameservers {
		if ns.LDHName != "" {
			fmt.Fprintf(&b, "Name Server:     %s\n", strings.ToLower(ns.LDHName))
		}
	}
	if parsed.SecureDNS != nil {
		dnssec := "unsigned"
		if parsed.SecureDNS.DelegationSigned {
			dnssec = "signedDelegation"
		}
		fmt.Fprintf(&b, "DNSSEC:          %s\n", dnssec)
	}
	return strings.TrimSpace(b.String()), "RDAP (" + resp.Request.URL.Host + ")", nil
}

func titleWordsASCII(s string) string {
	words := strings.Fields(s)
	for i, w := range words {
		if len(w) > 0 && w[0] >= 'a' && w[0] <= 'z' {
			words[i] = strings.ToUpper(w[:1]) + w[1:]
		}
	}
	return strings.Join(words, " ")
}

func extractVCardFN(vcard []any) string {
	if len(vcard) < 2 {
		return ""
	}
	props, ok := vcard[1].([]any)
	if !ok {
		return ""
	}
	for _, p := range props {
		arr, ok := p.([]any)
		if !ok || len(arr) < 4 {
			continue
		}
		if name, ok := arr[0].(string); ok && strings.EqualFold(name, "fn") {
			if val, ok := arr[3].(string); ok {
				return strings.TrimSpace(val)
			}
		}
	}
	return ""
}
