package netcore

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"hopglass/internal/i18n"
)

// CertChainItem describes one certificate in the server's presented TLS chain.
type CertChainItem struct {
	Index        int
	Role         string // "Конечный (Leaf)" / "Промежуточный (CA)" / "Корневой (Root CA)"
	SubjectCN    string
	SubjectOrg   string
	IssuerCN     string
	IssuerOrg    string
	SerialHex    string
	NotBefore    time.Time
	NotAfter     time.Time
	DaysLeft     int
	KeyAlgo      string // e.g. "ECDSA P-256", "RSA 2048 bit", "Ed25519"
	SigAlgo      string
	Fingerprint2 string // SHA-256 colon-separated
	Fingerprint1 string // SHA-1 colon-separated
	IsCA         bool
	SelfSigned   bool
	SANs         []string
	OCSPServers  []string
	CRLDist      []string
	IssuingURLs  []string
}

// TLSProtocolSupport reports which TLS versions the remote endpoint accepts.
type TLSProtocolSupport struct {
	Name       string
	Supported  bool
	Deprecated bool
}

// SSLCheckResult holds complete SSL/TLS certificate & protocol diagnostics.
type SSLCheckResult struct {
	Host         string
	Port         int
	SNI          string
	ResolvedIP   string
	STARTTLS     string // "", "SMTP", "IMAP"
	TCPMs        float64
	TLSMs        float64
	TLSVersion   string
	CipherSuite  string
	ALPN         string
	OCSPStapled  bool
	Valid        bool
	Verdict      string // "Валиден" / "Истекает скоро" / "Истёк" / "Ошибка проверки"
	VerdictLevel string // "ok", "warn", "err"
	VerifyError  string
	HostnameOK   bool
	Expired      bool
	NotYetValid  bool
	SelfSigned   bool
	DaysLeft     int
	Chain        []CertChainItem
	Protocols    []TLSProtocolSupport
	CheckedAt    time.Time
	Error        string
}

// CheckSSL performs a thorough TLS/SSL certificate inspection (including expired/self-signed certs,
// full chain verification against Windows roots, SANs, fingerprints, OCSP stapling, STARTTLS,
// and parallel TLS 1.0–1.3 support detection).
func CheckSSL(ctx context.Context, rawHost string, port int, sniOverride string, bind SourceBinding) SSLCheckResult {
	res := SSLCheckResult{
		CheckedAt: time.Now(),
	}

	host, parsedPort := parseSSLTarget(rawHost, port)
	if host == "" {
		res.Error = i18n.T("Укажите домен или IP-адрес для проверки SSL", "Enter a domain or IP address to check SSL")
		return res
	}
	res.Host = host
	res.Port = parsedPort
	sni := strings.TrimSpace(sniOverride)
	if sni == "" {
		sni = host
	}
	res.SNI = sni

	addr := net.JoinHostPort(host, strconv.Itoa(parsedPort))
	dialer := MakeTCPDialer(bind, 8*time.Second, 0)

	t0 := time.Now()
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		res.Error = i18n.Tf("Ошибка TCP подключения к %s: %s", "TCP connection error to %s: %s", addr, err.Error())
		return res
	}
	res.TCPMs = float64(time.Since(t0).Microseconds()) / 1000.0
	if ra, ok := rawConn.RemoteAddr().(*net.TCPAddr); ok {
		res.ResolvedIP = ra.IP.String()
	}

	// Automatic STARTTLS negotiation for SMTP (25/587) and IMAP (143)
	if parsedPort == 25 || parsedPort == 587 {
		res.STARTTLS = "SMTP"
		if err := negotiateSMTPStartTLS(rawConn); err != nil {
			_ = rawConn.Close()
			res.Error = i18n.T("SMTP STARTTLS ошибка: ", "SMTP STARTTLS error: ") + err.Error()
			return res
		}
	} else if parsedPort == 143 {
		res.STARTTLS = "IMAP"
		if err := negotiateIMAPStartTLS(rawConn); err != nil {
			_ = rawConn.Close()
			res.Error = i18n.T("IMAP STARTTLS ошибка: ", "IMAP STARTTLS error: ") + err.Error()
			return res
		}
	}

	tlsCfg := &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true, // Always capture cert even if expired/self-signed, then verify explicitly below!
		NextProtos:         []string{"h2", "http/1.1"},
		MinVersion:         tls.VersionTLS10,
	}
	tTLS := time.Now()
	tlsConn := tls.Client(rawConn, tlsCfg)
	_ = tlsConn.SetDeadline(time.Now().Add(8 * time.Second))
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		res.Error = i18n.T("Ошибка TLS-рукопожатия: ", "TLS handshake error: ") + err.Error()
		return res
	}
	res.TLSMs = float64(time.Since(tTLS).Microseconds()) / 1000.0
	st := tlsConn.ConnectionState()
	_ = tlsConn.Close()

	res.TLSVersion = tlsVersionName(st.Version)
	res.CipherSuite = tls.CipherSuiteName(st.CipherSuite)
	res.ALPN = st.NegotiatedProtocol
	if res.ALPN == "" {
		res.ALPN = "—"
	}
	res.OCSPStapled = len(st.OCSPResponse) > 0

	if len(st.PeerCertificates) == 0 {
		res.Error = i18n.T("Сервер не передал ни одного сертификата", "Server did not present any certificates")
		return res
	}

	now := time.Now()
	leaf := st.PeerCertificates[0]
	res.DaysLeft = int(leaf.NotAfter.Sub(now).Hours() / 24)
	res.Expired = now.After(leaf.NotAfter)
	res.NotYetValid = now.Before(leaf.NotBefore)
	res.SelfSigned = leaf.Subject.String() == leaf.Issuer.String() && leaf.CheckSignatureFrom(leaf) == nil
	res.HostnameOK = leaf.VerifyHostname(sni) == nil

	// Explicit chain verification against OS root CAs
	intermediates := x509.NewCertPool()
	for i := 1; i < len(st.PeerCertificates); i++ {
		intermediates.AddCert(st.PeerCertificates[i])
	}
	verifyOpts := x509.VerifyOptions{
		DNSName:       sni,
		Intermediates: intermediates,
		CurrentTime:   now,
	}
	if _, vErr := leaf.Verify(verifyOpts); vErr != nil {
		res.Valid = false
		res.VerifyError = vErr.Error()
		res.VerdictLevel = "err"
		switch {
		case res.Expired:
			res.Verdict = i18n.T("Сертификат истёк", "Certificate expired")
		case res.NotYetValid:
			res.Verdict = i18n.T("Ещё не действителен", "Not yet valid")
		case !res.HostnameOK:
			res.Verdict = i18n.T("Домен не совпадает", "Hostname mismatch")
		case res.SelfSigned:
			res.Verdict = i18n.T("Самоподписанный", "Self-signed")
		default:
			res.Verdict = i18n.T("Ошибка цепочки доверия", "Trust chain error")
		}
	} else {
		res.Valid = true
		if res.DaysLeft <= 14 {
			res.Verdict = i18n.Tf("Валиден, но истекает через %d дн.!", "Valid, expires in %d days!", res.DaysLeft)
			res.VerdictLevel = "warn"
		} else if res.DaysLeft <= 30 {
			res.Verdict = i18n.Tf("Валиден (осталось %d дн.)", "Valid (%d days left)", res.DaysLeft)
			res.VerdictLevel = "warn"
		} else {
			res.Verdict = i18n.T("Сертификат валиден", "Certificate is valid")
			res.VerdictLevel = "ok"
		}
	}

	// Build detailed chain items
	for idx, c := range st.PeerCertificates {
		role := i18n.T("Промежуточный (CA)", "Intermediate (CA)")
		selfS := c.Subject.String() == c.Issuer.String()
		if idx == 0 {
			role = i18n.T("Конечный (Leaf)", "Leaf")
		} else if selfS {
			role = i18n.T("Корневой (Root CA)", "Root CA")
		}

		var sans []string
		sans = append(sans, c.DNSNames...)
		for _, ip := range c.IPAddresses {
			sans = append(sans, ip.String())
		}

		cn := c.Subject.CommonName
		if cn == "" && len(c.DNSNames) > 0 {
			cn = c.DNSNames[0]
		}
		if cn == "" {
			cn = c.Subject.String()
		}
		issuerCN := c.Issuer.CommonName
		if issuerCN == "" {
			issuerCN = c.Issuer.String()
		}

		s256 := sha256.Sum256(c.Raw)
		s1 := sha1.Sum(c.Raw)
		res.Chain = append(res.Chain, CertChainItem{
			Index:        idx,
			Role:         role,
			SubjectCN:    cn,
			SubjectOrg:   strings.Join(c.Subject.Organization, ", "),
			IssuerCN:     issuerCN,
			IssuerOrg:    strings.Join(c.Issuer.Organization, ", "),
			SerialHex:    strings.ToUpper(c.SerialNumber.Text(16)),
			NotBefore:    c.NotBefore,
			NotAfter:     c.NotAfter,
			DaysLeft:     int(c.NotAfter.Sub(now).Hours() / 24),
			KeyAlgo:      certKeyDescription(c),
			SigAlgo:      c.SignatureAlgorithm.String(),
			Fingerprint2: formatColonHex(s256[:]),
			Fingerprint1: formatColonHex(s1[:]),
			IsCA:         c.IsCA,
			SelfSigned:   selfS,
			SANs:         sans,
			OCSPServers:  append([]string(nil), c.OCSPServer...),
			CRLDist:      append([]string(nil), c.CRLDistributionPoints...),
			IssuingURLs:  append([]string(nil), c.IssuingCertificateURL...),
		})
	}

	// Probe TLS 1.3 / 1.2 / 1.1 / 1.0 support in parallel (skip for STARTTLS to avoid hammering mail servers)
	if res.STARTTLS == "" {
		res.Protocols = probeTLSVersions(ctx, addr, sni, bind)
	}

	return res
}

func probeTLSVersions(ctx context.Context, addr, sni string, bind SourceBinding) []TLSProtocolSupport {
	versions := []struct {
		name string
		ver  uint16
		dep  bool
	}{
		{"TLS 1.3", tls.VersionTLS13, false},
		{"TLS 1.2", tls.VersionTLS12, false},
		{"TLS 1.1", tls.VersionTLS11, true},
		{"TLS 1.0", tls.VersionTLS10, true},
	}
	out := make([]TLSProtocolSupport, len(versions))
	var wg sync.WaitGroup
	for i, v := range versions {
		wg.Add(1)
		go func(idx int, name string, ver uint16, dep bool) {
			defer wg.Done()
			pCtx, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
			defer cancel()
			d := MakeTCPDialer(bind, 3*time.Second, 0)
			conn, err := d.DialContext(pCtx, "tcp", addr)
			if err != nil {
				out[idx] = TLSProtocolSupport{Name: name, Supported: false, Deprecated: dep}
				return
			}
			tc := tls.Client(conn, &tls.Config{
				ServerName:         sni,
				InsecureSkipVerify: true,
				MinVersion:         ver,
				MaxVersion:         ver,
			})
			_ = tc.SetDeadline(time.Now().Add(3 * time.Second))
			err = tc.HandshakeContext(pCtx)
			_ = tc.Close()
			out[idx] = TLSProtocolSupport{Name: name, Supported: err == nil, Deprecated: dep}
		}(i, v.name, v.ver, v.dep)
	}
	wg.Wait()
	return out
}

func parseSSLTarget(raw string, fallbackPort int) (string, int) {
	if fallbackPort <= 0 || fallbackPort > 65535 {
		fallbackPort = 443
	}
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	s = strings.TrimPrefix(s, "tls://")
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		s = s[:idx]
	}
	if h, pStr, err := net.SplitHostPort(s); err == nil {
		if p, pErr := strconv.Atoi(pStr); pErr == nil && p > 0 && p <= 65535 {
			return strings.TrimSpace(h), p
		}
		return strings.TrimSpace(h), fallbackPort
	}
	return strings.Trim(strings.TrimSpace(s), "[]"), fallbackPort
}

func negotiateSMTPStartTLS(conn net.Conn) error {
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(conn)
	readResp := func() (string, error) {
		var last string
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return last, err
			}
			last = line
			if len(line) < 4 || line[3] != '-' {
				return last, nil
			}
		}
	}
	if _, err := readResp(); err != nil {
		return err
	}
	if _, err := conn.Write([]byte("EHLO hopglass.local\r\n")); err != nil {
		return err
	}
	if _, err := readResp(); err != nil {
		return err
	}
	if _, err := conn.Write([]byte("STARTTLS\r\n")); err != nil {
		return err
	}
	resp, err := readResp()
	if err != nil {
		return err
	}
	if !strings.HasPrefix(resp, "220") {
		return fmt.Errorf(i18n.T("сервер отклонил STARTTLS: %s", "server rejected STARTTLS: %s"), strings.TrimSpace(resp))
	}
	return nil
}

func negotiateIMAPStartTLS(conn net.Conn) error {
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(conn)
	if _, err := br.ReadString('\n'); err != nil {
		return err
	}
	if _, err := conn.Write([]byte("a001 STARTTLS\r\n")); err != nil {
		return err
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return err
		}
		if strings.HasPrefix(line, "a001 ") {
			if strings.Contains(strings.ToUpper(line), "OK") {
				return nil
			}
			return fmt.Errorf(i18n.T("сервер отклонил IMAP STARTTLS: %s", "server rejected IMAP STARTTLS: %s"), strings.TrimSpace(line))
		}
	}
}

func certKeyDescription(c *x509.Certificate) string {
	switch pub := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d bit", pub.N.BitLen())
	case *ecdsa.PublicKey:
		return fmt.Sprintf("ECDSA %s", pub.Curve.Params().Name)
	case ed25519.PublicKey:
		return "Ed25519"
	default:
		return c.PublicKeyAlgorithm.String()
	}
}

func formatColonHex(sum []byte) string {
	var parts []string
	for _, b := range sum {
		parts = append(parts, fmt.Sprintf("%02X", b))
	}
	return strings.Join(parts, ":")
}

// FormatReport renders a clean plain-text SSL certificate audit report for clipboard export.
func (r SSLCheckResult) FormatReport() string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "HopGlass SSL Certificate Report — %s:%d (SNI: %s)\n", r.Host, r.Port, r.SNI)
	fmt.Fprintf(&sb, "%s: %s\n", i18n.T("Статус", "Status"), r.Verdict)
	if r.VerifyError != "" {
		fmt.Fprintf(&sb, "%s: %s\n", i18n.T("Детали ошибки", "Error details"), r.VerifyError)
	}
	fmt.Fprintf(&sb, "IP: %s | TLS: %s | %s: %s | ALPN: %s | OCSP Stapling: %v\n",
		r.ResolvedIP, r.TLSVersion, i18n.T("Шифр", "Cipher"), r.CipherSuite, r.ALPN, r.OCSPStapled)
	fmt.Fprintf(&sb, "TCP: %.1f ms | TLS Handshake: %.1f ms | %s: %d\n",
		r.TCPMs, r.TLSMs, i18n.T("Осталось дней", "Days left"), r.DaysLeft)
	if len(r.Protocols) > 0 {
		var pList []string
		for _, pr := range r.Protocols {
			if pr.Supported {
				pList = append(pList, pr.Name+"="+i18n.T("Да", "Yes"))
			} else {
				pList = append(pList, pr.Name+"="+i18n.T("Нет", "No"))
			}
		}
		fmt.Fprintf(&sb, "%s: %s\n", i18n.T("Протоколы", "Protocols"), strings.Join(pList, ", "))
	}
	sb.WriteString("\n" + i18n.T("Цепочка сертификатов:", "Certificate chain:") + "\n")
	for _, c := range r.Chain {
		fmt.Fprintf(&sb, "  [%d] %s — %s\n", c.Index, c.Role, c.SubjectCN)
		fmt.Fprintf(&sb, "      %s: %s (%s)\n", i18n.T("Выдан", "Issued by"), c.IssuerCN, c.IssuerOrg)
		fmt.Fprintf(&sb, "      %s: %s .. %s (%d %s)\n",
			i18n.T("Срок", "Validity"),
			c.NotBefore.Local().Format("2006-01-02 15:04"),
			c.NotAfter.Local().Format("2006-01-02 15:04"),
			c.DaysLeft, i18n.T("дн.", "days"))
		fmt.Fprintf(&sb, "      %s: %s | %s: %s\n", i18n.T("Ключ", "Key"), c.KeyAlgo, i18n.T("Подпись", "Signature"), c.SigAlgo)
		fmt.Fprintf(&sb, "      SHA-256: %s\n", c.Fingerprint2)
		if len(c.SANs) > 0 {
			fmt.Fprintf(&sb, "      SAN (%d): %s\n", len(c.SANs), strings.Join(c.SANs, ", "))
		}
	}
	return sb.String()
}
