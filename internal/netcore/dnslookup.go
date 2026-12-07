package netcore

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
	"hopglass/internal/i18n"
)

// DNSRecord represents one parsed answer record from a DNS query.
type DNSRecord struct {
	Name  string
	Type  string
	TTL   uint32
	Value string
}

// DNSResult holds the full response of a DNS Lookup.
type DNSResult struct {
	Domain     string
	RecordType string
	Server     string
	Rcode      string
	LatencyMs  float64
	Records    []DNSRecord
	Error      string
}

func resolveSystemDNSServer(bind SourceBinding) string {
	ifaces, err := ListInterfaces()
	if err == nil {
		// Prefer DNS servers configured on the currently selected interface
		if !bind.IsAuto() {
			for _, iface := range ifaces {
				if iface.Index == bind.IfIndex || (bind.InterfaceName != "" && iface.Name == bind.InterfaceName) {
					for _, s := range iface.DNSServers {
						if ip := net.ParseIP(s); ip != nil && ip.To4() != nil {
							return net.JoinHostPort(ip.String(), "53")
						}
					}
				}
			}
		}
		// Fallback to first Up interface with an IPv4 DNS server
		for _, iface := range ifaces {
			if !iface.IsUp || iface.Type == "Loopback" {
				continue
			}
			for _, s := range iface.DNSServers {
				if ip := net.ParseIP(s); ip != nil && ip.To4() != nil {
					return net.JoinHostPort(ip.String(), "53")
				}
			}
		}
	}
	return "1.1.1.1:53"
}

func parseRecordType(recType string) (uint16, error) {
	switch strings.ToUpper(strings.TrimSpace(recType)) {
	case "A":
		return dns.TypeA, nil
	case "AAAA":
		return dns.TypeAAAA, nil
	case "MX":
		return dns.TypeMX, nil
	case "TXT":
		return dns.TypeTXT, nil
	case "NS":
		return dns.TypeNS, nil
	case "CNAME":
		return dns.TypeCNAME, nil
	default:
		return 0, fmt.Errorf(i18n.T("неподдерживаемый тип записи: %s", "unsupported record type: %s"), recType)
	}
}

// LookupDNS performs a direct DNS query bound to the selected interface via the specified DNS server.
// dnsServer may be "", "System", "1.1.1.1", "8.8.8.8", or a custom IP / IP:port.
func LookupDNS(ctx context.Context, domain, recordType, dnsServer string, bind SourceBinding) DNSResult {
	domain = CleanHostInput(domain)
	recordType = strings.ToUpper(strings.TrimSpace(recordType))
	if recordType == "" {
		recordType = "A"
	}

	res := DNSResult{
		Domain:     domain,
		RecordType: recordType,
	}

	if domain == "" {
		res.Error = i18n.T("введите доменное имя (например, cloudflare.com)", "enter a domain name (e.g. cloudflare.com)")
		return res
	}

	qtype, err := parseRecordType(recordType)
	if err != nil {
		res.Error = err.Error()
		return res
	}

	server := strings.TrimSpace(dnsServer)
	if server == "" || strings.EqualFold(server, "system") || strings.EqualFold(server, "системный") {
		server = resolveSystemDNSServer(bind)
	} else if !strings.Contains(server, ":") {
		server = net.JoinHostPort(server, "53")
	}
	res.Server = server

	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(domain), qtype)
	msg.RecursionDesired = true

	client := &dns.Client{
		Net:     "udp",
		Timeout: 4 * time.Second,
		Dialer:  MakeUDPDialer(bind, 4*time.Second),
	}

	start := time.Now()
	resp, rtt, err := client.ExchangeContext(ctx, msg, server)
	if err != nil || (resp != nil && resp.Truncated) {
		// Retry over TCP if truncated or UDP failed
		tcpClient := &dns.Client{
			Net:     "tcp",
			Timeout: 4 * time.Second,
			Dialer:  MakeTCPDialer(bind, 4*time.Second, 0),
		}
		if r2, rtt2, err2 := tcpClient.ExchangeContext(ctx, msg, server); err2 == nil {
			resp, rtt, err = r2, rtt2, nil
		}
	}
	if err != nil {
		if errors.Is(err, context.Canceled) {
			res.Error = i18n.T("Запрос отменён", "Request canceled")
		} else {
			res.Error = i18n.Tf("Ошибка DNS-запроса к %s: %v", "DNS query to %s failed: %v", server, err)
		}
		return res
	}

	if rtt > 0 {
		res.LatencyMs = float64(rtt.Microseconds()) / 1000.0
	} else {
		res.LatencyMs = float64(time.Since(start).Microseconds()) / 1000.0
	}
	res.Rcode = dns.RcodeToString[resp.Rcode]

	for _, ans := range resp.Answer {
		hdr := ans.Header()
		rec := DNSRecord{
			Name: strings.TrimSuffix(hdr.Name, "."),
			Type: dns.TypeToString[hdr.Rrtype],
			TTL:  hdr.Ttl,
		}
		switch v := ans.(type) {
		case *dns.A:
			rec.Value = v.A.String()
		case *dns.AAAA:
			rec.Value = v.AAAA.String()
		case *dns.MX:
			rec.Value = fmt.Sprintf("%d %s", v.Preference, strings.TrimSuffix(v.Mx, "."))
		case *dns.TXT:
			rec.Value = strings.Join(v.Txt, " ")
		case *dns.NS:
			rec.Value = strings.TrimSuffix(v.Ns, ".")
		case *dns.CNAME:
			rec.Value = strings.TrimSuffix(v.Target, ".")
		default:
			rec.Value = ans.String()
		}
		res.Records = append(res.Records, rec)
	}

	return res
}
