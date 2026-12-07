package netcore

import (
	"net"
	"testing"
	"time"

	"hopglass/internal/i18n"
)

func TestParseMacOSARPOutputAndMACNormalization(t *testing.T) {
	sample := `
? (192.168.1.1) at 0:c:29:a:1:ff on en0 ifscope [ethernet]
? (192.168.1.2) at (incomplete) on en0 ifscope [ethernet]
? (192.168.1.50) at 28:cf:e9:11:22:33 on en0 ifscope permanent [ethernet]
? (192.168.1.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]
`
	entries := parseMacOSARPOutput(sample)
	if len(entries) != 2 {
		t.Fatalf("got %d ARP entries, want 2: %+v", len(entries), entries)
	}
	if entries[0].IP != "192.168.1.1" || entries[0].MAC != "00:0C:29:0A:01:FF" || entries[0].Vendor != "VMware" || entries[0].Type != "Dynamic" || entries[0].Interface != "en0" {
		t.Fatalf("unexpected entry[0]: %+v", entries[0])
	}
	if entries[1].IP != "192.168.1.50" || entries[1].MAC != "28:CF:E9:11:22:33" || entries[1].Vendor != "Apple" || entries[1].Type != "Static" {
		t.Fatalf("unexpected entry[1]: %+v", entries[1])
	}
	if got := parseMacOSARPOutput(""); len(got) != 0 {
		t.Fatalf("empty input expected 0 entries, got %d", len(got))
	}
}

func TestParseMacOSHardwarePortsAndScutilDNS(t *testing.T) {
	hwSample := `
Hardware Port: Wi-Fi
Device: en0
Ethernet Address: a4:83:e7:11:22:33

Hardware Port: Thunderbolt Ethernet
Device: en5
Ethernet Address: 00:1b:21:44:55:66
`
	ports := parseMacOSHardwarePorts(hwSample)
	if ports["en0"] != "Wi-Fi" || ports["en5"] != "Thunderbolt Ethernet" {
		t.Fatalf("unexpected hardware ports: %+v", ports)
	}

	dnsSample := `
DNS configuration

resolver #1
  search domain[0] : local
  nameserver[0] : 1.1.1.1
  nameserver[1] : 8.8.8.8
  nameserver[2] : 2606:4700:4700::1111
  if_index : 6 (en0)
  flags    : Request A records

resolver #2
  domain   : local
  nameserver[0] : 192.168.1.1
  if_index : 11 (en5)
`
	global, byIf := parseMacOSScutilDNS(dnsSample)
	if len(global) != 3 || global[0] != "1.1.1.1" || global[1] != "8.8.8.8" || global[2] != "192.168.1.1" {
		t.Fatalf("unexpected global DNS: %+v", global)
	}
	if len(byIf["en0"]) != 2 || byIf["en0"][0] != "1.1.1.1" || byIf["en0"][1] != "8.8.8.8" {
		t.Fatalf("unexpected en0 DNS: %+v", byIf["en0"])
	}
	if len(byIf["en5"]) != 1 || byIf["en5"][0] != "192.168.1.1" {
		t.Fatalf("unexpected en5 DNS: %+v", byIf["en5"])
	}
}

func TestParseMacOSNetstatRoutesTrafficAndLsof(t *testing.T) {
	routeSample := `
Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            192.168.1.1        UGScg                 en0
127                127.0.0.1          UCS                   lo0
192.168.1          link#6             UCS                   en0
192.168.1.1/32     link#6             UCS                   en0
`
	ifIdx := map[string]uint32{"en0": 6, "lo0": 1}
	routes := parseMacOSNetstatRoutes(routeSample, "IPv4", ifIdx)
	if len(routes) != 4 {
		t.Fatalf("got %d routes, want 4: %+v", len(routes), routes)
	}
	if routes[0].Destination != "0.0.0.0/0" || routes[0].Gateway != "192.168.1.1" || routes[0].Interface != "en0" || routes[0].IfIndex != 6 {
		t.Fatalf("unexpected default route: %+v", routes[0])
	}
	if routes[2].Destination != "192.168.1.0/24" || routes[2].Gateway != "On-link" {
		t.Fatalf("unexpected subnet route: %+v", routes[2])
	}

	trafficSample := `
Name       Mtu   Network       Address            Ipkts Ierrs     Ibytes    Opkts Oerrs     Obytes  Coll
lo0        16384 <Link#1>                        10000     0    2000000    10000     0    2000000     0
en0        1500  <Link#6>      a4:83:e7:11:22:33 50000     2   75000000    25000     1   12000000     0
en0        1500  192.168.1/24  192.168.1.42      50000     -   75000000    25000     -   12000000     -
utun3      1380  <Link#15>                        4000     0    1000000     3000     0     500000     0
`
	hw := map[string]string{"en0": "Wi-Fi"}
	up := map[string]bool{"en0": true, "utun3": true}
	ifIdx["utun3"] = 15
	stats := parseMacOSNetstatTraffic(trafficSample, ifIdx, hw, up)
	if len(stats) != 2 {
		t.Fatalf("got %d traffic stats (lo0 + duplicate en0 must be excluded), want 2: %+v", len(stats), stats)
	}
	if stats[0].Alias != "Wi-Fi (en0)" || stats[0].InOctets != 75000000 || stats[0].OutOctets != 12000000 || stats[0].Errors != 3 {
		t.Fatalf("unexpected en0 stats: %+v", stats[0])
	}
	if stats[1].Alias != "utun3" || stats[1].InOctets != 1000000 || stats[1].OutOctets != 500000 {
		t.Fatalf("unexpected utun3 stats: %+v", stats[1])
	}

	lsofSample := `
COMMAND     PID USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
Google      412 user   35u  IPv4 0x1234567890abcdef      0t0  TCP 192.168.1.42:54321->1.1.1.1:443 (ESTABLISHED)
mDNSRespo   199 root   12u  IPv4 0x1234567890abcd00      0t0  UDP *:5353
sshd        888 root    3u  IPv4 0x1234567890abcd11      0t0  TCP *:22 (LISTEN)
`
	conns := parseMacOSLsofConnections(lsofSample)
	if len(conns) != 3 {
		t.Fatalf("got %d connections, want 3: %+v", len(conns), conns)
	}
	if conns[0].State != "ESTABLISHED" || conns[0].ProcessName != "Google" || conns[0].LocalAddr != "192.168.1.42:54321" || conns[0].RemoteAddr != "1.1.1.1:443" {
		t.Fatalf("unexpected conns[0]: %+v", conns[0])
	}
	if conns[1].State != "LISTEN" || conns[1].PID != 888 {
		t.Fatalf("unexpected conns[1]: %+v", conns[1])
	}
}

func TestParseMacOSSysctlPreferredWifiAndICMPReply(t *testing.T) {
	st := parseMacOSSysctlTCP(map[string]string{
		"net.inet.tcp.doautorcvbuf":     "1",
		"net.inet.tcp.ecn_initiate_out": "0",
		"net.inet.tcp.delayed_ack":      "0",
		"net.inet.tcp.rfc1323":          "1",
		"net.inet.tcp.tso":              "1",
		"net.inet.tcp.lro":              "0",
	})
	if st.AutoTuning != "normal" || st.ECN != "disabled" || st.Heuristics != "disabled" || st.Timestamps != "enabled" || st.RSS != "enabled" || st.RSC != "disabled" {
		t.Fatalf("unexpected sysctl mapping: %+v", st)
	}

	nets := parseMacOSPreferredWifiNetworks("Preferred networks on en0:\n\tHomeWiFi_5G\n\tOffice-Corp\n\n")
	if len(nets) != 2 || nets[0] != "HomeWiFi_5G" || nets[1] != "Office-Corp" {
		t.Fatalf("unexpected preferred wifi networks: %+v", nets)
	}

	// Verify ICMP echo builder + parser roundtrip (Echo Reply & Time Exceeded)
	req := buildICMPEchoRequest(0x1234, 7, []byte("hopglass"))
	if req[0] != 8 || icmpChecksum(req) != 0 {
		t.Fatalf("invalid ICMP echo request checksum: %x", icmpChecksum(req))
	}
	reply := make([]byte, len(req))
	copy(reply, req)
	reply[0] = 0 // Echo Reply
	reply[2], reply[3] = 0, 0
	cs := icmpChecksum(reply)
	reply[2], reply[3] = byte(cs>>8), byte(cs)

	dst := net.IPv4(1, 1, 1, 1)
	ok, res := parseICMPv4Reply(reply, dst, 0x1234, 7, dst, false)
	if !ok || !res.Reached || !res.ReplyIP.Equal(dst) {
		t.Fatalf("expected Echo Reply match, got ok=%v res=%+v", ok, res)
	}
	// Wrong sequence must NOT match
	if ok2, _ := parseICMPv4Reply(reply, dst, 0x1234, 8, dst, false); ok2 {
		t.Fatalf("mismatched seq must not match")
	}
	// Fragmentation needed (type 3, code 4) with embedded IPv4 + original Echo Request
	innerIP := make([]byte, 20+len(req))
	innerIP[0] = 0x45
	innerIP[9] = 1
	copy(innerIP[16:20], dst.To4())
	copy(innerIP[20:], req)
	fragPkt := append([]byte{3, 4, 0, 0, 0, 0, 5, 0xDC}, innerIP...)
	router := net.IPv4(192, 168, 1, 1)
	ok3, res3 := parseICMPv4Reply(fragPkt, router, 0x1234, 7, dst, true)
	if !ok3 || !res3.PacketTooBig || !res3.ReplyIP.Equal(router) {
		t.Fatalf("expected PacketTooBig match, got ok=%v res=%+v", ok3, res3)
	}
}

func TestBuildDarwinWifiAPAndRawBLEAdv(t *testing.T) {
	ap := buildDarwinWifiAP("Keenetic-5G", "50:ff:20:aa:bb:cc", 2, 36, 80, -54, 6, 6, nil, true, "Keenetic-5G", "50:FF:20:AA:BB:CC", 0)
	if ap.Band != "5 GHz" || ap.FrequencyMHz != 5180 || ap.ChannelWidthMHz != 80 || !ap.IsCurrent || ap.Vendor != "Keenetic" {
		t.Fatalf("unexpected darwin WifiAP: %+v", ap)
	}
	origLang := i18n.Mode()
	t.Cleanup(func() { i18n.SetMode(origLang) })

	// Redacted macOS Sonoma/Sequoia network without Location permission must get synthetic BSSID & Hidden SSID
	i18n.SetMode(i18n.ModeRU)
	redacted := buildDarwinWifiAP("", "", 1, 6, 20, -70, 4, 4, nil, false, "", "", 2)
	if redacted.SSID != "<Скрытая сеть>" || redacted.BSSID != "CH6-3" || redacted.FrequencyMHz != 2437 {
		t.Fatalf("[RU] unexpected redacted WifiAP: %+v", redacted)
	}
	i18n.SetMode(i18n.ModeEN)
	redactedEN := buildDarwinWifiAP("", "", 1, 6, 20, -70, 4, 4, nil, false, "", "", 2)
	if redactedEN.SSID != "<Hidden network>" || redactedEN.BSSID != "CH6-3" || redactedEN.FrequencyMHz != 2437 {
		t.Fatalf("[EN] unexpected redacted WifiAP: %+v", redactedEN)
	}

	// CoreBluetooth Apple FindMy AirTag packet (CompanyID 0x004C little-endian = 4C 00, type 0x12)
	mfr := []byte{0x4C, 0x00, 0x12, 0x19, 0x10, 0xAA, 0xBB}
	raw := buildDarwinRawBLEAdv(0x021122334455, -58, true, -4, "", mfr, []uint16{0xFD6F}, time.Now())
	dev := ParseBLEAdvertisement(raw)
	if dev.Vendor != "Apple" || !dev.IsTracker || !dev.HasTxPower || dev.TxPower != -4 {
		t.Fatalf("unexpected darwin BLEDevice: %+v", dev)
	}
}

func TestMacOSParsersEdgeCasesBoundariesAndRepeatedCalls(t *testing.T) {
	// 1. Scutil DNS regression: IPv6-only resolver with if_index (en0) followed by global IPv4 resolver
	// MUST NOT leak en0 onto the next global resolver!
	scutilEdge := `
resolver #1
  nameserver[0] : 2606:4700:4700::1111
  if_index : 6 (en0)

resolver #2
  nameserver[0] : 9.9.9.9
`
	global, byIf := parseMacOSScutilDNS(scutilEdge)
	if len(global) != 1 || global[0] != "9.9.9.9" {
		t.Fatalf("expected global [9.9.9.9], got %+v", global)
	}
	if len(byIf["en0"]) != 0 {
		t.Fatalf("IPv6-only en0 resolver must not steal global IPv4 DNS from next resolver: got %+v", byIf["en0"])
	}
	if gEmpty, mEmpty := parseMacOSScutilDNS(""); len(gEmpty) != 0 || len(mEmpty) != 0 {
		t.Fatalf("empty scutil input must yield empty results")
	}

	// 2. Empty & malformed inputs across all macOS parsers + idempotent repeated calls
	if got := parseMacOSHardwarePorts("garbage\nDevice: orphan\n"); len(got) != 0 {
		t.Fatalf("malformed hardware ports expected 0, got %+v", got)
	}
	if got := parseMacOSNetstatRoutes("no header here\ndefault 1.2.3.4 UG en0\n", "IPv4", nil); len(got) != 0 {
		t.Fatalf("routes without table header expected 0, got %+v", got)
	}
	if got := parseMacOSNetstatRoutes("Destination Gateway Flags Netif\ndefault fe80::1%en0 UGScg en0\n", "IPv6", map[string]uint32{"en0": 6}); len(got) != 1 || got[0].Destination != "::/0" {
		t.Fatalf("IPv6 default route mismatch: %+v", got)
	}
	if got := parseMacOSNetstatTraffic("bad line\nen0 1500 <Link#6> aa:bb x y z\n", nil, nil, nil); len(got) != 0 {
		t.Fatalf("malformed traffic line expected 0, got %+v", got)
	}
	if got := parseMacOSLsofConnections("COMMAND PID\nbroken line\napp notapid u IPv4 0 0 TCP 1:2->3:4\n"); len(got) != 0 {
		t.Fatalf("malformed lsof expected 0, got %+v", got)
	}
	if got := parseMacOSPreferredWifiNetworks("Preferred networks on en0:\n\n"); len(got) != 0 {
		t.Fatalf("empty preferred wifi expected 0, got %+v", got)
	}

	// 3. Fallback netstat -anv connection parser (TCP + UDP + empty/malformed)
	nsSample := `
Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)     rhiwat shiwat    pid   epid
tcp4       0      0  192.168.1.42.54321     1.1.1.1.443            ESTABLISHED 131072 131072  curl:412  0
tcp4       0      0  *.22                   *.*                    LISTEN      131072 131072  sshd:888  0
udp4       0      0  *.5353                 *.*                                196724   9216  mDNS:199  0
garbage row
`
	conns1 := parseMacOSNetstatConnections(nsSample)
	conns2 := parseMacOSNetstatConnections(nsSample)
	if len(conns1) != 3 || len(conns2) != 3 {
		t.Fatalf("expected 3 connections on repeated netstat -anv parse, got %d / %d: %+v", len(conns1), len(conns2), conns1)
	}
	if conns1[0].State != "ESTABLISHED" || conns1[0].LocalAddr != "192.168.1.42:54321" || conns1[0].RemoteAddr != "1.1.1.1:443" || conns1[0].PID != 412 || conns1[0].ProcessName != "curl" {
		t.Fatalf("unexpected netstat conn[0]: %+v", conns1[0])
	}
	if conns1[1].State != "LISTEN" || conns1[1].LocalAddr != "*:22" || conns1[1].PID != 888 {
		t.Fatalf("unexpected netstat conn[1]: %+v", conns1[1])
	}
	if got := parseMacOSNetstatConnections(""); len(got) != 0 {
		t.Fatalf("empty netstat connections expected 0, got %d", len(got))
	}

	// 4. Sysctl autorcvbufmax / autosndbufmax boundary mapping
	stRestricted := parseMacOSSysctlTCP(map[string]string{
		"net.inet.tcp.doautorcvbuf":  "1",
		"net.inet.tcp.autorcvbufmax": "262144",
		"net.inet.tcp.autosndbufmax": "262144",
	})
	if stRestricted.AutoTuning != "restricted" {
		t.Fatalf("expected AutoTuning=restricted for 256KB max buffers, got %q", stRestricted.AutoTuning)
	}
	stEmpty := parseMacOSSysctlTCP(nil)
	if stEmpty.AutoTuning != "normal" {
		t.Fatalf("nil sysctl map expected safe default normal, got %q", stEmpty.AutoTuning)
	}
}

func TestParseICMPTimeExceededTCPKey(t *testing.T) {
	// Outer IPv4 (20B) + ICMP Time Exceeded (8B) + Inner IPv4 (20B) + TCP ports (4B) = 52 bytes
	pkt := make([]byte, 52)
	pkt[0] = 0x45 // IPv4, IHL=5 (20B)
	pkt[9] = 1    // ICMP
	copy(pkt[12:16], []byte{10, 0, 0, 1})
	pkt[20] = 11 // Time Exceeded
	// Inner IPv4 at offset 28
	pkt[28] = 0x45
	pkt[37] = 6 // TCP
	copy(pkt[44:48], []byte{1, 1, 1, 1})
	// TCP srcPort=50000 (0xC350), dstPort=443 (0x01BB) at offset 48..52
	pkt[48], pkt[49] = 0xC3, 0x50
	pkt[50], pkt[51] = 0x01, 0xBB

	router, key, ok := parseICMPTimeExceededTCPKey(pkt)
	if !ok || router != "10.0.0.1" || key.srcPort != 50000 || key.dstPort != 443 || key.dstIP != [4]byte{1, 1, 1, 1} {
		t.Fatalf("unexpected TCP key parse: ok=%v router=%q key=%+v", ok, router, key)
	}

	// Truncated, non-IPv4, wrong ICMP type, and non-TCP inner packet must fail cleanly
	if _, _, ok := parseICMPTimeExceededTCPKey(pkt[:20]); ok {
		t.Fatalf("truncated packet must not match")
	}
	badType := append([]byte(nil), pkt...)
	badType[20] = 8 // Echo Request, not Time Exceeded/Unreachable
	if _, _, ok := parseICMPTimeExceededTCPKey(badType); ok {
		t.Fatalf("ICMP Echo Request must not match")
	}
	badInner := append([]byte(nil), pkt...)
	badInner[37] = 17 // UDP instead of TCP
	if _, _, ok := parseICMPTimeExceededTCPKey(badInner); ok {
		t.Fatalf("UDP inner packet must not match TCP key")
	}
}
