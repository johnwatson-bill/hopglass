package netcore

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"hopglass/internal/i18n"
)

// LANHost describes a discovered device on the local subnet (IP Scanner / ARP).
type LANHost struct {
	IP       string
	Hostname string
	MAC      string
	Vendor   string
	RTTMs    float64
	Method   string // "ICMP + ARP", "ARP", "ICMP"
}

// ARPEntry represents a row in the Windows IPv4 ARP Neighbor Table.
type ARPEntry struct {
	IP        string
	MAC       string
	Vendor    string
	Type      string
	Interface string
}

// SubnetInfo holds full CIDR subnet calculator outputs.
type SubnetInfo struct {
	Input          string
	NetworkAddress string
	BroadcastAddr  string
	Netmask        string
	WildcardMask   string
	PrefixLen      int
	FirstUsable    string
	LastUsable     string
	TotalHosts     uint64
	UsableHosts    uint64
	Scope          string
	BinaryMask     string
	Error          string
}

// Compact OUI Vendor lookup for common consumer/enterprise network hardware.
var ouiVendors = map[string]string{
	"00:0C:29": "VMware",
	"00:50:56": "VMware",
	"08:00:27": "VirtualBox",
	"00:15:5D": "Microsoft Hyper-V",
	"B8:27:EB": "Raspberry Pi",
	"DC:A6:32": "Raspberry Pi",
	"E4:5F:01": "Raspberry Pi",
	"28:CF:E9": "Apple",
	"3C:15:C2": "Apple",
	"A4:83:E7": "Apple",
	"F0:18:98": "Apple",
	"AC:DE:48": "Apple",
	"D4:F5:47": "Google",
	"F4:F5:D8": "Google",
	"50:C7:BF": "TP-Link",
	"B0:BE:76": "TP-Link",
	"C0:25:E9": "TP-Link",
	"E8:94:F6": "TP-Link",
	"50:FF:20": "Keenetic",
	"E8:37:7A": "Keenetic",
	"CC:2D:E0": "MikroTik",
	"D4:CA:6D": "MikroTik",
	"4C:5E:0C": "MikroTik",
	"64:D1:54": "MikroTik",
	"74:4D:28": "MikroTik",
	"18:E8:29": "Ubiquiti",
	"78:8A:20": "Ubiquiti",
	"F0:9F:C2": "Ubiquiti",
	"04:D4:C4": "ASUS",
	"2C:FD:A1": "ASUS",
	"38:D5:47": "ASUS",
	"B0:6E:BF": "ASUS",
	"00:1B:21": "Intel",
	"3C:97:0E": "Intel",
	"A4:C4:94": "Intel",
	"F8:A2:D6": "Intel",
	"00:E0:4C": "Realtek",
	"52:54:00": "QEMU / KVM",
	"00:11:32": "Synology",
	"24:5E:BE": "QNAP",
	"28:6C:07": "Xiaomi",
	"64:09:80": "Xiaomi",
	"78:11:DC": "Xiaomi",
	"00:1E:10": "Huawei",
	"48:46:FB": "Huawei",
	"CC:A2:23": "Huawei",
	"00:09:0F": "Fortinet",
	"00:1A:A0": "Dell",
	"00:25:90": "Supermicro",
	"3C:5A:B4": "Google",
	"8C:85:90": "Apple",
	"BC:5F:F4": "ASRock",
	"70:85:C2": "ASRock",
	"D8:BB:C1": "MSI",
	"E0:D5:5E": "Gigabyte",
}

// LookupOUIVendor maps a MAC address prefix to a known hardware vendor.
func LookupOUIVendor(mac string) string {
	mac = strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(mac), "-", ":"))
	if len(mac) < 8 {
		return "—"
	}
	if v, ok := ouiVendors[mac[:8]]; ok {
		return v
	}
	return "—"
}

// SuggestSubnetCIDR returns a clean /24 CIDR for the currently selected or primary active interface.
func SuggestSubnetCIDR(bind SourceBinding) string {
	ip := bind.LocalIPv4()
	if ip == nil {
		if list, err := ActiveBindableInterfaces(); err == nil && len(list) > 0 {
			ip = net.ParseIP(list[0].IPv4Addr).To4()
		}
	}
	if ip == nil {
		return "192.168.1.0/24"
	}
	return fmt.Sprintf("%d.%d.%d.0/24", ip[0], ip[1], ip[2])
}

// ScanSubnet discovers live devices in a CIDR range (up to /22 = 1022 hosts) using ICMP + SendARP.
func ScanSubnet(ctx context.Context, cidr string, bind SourceBinding, onProgress func(found []LANHost, scanned, total int)) ([]LANHost, error) {
	cidr = strings.TrimSpace(cidr)
	if !strings.Contains(cidr, "/") {
		cidr += "/24"
	}
	_, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, fmt.Errorf(i18n.T("некорректная подсеть CIDR (%q): %w", "invalid CIDR subnet (%q): %w"), cidr, err)
	}
	ip4 := ipNet.IP.To4()
	if ip4 == nil {
		return nil, errors.New(i18n.T("IP-сканер поддерживает подсети IPv4 (например: 192.168.1.0/24)", "IP scanner supports IPv4 subnets (e.g. 192.168.1.0/24)"))
	}
	ones, bits := ipNet.Mask.Size()
	if bits != 32 || ones < 22 {
		return nil, errors.New(i18n.T("максимальный размер сканируемой подсети: /22 (1022 адреса)", "maximum scannable subnet size: /22 (1022 hosts)"))
	}

	base := binary.BigEndian.Uint32(ip4)
	count := uint32(1) << uint32(32-ones)
	var targets []net.IP
	for i := uint32(1); i+1 < count; i++ {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], base+i)
		targets = append(targets, net.IP(b[:]))
	}
	if len(targets) == 0 {
		targets = append(targets, ip4)
	}

	var mu sync.Mutex
	var found []LANHost
	scanned := 0
	total := len(targets)
	srcIP := bind.LocalIPv4()

	jobs := make(chan net.IP, len(targets))
	for _, ip := range targets {
		jobs <- ip
	}
	close(jobs)

	workers := 48
	if len(targets) < workers {
		workers = len(targets)
	}

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range jobs {
				if ctx.Err() != nil {
					return
				}
				icmpRes := SendICMPEcho(srcIP, ip, 64, 16, false, 450*time.Millisecond)
				mac, arpOK := SendARPProbe(ip, srcIP)

				if icmpRes.Reached || arpOK {
					method := "ICMP"
					if icmpRes.Reached && arpOK {
						method = "ICMP + ARP"
					} else if arpOK {
						method = "ARP"
					}
					host := LANHost{
						IP:     ip.String(),
						MAC:    mac,
						Vendor: LookupOUIVendor(mac),
						RTTMs:  float64(icmpRes.RTT.Microseconds()) / 1000.0,
						Method: method,
					}
					rCtx, rCancel := context.WithTimeout(ctx, 500*time.Millisecond)
					if names, nErr := MakeResolver(bind).LookupAddr(rCtx, ip.String()); nErr == nil && len(names) > 0 {
						host.Hostname = strings.TrimSuffix(names[0], ".")
					}
					rCancel()

					mu.Lock()
					found = append(found, host)
					sort.Slice(found, func(i, j int) bool {
						return ipv4Order(found[i].IP) < ipv4Order(found[j].IP)
					})
					scanned++
					snap := append([]LANHost(nil), found...)
					sc := scanned
					mu.Unlock()
					if onProgress != nil {
						onProgress(snap, sc, total)
					}
				} else {
					mu.Lock()
					scanned++
					sc := scanned
					snap := append([]LANHost(nil), found...)
					mu.Unlock()
					if onProgress != nil && (sc%8 == 0 || sc == total) {
						onProgress(snap, sc, total)
					}
				}
			}
		}()
	}
	wg.Wait()

	return found, nil
}

func ipv4Order(s string) uint32 {
	ip := net.ParseIP(s).To4()
	if ip == nil {
		return 0
	}
	return binary.BigEndian.Uint32(ip)
}

// SendWakeOnLAN transmits a 102-byte Magic Packet to wake a sleeping device by MAC address.
func SendWakeOnLAN(macStr, broadcastIP string, bind SourceBinding) error {
	hw, err := net.ParseMAC(strings.TrimSpace(macStr))
	if err != nil || len(hw) != 6 {
		return fmt.Errorf(i18n.T("некорректный MAC-адрес (%q), ожидается формат AA:BB:CC:DD:EE:FF", "invalid MAC address (%q), expected AA:BB:CC:DD:EE:FF"), macStr)
	}
	bcast := strings.TrimSpace(broadcastIP)
	if bcast == "" {
		bcast = "255.255.255.255"
	}

	packet := make([]byte, 102)
	for i := 0; i < 6; i++ {
		packet[i] = 0xFF
	}
	for i := 0; i < 16; i++ {
		copy(packet[6+i*6:], hw)
	}

	dialer := MakeUDPDialer(bind, 3*time.Second)
	conn, err := dialer.Dial("udp4", net.JoinHostPort(bcast, "9"))
	if err != nil {
		return fmt.Errorf(i18n.T("ошибка отправки Magic Packet: %w", "failed to send Magic Packet: %w"), err)
	}
	defer conn.Close()
	_, err = conn.Write(packet)
	return err
}

// CalculateSubnet computes detailed IPv4 CIDR subnet boundaries and host counts.
func CalculateSubnet(input string) SubnetInfo {
	input = strings.TrimSpace(input)
	res := SubnetInfo{Input: input}
	if input == "" {
		res.Error = i18n.T("введите IP/префикс (например: 192.168.1.42/24)", "enter IP/prefix (e.g. 192.168.1.42/24)")
		return res
	}
	if !strings.Contains(input, "/") {
		input += "/24"
	}
	ip, ipNet, err := net.ParseCIDR(input)
	if err != nil {
		res.Error = i18n.Tf("некорректный формат CIDR: %v", "invalid CIDR format: %v", err)
		return res
	}
	ip4 := ip.To4()
	if ip4 == nil {
		res.Error = i18n.T("поддерживается расчёт IPv4 подсетей", "only IPv4 subnet calculation is supported")
		return res
	}
	ones, _ := ipNet.Mask.Size()
	netUint := binary.BigEndian.Uint32(ipNet.IP.To4())
	maskUint := binary.BigEndian.Uint32(ipNet.Mask)
	wildUint := ^maskUint
	bcastUint := netUint | wildUint

	u32ToIP := func(v uint32) string {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], v)
		return net.IP(b[:]).String()
	}

	total := uint64(1) << uint64(32-ones)
	usable := uint64(0)
	firstU := netUint + 1
	lastU := bcastUint - 1
	if ones == 32 {
		usable = 1
		firstU, lastU = netUint, netUint
	} else if ones == 31 {
		usable = 2
		firstU, lastU = netUint, bcastUint
	} else if total > 2 {
		usable = total - 2
	}

	scope := i18n.T("Публичный (Global)", "Public (Global)")
	if ip4.IsPrivate() {
		scope = i18n.T("Частный (RFC 1918 LAN)", "Private (RFC 1918 LAN)")
	} else if ip4.IsLoopback() {
		scope = "Loopback"
	} else if ip4.IsLinkLocalUnicast() {
		scope = "Link-Local (APIPA)"
	}

	res.NetworkAddress = fmt.Sprintf("%s/%d", u32ToIP(netUint), ones)
	res.BroadcastAddr = u32ToIP(bcastUint)
	res.Netmask = u32ToIP(maskUint)
	res.WildcardMask = u32ToIP(wildUint)
	res.PrefixLen = ones
	res.FirstUsable = u32ToIP(firstU)
	res.LastUsable = u32ToIP(lastU)
	res.TotalHosts = total
	res.UsableHosts = usable
	res.Scope = scope
	res.BinaryMask = fmt.Sprintf("%08b.%08b.%08b.%08b", ipNet.Mask[0], ipNet.Mask[1], ipNet.Mask[2], ipNet.Mask[3])
	return res
}
