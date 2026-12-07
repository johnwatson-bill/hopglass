package netcore

import (
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// normalizeMacOSMAC pads single-digit hex octets produced by BSD arp (e.g. "0:c:29:a:1:ff" -> "00:0C:29:0A:01:FF").
// Returns "" for incomplete, broadcast, zero, or malformed addresses.
func normalizeMacOSMAC(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.Contains(raw, "incomplete") {
		return ""
	}
	parts := strings.Split(raw, ":")
	if len(parts) != 6 {
		return ""
	}
	var out [6]byte
	for i, p := range parts {
		if len(p) == 0 || len(p) > 2 {
			return ""
		}
		v, err := strconv.ParseUint(p, 16, 8)
		if err != nil {
			return ""
		}
		out[i] = byte(v)
	}
	mac := fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X", out[0], out[1], out[2], out[3], out[4], out[5])
	if mac == "00:00:00:00:00:00" || mac == "FF:FF:FF:FF:FF:FF" {
		return ""
	}
	return mac
}

// parseMacOSARPOutput parses output of `/usr/sbin/arp -an` or `/usr/sbin/arp -n <ip>`.
// Example line: `? (192.168.1.1) at 0:c:29:a:1:ff on en0 ifscope [ethernet]`
func parseMacOSARPOutput(raw string) []ARPEntry {
	var out []ARPEntry
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		lp := strings.IndexByte(line, '(')
		rp := strings.IndexByte(line, ')')
		if lp < 0 || rp <= lp+1 {
			continue
		}
		ipStr := strings.TrimSpace(line[lp+1 : rp])
		if ip := net.ParseIP(ipStr); ip == nil || ip.To4() == nil {
			continue
		}
		rest := strings.Fields(line[rp+1:])
		var macRaw, iface string
		typ := "Dynamic"
		for i := 0; i < len(rest); i++ {
			switch rest[i] {
			case "at":
				if i+1 < len(rest) {
					macRaw = rest[i+1]
					i++
				}
			case "on":
				if i+1 < len(rest) {
					iface = rest[i+1]
					i++
				}
			case "permanent":
				typ = "Static"
			}
		}
		mac := normalizeMacOSMAC(macRaw)
		if mac == "" {
			continue
		}
		out = append(out, ARPEntry{
			IP:        ipStr,
			MAC:       mac,
			Vendor:    LookupOUIVendor(mac),
			Type:      typ,
			Interface: iface,
		})
	}
	return out
}

// parseMacOSHardwarePorts parses `networksetup -listallhardwareports` into device -> friendly service name (e.g. "en0" -> "Wi-Fi").
func parseMacOSHardwarePorts(raw string) map[string]string {
	res := make(map[string]string)
	var curPort string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Hardware Port:") {
			curPort = strings.TrimSpace(strings.TrimPrefix(line, "Hardware Port:"))
		} else if strings.HasPrefix(line, "Device:") {
			dev := strings.TrimSpace(strings.TrimPrefix(line, "Device:"))
			if dev != "" && curPort != "" {
				res[dev] = curPort
			}
			curPort = ""
		}
	}
	return res
}

// parseMacOSScutilDNS parses `scutil --dns` output into global IPv4 DNS servers and per-interface DNS servers.
func parseMacOSScutilDNS(raw string) (globalDNS []string, byIface map[string][]string) {
	byIface = make(map[string][]string)
	seenGlobal := make(map[string]bool)

	var curServers []string
	var curIface string
	flush := func() {
		defer func() {
			curServers = nil
			curIface = ""
		}()
		if len(curServers) == 0 {
			return
		}
		if curIface != "" {
			seenIf := make(map[string]bool)
			for _, existing := range byIface[curIface] {
				seenIf[existing] = true
			}
			for _, s := range curServers {
				if !seenIf[s] {
					seenIf[s] = true
					byIface[curIface] = append(byIface[curIface], s)
				}
			}
		}
		for _, s := range curServers {
			if !seenGlobal[s] {
				seenGlobal[s] = true
				globalDNS = append(globalDNS, s)
			}
		}
	}

	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "resolver #") {
			flush()
			continue
		}
		if strings.HasPrefix(trimmed, "nameserver[") {
			if idx := strings.IndexByte(trimmed, ':'); idx >= 0 {
				ipStr := strings.TrimSpace(trimmed[idx+1:])
				if ip := net.ParseIP(ipStr); ip != nil && ip.To4() != nil {
					curServers = append(curServers, ip.String())
				}
			}
		} else if strings.HasPrefix(trimmed, "if_index") {
			// Example: `if_index : 6 (en0)`
			lp := strings.IndexByte(trimmed, '(')
			rp := strings.IndexByte(trimmed, ')')
			if lp >= 0 && rp > lp+1 {
				curIface = strings.TrimSpace(trimmed[lp+1 : rp])
			}
		}
	}
	flush()
	return globalDNS, byIface
}

// normalizeMacOSRouteDest converts BSD netstat shorthand destinations ("default", "192.168.1", "10/8") to CIDR.
func normalizeMacOSRouteDest(dst, family string) string {
	dst = strings.TrimSpace(dst)
	if dst == "default" {
		if family == "IPv6" {
			return "::/0"
		}
		return "0.0.0.0/0"
	}
	if family == "IPv6" {
		if strings.Contains(dst, "/") {
			return dst
		}
		return dst + "/128"
	}
	// IPv4 shorthand like "192.168.1" or "10/8" or "192.168.1/24"
	if strings.Contains(dst, "/") {
		parts := strings.SplitN(dst, "/", 2)
		ipPart := expandBSDIPv4Shorthand(parts[0])
		return ipPart + "/" + parts[1]
	}
	if ip := net.ParseIP(dst); ip != nil && ip.To4() != nil {
		return ip.String() + "/32"
	}
	octets := strings.Split(dst, ".")
	if len(octets) >= 1 && len(octets) <= 3 {
		return expandBSDIPv4Shorthand(dst) + fmt.Sprintf("/%d", len(octets)*8)
	}
	return dst
}

func expandBSDIPv4Shorthand(s string) string {
	parts := strings.Split(s, ".")
	for len(parts) < 4 {
		parts = append(parts, "0")
	}
	if len(parts) > 4 {
		parts = parts[:4]
	}
	return strings.Join(parts, ".")
}

// parseMacOSNetstatRoutes parses `netstat -rn -f inet` (family="IPv4") or `-f inet6` (family="IPv6").
func parseMacOSNetstatRoutes(raw, family string, ifIdx map[string]uint32) []RouteEntry {
	var out []RouteEntry
	inTable := false
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "Destination") {
			inTable = true
			continue
		}
		if !inTable {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 4 {
			continue
		}
		dst := normalizeMacOSRouteDest(fields[0], family)
		gwRaw := fields[1]
		flags := fields[2]
		netif := fields[3]

		gw := gwRaw
		if strings.HasPrefix(gwRaw, "link#") || strings.Contains(gwRaw, ":") && family == "IPv4" {
			gw = "On-link"
		}
		proto := "Local"
		if strings.Contains(flags, "G") {
			proto = "Gateway"
		}
		if strings.Contains(flags, "S") {
			proto = "Static"
		}
		var metric uint32 = 10
		if strings.HasSuffix(dst, "/0") {
			metric = 1
		}
		out = append(out, RouteEntry{
			Family:      family,
			Destination: dst,
			Gateway:     gw,
			Interface:   netif,
			IfIndex:     ifIdx[netif],
			Metric:      metric,
			Protocol:    proto,
		})
	}
	return out
}

// parseMacOSNetstatTraffic parses `netstat -ibn` output into per-interface 64-bit byte & packet counters.
// Only `<Link#N>` rows are used so each interface is counted exactly once without duplicating IPv4/IPv6 aliases.
func parseMacOSNetstatTraffic(raw string, ifIdx map[string]uint32, hwPort map[string]string, isUp map[string]bool) []AdapterTrafficStats {
	var out []AdapterTrafficStats
	seen := make(map[string]bool)
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		name := strings.TrimSuffix(fields[0], "*")
		if name == "Name" || name == "lo0" || seen[name] {
			continue
		}
		// Match link-level row: Name Mtu Network Address Ipkts Ierrs Ibytes Opkts Oerrs Obytes [Coll]
		if !strings.HasPrefix(fields[2], "<Link#") {
			continue
		}
		// Some virtual interfaces have no MAC address column, shifting numeric columns left by 1
		numStart := 4
		if len(fields) >= 10 {
			if _, err := strconv.ParseUint(fields[3], 10, 64); err == nil {
				numStart = 3
			}
		}
		if len(fields) < numStart+6 {
			continue
		}
		ipkts, err1 := strconv.ParseUint(fields[numStart], 10, 64)
		ierrs, err2 := strconv.ParseUint(fields[numStart+1], 10, 64)
		ibytes, err3 := strconv.ParseUint(fields[numStart+2], 10, 64)
		opkts, err4 := strconv.ParseUint(fields[numStart+3], 10, 64)
		oerrs, err5 := strconv.ParseUint(fields[numStart+4], 10, 64)
		obytes, err6 := strconv.ParseUint(fields[numStart+5], 10, 64)
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil || err5 != nil || err6 != nil {
			continue
		}
		seen[name] = true

		alias := name
		desc := name
		if hp := hwPort[name]; hp != "" {
			alias = fmt.Sprintf("%s (%s)", hp, name)
			desc = hp
		}
		up := isUp[name]
		if !up && (ibytes > 0 || obytes > 0) {
			up = true
		}
		out = append(out, AdapterTrafficStats{
			IfIndex:     ifIdx[name],
			Alias:       alias,
			Description: desc,
			IsUp:        up,
			InOctets:    ibytes,
			OutOctets:   obytes,
			InPackets:   ipkts,
			OutPackets:  opkts,
			Errors:      ierrs + oerrs,
		})
	}
	return out
}

// parseMacOSLsofConnections parses `lsof -nP -iTCP -iUDP` output into ConnectionEntry rows.
func parseMacOSLsofConnections(raw string) []ConnectionEntry {
	var out []ConnectionEntry
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "COMMAND") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 9 {
			continue
		}
		procName := fields[0]
		pid64, err := strconv.ParseUint(fields[1], 10, 32)
		if err != nil {
			continue
		}
		proto := strings.ToUpper(fields[7])
		if proto != "TCP" && proto != "UDP" {
			continue
		}
		addrField := fields[8]
		state := "OPEN"
		if proto == "TCP" {
			state = "UNKNOWN"
		}
		if len(fields) >= 10 {
			st := strings.Trim(fields[9], "()")
			if st != "" {
				state = strings.ToUpper(st)
			}
		}
		localAddr := addrField
		remoteAddr := "*:*"
		if idx := strings.Index(addrField, "->"); idx >= 0 {
			localAddr = addrField[:idx]
			remoteAddr = addrField[idx+2:]
		}
		out = append(out, ConnectionEntry{
			Proto:       proto,
			LocalAddr:   localAddr,
			RemoteAddr:  remoteAddr,
			State:       state,
			PID:         uint32(pid64),
			ProcessName: procName,
		})
	}
	sortConnections(out)
	return out
}

// formatBSDNetstatAddr converts BSD `netstat -anv` dot-port format ("192.168.1.42.443", "*.22") to "host:port".
func formatBSDNetstatAddr(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "*.*" || raw == "" {
		return "*:*"
	}
	lastDot := strings.LastIndexByte(raw, '.')
	if lastDot <= 0 || lastDot >= len(raw)-1 {
		return raw
	}
	return raw[:lastDot] + ":" + raw[lastDot+1:]
}

// parseMacOSNetstatConnections parses fallback output of `/usr/sbin/netstat -anv` when `lsof` is unavailable.
func parseMacOSNetstatConnections(raw string) []ConnectionEntry {
	var out []ConnectionEntry
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 9 {
			continue
		}
		p := strings.ToLower(fields[0])
		var proto string
		switch {
		case strings.HasPrefix(p, "tcp"):
			proto = "TCP"
		case strings.HasPrefix(p, "udp"):
			proto = "UDP"
		default:
			continue
		}
		localAddr := formatBSDNetstatAddr(fields[3])
		remoteAddr := formatBSDNetstatAddr(fields[4])
		state := "OPEN"
		procIdx := 7
		if proto == "TCP" {
			state = strings.ToUpper(fields[5])
			procIdx = 8
		}
		var pid uint32
		procName := "—"
		if len(fields) > procIdx {
			// netstat -anv shows "procname:pid" (macOS 12+) or numeric pid
			tok := fields[procIdx]
			if colon := strings.LastIndexByte(tok, ':'); colon > 0 {
				procName = tok[:colon]
				if p64, err := strconv.ParseUint(tok[colon+1:], 10, 32); err == nil {
					pid = uint32(p64)
				}
			} else if p64, err := strconv.ParseUint(tok, 10, 32); err == nil {
				pid = uint32(p64)
			}
		}
		out = append(out, ConnectionEntry{
			Proto:       proto,
			LocalAddr:   localAddr,
			RemoteAddr:  remoteAddr,
			State:       state,
			PID:         pid,
			ProcessName: procName,
		})
	}
	sortConnections(out)
	return out
}

// parseMacOSSysctlTCP maps macOS sysctl TCP key/value pairs into the unified TCPStackState struct.
func parseMacOSSysctlTCP(vals map[string]string) TCPStackState {
	st := TCPStackState{
		AutoTuning:         "normal",
		CongestionProvider: "cubic",
		ECN:                "disabled",
		Heuristics:         "disabled",
		Timestamps:         "enabled",
		RSS:                "enabled",
		RSC:                "enabled",
		CapturedAt:         time.Now(),
	}
	if v, ok := vals["net.inet.tcp.doautorcvbuf"]; ok {
		if strings.TrimSpace(v) == "0" {
			st.AutoTuning = "disabled"
		} else {
			st.AutoTuning = "normal"
		}
	}
	if maxRcv, ok1 := vals["net.inet.tcp.autorcvbufmax"]; ok1 {
		if n, err := strconv.ParseInt(strings.TrimSpace(maxRcv), 10, 64); err == nil && n > 0 && n <= 262144 {
			st.AutoTuning = "restricted"
		}
	}
	if maxSnd, ok2 := vals["net.inet.tcp.autosndbufmax"]; ok2 {
		if n, err := strconv.ParseInt(strings.TrimSpace(maxSnd), 10, 64); err == nil && n > 0 && n <= 262144 && st.AutoTuning == "normal" {
			st.AutoTuning = "restricted"
		}
	}
	if v, ok := vals["net.inet.tcp.ecn_initiate_out"]; ok {
		switch strings.TrimSpace(v) {
		case "0":
			st.ECN = "disabled"
		case "1":
			st.ECN = "enabled"
		default:
			st.ECN = "default"
		}
	}
	if v, ok := vals["net.inet.tcp.delayed_ack"]; ok {
		if strings.TrimSpace(v) == "0" {
			st.Heuristics = "disabled"
		} else {
			st.Heuristics = "enabled"
		}
	}
	if v, ok := vals["net.inet.tcp.rfc1323"]; ok {
		if strings.TrimSpace(v) == "0" {
			st.Timestamps = "disabled"
		} else {
			st.Timestamps = "enabled"
		}
	}
	if v, ok := vals["net.inet.tcp.tso"]; ok {
		if strings.TrimSpace(v) == "0" {
			st.RSS = "disabled"
		} else {
			st.RSS = "enabled"
		}
	}
	if v, ok := vals["net.inet.tcp.lro"]; ok {
		if strings.TrimSpace(v) == "0" {
			st.RSC = "disabled"
		} else {
			st.RSC = "enabled"
		}
	}
	return st
}

// parseMacOSPreferredWifiNetworks parses `networksetup -listpreferredwirelessnetworks en0`.
func parseMacOSPreferredWifiNetworks(raw string) []string {
	var out []string
	lines := strings.Split(raw, "\n")
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if i == 0 && strings.HasPrefix(strings.ToLower(trimmed), "preferred networks on") {
			continue
		}
		out = append(out, trimmed)
	}
	return out
}

func darwinBandName(code int) string {
	switch code {
	case 1:
		return "2.4 GHz"
	case 2:
		return "5 GHz"
	case 3:
		return "6 GHz"
	default:
		return "Unknown"
	}
}

func darwinPHYModeName(code int) string {
	switch code {
	case 1:
		return "802.11a"
	case 2:
		return "802.11b"
	case 3:
		return "802.11g"
	case 4:
		return "Wi-Fi 4 (n)"
	case 5:
		return "Wi-Fi 5 (ac)"
	case 6:
		return "Wi-Fi 6 (ax)"
	case 7:
		return "Wi-Fi 7 (be)"
	default:
		return "802.11"
	}
}

func darwinSecurityName(code int) string {
	switch code {
	case 0:
		return "Open"
	case 1:
		return "WEP"
	case 2, 3:
		return "WPA"
	case 4, 5:
		return "WPA2"
	case 6, 7:
		return "WPA2/WPA3"
	case 11, 12:
		return "WPA3"
	case 8, 9, 10, 13:
		return "Enterprise"
	default:
		return "WPA2/WPA3"
	}
}

// buildDarwinWifiAP converts raw CoreWLAN fields + Information Elements bytes into a fully classified WifiAP.
func buildDarwinWifiAP(
	ssid, bssid string,
	bandCode, channel, widthMHz, rssi, phyCode, secCode int,
	ieBytes []byte,
	connected bool, curSSID, curBSSID string,
	idx int,
) WifiAP {
	ssid = strings.TrimSpace(ssid)
	if ssid == "" {
		ssid = HiddenSSIDLabel()
	}
	bssid = strings.ToUpper(strings.TrimSpace(bssid))
	band := darwinBandName(bandCode)
	freqMHz := channelBandToFreqMHz(band, channel)
	if widthMHz <= 0 {
		widthMHz = 20
	}
	vendor := LookupMACVendor(bssid)

	ap := WifiAP{
		SSID:            ssid,
		BSSID:           bssid,
		Band:            band,
		Channel:         channel,
		FrequencyMHz:    freqMHz,
		ChannelWidthMHz: widthMHz,
		RSSI:            rssi,
		SignalPct:       rssiToQuality(rssi),
		PhyType:         darwinPHYModeName(phyCode),
		Security:        darwinSecurityName(secCode),
		Vendor:          vendor,
		IsCurrent:       connected && ((bssid != "" && bssid == curBSSID) || (bssid == "" && !isHiddenSSIDLabel(ssid) && ssid == curSSID)),
	}

	if len(ieBytes) > 0 {
		var capInfo uint16
		if ap.Security != "Open" {
			capInfo = capPrivacyBit
		}
		ie := ParseWifiIEs(capInfo, ieBytes)
		if ie.ChannelWidthMHz > ap.ChannelWidthMHz {
			ap.ChannelWidthMHz = ie.ChannelWidthMHz
		}
		if ie.Security != "" {
			ap.Security = ie.Security
		}
		ap.WPSEnabled = ie.WPSEnabled
		ap.DeviceModel = ie.DeviceModel
		ap.HasQBSS = ie.HasQBSS
		ap.StationCount = ie.StationCount
		ap.ChannelUtilPct = ie.ChannelUtilPct
		ap.IsDroneRemoteID = ie.IsDroneRemoteID
		ap.DroneID = ie.DroneID
	}
	if ap.BSSID == "" {
		// Synthetic per-scan identifier when macOS Sonoma/Sequoia redacts BSSID without Location permission
		ap.BSSID = fmt.Sprintf("CH%d-%d", channel, idx+1)
	}
	ap.DeviceClass = ClassifyWifiDevice(ap, ap.Vendor)
	return ap
}

// buildDarwinRawBLEAdv maps CoreBluetooth advertisement fields into our cross-platform RawBLEAdv struct.
func buildDarwinRawBLEAdv(
	addr uint64,
	rssi int,
	hasTx bool,
	txPower int,
	localName string,
	mfrRaw []byte,
	svc16 []uint16,
	now time.Time,
) RawBLEAdv {
	raw := RawBLEAdv{
		Address:         addr,
		HasAddressType:  true,
		AddressIsRandom: true, // macOS CoreBluetooth exposes per-app UUIDs rather than hardware MACs
		RSSI:            rssi,
		LocalName:       localName,
		ReceivedAt:      now,
	}
	if hasTx {
		raw.DataSections = append(raw.DataSections, BLEDataSection{
			DataType: 0x0A,
			Data:     []byte{byte(int8(txPower))},
		})
	}
	if len(mfrRaw) >= 2 {
		compID := binary.LittleEndian.Uint16(mfrRaw[0:2])
		var payload []byte
		if len(mfrRaw) > 2 {
			payload = append([]byte(nil), mfrRaw[2:]...)
		}
		raw.ManufacturerData = append(raw.ManufacturerData, BLEManufacturerData{
			CompanyID: compID,
			Data:      payload,
		})
	}
	if len(svc16) > 0 {
		raw.ServiceUUIDs = make([]string, 0, len(svc16))
		for _, u := range svc16 {
			raw.ServiceUUIDs = append(raw.ServiceUUIDs, fmt.Sprintf("%04X", u))
		}
	}
	return raw
}
