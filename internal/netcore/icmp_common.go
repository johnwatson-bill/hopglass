package netcore

import (
	"encoding/binary"
	"net"
	"time"
)

// ICMPResult captures the outcome of a single ICMP Echo probe.
type ICMPResult struct {
	Status       uint32
	ReplyIP      net.IP
	RTT          time.Duration
	Reached      bool
	TTLExpired   bool
	PacketTooBig bool
	TimedOut     bool
	Err          error
}

// buildICMPEchoRequest constructs an IPv4 ICMP Echo Request packet (type 8, code 0) with valid RFC 1071 checksum.
func buildICMPEchoRequest(id, seq uint16, payload []byte) []byte {
	pkt := make([]byte, 8+len(payload))
	pkt[0] = 8 // Echo Request
	pkt[1] = 0
	binary.BigEndian.PutUint16(pkt[4:6], id)
	binary.BigEndian.PutUint16(pkt[6:8], seq)
	copy(pkt[8:], payload)
	cs := icmpChecksum(pkt)
	binary.BigEndian.PutUint16(pkt[2:4], cs)
	return pkt
}

func icmpChecksum(b []byte) uint16 {
	var sum uint32
	n := len(b)
	for i := 0; i+1 < n; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if n%2 == 1 {
		sum += uint32(b[n-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

// parseICMPv4Reply inspects a received ICMP packet (with or without outer IPv4 header)
// and matches it against an outgoing Echo Request (id, seq, dstV4).
// Returns (matched, ICMPResult).
func parseICMPv4Reply(pkt []byte, fromIP net.IP, id, seq uint16, dstV4 net.IP, isDgram bool) (bool, ICMPResult) {
	icmp := pkt
	replyIP := fromIP
	// Strip outer IPv4 header when present (raw sockets and some BSD dgram sockets prepend IPv4 header)
	if len(pkt) >= 20 && pkt[0]>>4 == 4 {
		ihl := int(pkt[0]&0x0F) * 4
		if ihl >= 20 && len(pkt) >= ihl+8 && pkt[9] == 1 {
			if replyIP == nil {
				replyIP = net.IPv4(pkt[12], pkt[13], pkt[14], pkt[15])
			}
			icmp = pkt[ihl:]
		}
	}
	if len(icmp) < 8 {
		return false, ICMPResult{}
	}

	typ := icmp[0]
	code := icmp[1]

	switch typ {
	case 0: // Echo Reply
		rID := binary.BigEndian.Uint16(icmp[4:6])
		rSeq := binary.BigEndian.Uint16(icmp[6:8])
		// On macOS SOCK_DGRAM ICMP sockets, the kernel overwrites ICMP id with the local port,
		// so match by sequence number and sender IP on dgram sockets.
		if (!isDgram && rID != id) || rSeq != seq {
			return false, ICMPResult{}
		}
		if dstV4 != nil && replyIP != nil && !replyIP.Equal(dstV4) {
			return false, ICMPResult{}
		}
		return true, ICMPResult{
			ReplyIP: replyIP,
			Reached: true,
		}

	case 11: // Time Exceeded (TTL expired in transit)
		if !matchEmbeddedEcho(icmp[8:], id, seq, dstV4, isDgram) {
			return false, ICMPResult{}
		}
		return true, ICMPResult{
			Status:     11,
			ReplyIP:    replyIP,
			TTLExpired: true,
		}

	case 3: // Destination Unreachable
		if !matchEmbeddedEcho(icmp[8:], id, seq, dstV4, isDgram) {
			return false, ICMPResult{}
		}
		if code == 4 { // Fragmentation Needed and DF set (Path MTU)
			return true, ICMPResult{
				Status:       3,
				ReplyIP:      replyIP,
				PacketTooBig: true,
			}
		}
		return true, ICMPResult{
			Status:     3,
			ReplyIP:    replyIP,
			TTLExpired: true,
		}
	}
	return false, ICMPResult{}
}

func matchEmbeddedEcho(inner []byte, id, seq uint16, dstV4 net.IP, isDgram bool) bool {
	if len(inner) < 28 || inner[0]>>4 != 4 {
		return false
	}
	ihl := int(inner[0]&0x0F) * 4
	if ihl < 20 || len(inner) < ihl+8 || inner[9] != 1 {
		return false
	}
	if dstV4 != nil && !net.IP(inner[16:20]).Equal(dstV4) {
		return false
	}
	origICMP := inner[ihl:]
	if origICMP[0] != 8 {
		return false
	}
	origID := binary.BigEndian.Uint16(origICMP[4:6])
	origSeq := binary.BigEndian.Uint16(origICMP[6:8])
	if !isDgram && origID != id {
		return false
	}
	return origSeq == seq
}
