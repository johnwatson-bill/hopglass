//go:build darwin

package netcore

import (
	"errors"
	"fmt"
	"net"
	"os"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
	"hopglass/internal/i18n"
)

const darwinIPDontFrag = 28 // IP_DONTFRAG on macOS (XNU netinet/in.h)

var darwinICMPSeq atomic.Uint32

// SendICMPEcho sends an IPv4 ICMP Echo Request on macOS using unprivileged SOCK_DGRAM ICMP
// (with automatic SOCK_RAW fallback when running as root), supporting TTL and DF (IP_DONTFRAG).
func SendICMPEcho(srcIP, dstIP net.IP, ttl uint8, payloadSize int, dontFragment bool, timeout time.Duration) ICMPResult {
	dstV4 := dstIP.To4()
	if dstV4 == nil {
		return ICMPResult{Err: fmt.Errorf("invalid IPv4 destination: %v", dstIP)}
	}
	if payloadSize < 0 {
		payloadSize = 0
	}
	if payloadSize > 65000 {
		payloadSize = 65000
	}
	if ttl == 0 {
		ttl = 64
	}
	if timeout < 100*time.Millisecond {
		timeout = 100 * time.Millisecond
	}

	// Prefer unprivileged SOCK_DGRAM ICMP on macOS (works without sudo); fall back to SOCK_RAW if needed.
	isDgram := true
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, unix.IPPROTO_ICMP)
	if err != nil {
		isDgram = false
		fd, err = unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_ICMP)
		if err != nil {
			return ICMPResult{Err: fmt.Errorf(i18n.T("не удалось открыть ICMP сокет: %w", "failed to open ICMP socket: %w"), err)}
		}
	}
	defer unix.Close(fd)

	if srcV4 := srcIP.To4(); srcV4 != nil {
		var lsa unix.SockaddrInet4
		copy(lsa.Addr[:], srcV4)
		_ = unix.Bind(fd, &lsa)
	}
	_ = unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_TTL, int(ttl))
	if dontFragment {
		_ = unix.SetsockoptInt(fd, unix.IPPROTO_IP, darwinIPDontFrag, 1)
	}

	payload := make([]byte, payloadSize)
	for i := range payload {
		payload[i] = byte('a' + (i % 26))
	}
	id := uint16(os.Getpid() & 0xFFFF)
	seq := uint16(darwinICMPSeq.Add(1) & 0xFFFF)
	pkt := buildICMPEchoRequest(id, seq, payload)

	var dsa unix.SockaddrInet4
	copy(dsa.Addr[:], dstV4)

	start := time.Now()
	if err := unix.Sendto(fd, pkt, 0, &dsa); err != nil {
		elapsed := time.Since(start)
		if errors.Is(err, unix.EMSGSIZE) {
			return ICMPResult{PacketTooBig: true, RTT: elapsed}
		}
		return ICMPResult{TimedOut: true, RTT: elapsed, Err: err}
	}

	deadline := start.Add(timeout)
	buf := make([]byte, 4096)
	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			return ICMPResult{TimedOut: true, RTT: time.Since(start)}
		}
		tv := unix.NsecToTimeval(rem.Nanoseconds())
		if tv.Sec == 0 && tv.Usec < 10000 {
			tv.Usec = 10000
		}
		_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)

		n, from, rErr := unix.Recvfrom(fd, buf, 0)
		elapsed := time.Since(start)
		if rErr != nil {
			if errors.Is(rErr, unix.EINTR) {
				continue
			}
			if errors.Is(rErr, unix.EAGAIN) || errors.Is(rErr, unix.EWOULDBLOCK) {
				return ICMPResult{TimedOut: true, RTT: elapsed}
			}
			return ICMPResult{TimedOut: true, RTT: elapsed, Err: rErr}
		}

		var fromIP net.IP
		if sa4, ok := from.(*unix.SockaddrInet4); ok {
			fromIP = net.IPv4(sa4.Addr[0], sa4.Addr[1], sa4.Addr[2], sa4.Addr[3])
		}
		if matched, res := parseICMPv4Reply(buf[:n], fromIP, id, seq, dstV4, isDgram); matched {
			res.RTT = elapsed
			return res
		}
	}
}
