//go:build windows

package netcore

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type icmpTimeExceededListener struct {
	sock   windows.Handle
	mu     sync.Mutex
	waiter map[tcpProbeKey]chan icmpTimeExceededEvent
	closed bool
}

const (
	sioRcvAll       = 0x98000001
	wsaEConnRefused = 10061
)

var (
	modWs2_32       = windows.NewLazySystemDLL("ws2_32.dll")
	procIoctlsocket = modWs2_32.NewProc("ioctlsocket")
	procWSAPoll     = modWs2_32.NewProc("WSAPoll")
)

type wsaPollFD struct {
	FD      windows.Handle
	Events  int16
	Revents int16
}

const (
	pollOut = 0x0010
	pollErr = 0x0001
	pollHup = 0x0002
)

func startICMPTimeExceededListener(ctx context.Context, localIP net.IP) (*icmpTimeExceededListener, error) {
	if localIP == nil || localIP.To4() == nil {
		return nil, fmt.Errorf("no local IPv4 for raw ICMP listener")
	}
	sock, err := windows.Socket(windows.AF_INET, windows.SOCK_RAW, ipprotoICMP)
	if err != nil {
		return nil, err
	}

	var sa windows.SockaddrInet4
	copy(sa.Addr[:], localIP.To4())
	if err := windows.Bind(sock, &sa); err != nil {
		windows.Closesocket(sock)
		return nil, err
	}

	// Enable SIO_RCVALL (promiscuous raw receive on this interface) so Windows delivers ICMP Time Exceeded for TCP SYNs.
	var inBuf uint32 = 1
	var bytesRet uint32
	_ = windows.WSAIoctl(
		sock,
		sioRcvAll,
		(*byte)(unsafe.Pointer(&inBuf)),
		4,
		nil,
		0,
		&bytesRet,
		nil,
		0,
	)

	// Set 300ms receive timeout so loop can check ctx.Done cleanly
	_ = windows.SetsockoptInt(sock, windows.SOL_SOCKET, windows.SO_RCVTIMEO, 300)

	l := &icmpTimeExceededListener{
		sock:   sock,
		waiter: make(map[tcpProbeKey]chan icmpTimeExceededEvent),
	}

	go l.readLoop(ctx)
	return l, nil
}

func (l *icmpTimeExceededListener) Close() {
	l.mu.Lock()
	if !l.closed {
		l.closed = true
		_ = windows.Closesocket(l.sock)
	}
	l.mu.Unlock()
}

func (l *icmpTimeExceededListener) register(key tcpProbeKey) chan icmpTimeExceededEvent {
	ch := make(chan icmpTimeExceededEvent, 1)
	l.mu.Lock()
	l.waiter[key] = ch
	l.mu.Unlock()
	return ch
}

func (l *icmpTimeExceededListener) unregister(key tcpProbeKey) {
	l.mu.Lock()
	delete(l.waiter, key)
	l.mu.Unlock()
}

func (l *icmpTimeExceededListener) readLoop(ctx context.Context) {
	buf := make([]byte, 2048)
	var wsaBuf windows.WSABuf
	wsaBuf.Buf = &buf[0]
	wsaBuf.Len = uint32(len(buf))

	for ctx.Err() == nil {
		var recvBytes uint32
		var flags uint32
		err := windows.WSARecv(l.sock, &wsaBuf, 1, &recvBytes, &flags, nil, nil)
		if err != nil {
			l.mu.Lock()
			closed := l.closed
			l.mu.Unlock()
			if closed {
				return
			}
			continue
		}
		routerIP, key, ok := parseICMPTimeExceededTCPKey(buf[:recvBytes])
		if !ok {
			continue
		}
		now := time.Now()
		l.mu.Lock()
		if ch, exists := l.waiter[key]; exists {
			select {
			case ch <- icmpTimeExceededEvent{routerIP: routerIP, at: now}:
			default:
			}
		}
		l.mu.Unlock()
	}
}

func probeTCPSYN(ctx context.Context, bind SourceBinding, dstIP net.IP, dstPort int, ttl int, timeout time.Duration, sniffer *icmpTimeExceededListener) (string, float64, bool, bool) {
	dstV4 := dstIP.To4()
	if dstV4 == nil {
		return "", 0, false, false
	}

	sock, err := windows.Socket(windows.AF_INET, windows.SOCK_STREAM, ipprotoTCP)
	if err != nil {
		return "", 0, false, false
	}
	defer windows.Closesocket(sock)

	if bind.IfIndex > 0 {
		_ = windows.SetsockoptInt(sock, windows.IPPROTO_IP, ipOptUnicastIF, int(htonl(bind.IfIndex)))
	}
	var localSA windows.SockaddrInet4
	if src := bind.LocalIPv4(); src != nil {
		copy(localSA.Addr[:], src)
	}
	if err := windows.Bind(sock, &localSA); err != nil {
		return "", 0, false, false
	}

	boundSA, err := windows.Getsockname(sock)
	var srcPort uint16
	if err == nil {
		if sa4, ok := boundSA.(*windows.SockaddrInet4); ok {
			srcPort = uint16(sa4.Port)
		}
	}

	if err := windows.SetsockoptInt(sock, windows.IPPROTO_IP, ipOptTTL, ttl); err != nil {
		return "", 0, false, false
	}

	var nonBlock uint32 = 1
	_, _, _ = procIoctlsocket.Call(uintptr(sock), 0x8004667E, uintptr(unsafe.Pointer(&nonBlock)))

	var icmpCh chan icmpTimeExceededEvent
	var key tcpProbeKey
	if sniffer != nil && srcPort > 0 {
		copy(key.dstIP[:], dstV4)
		key.srcPort = srcPort
		key.dstPort = uint16(dstPort)
		icmpCh = sniffer.register(key)
		defer sniffer.unregister(key)
	}

	var dstSA windows.SockaddrInet4
	copy(dstSA.Addr[:], dstV4)
	dstSA.Port = dstPort

	start := time.Now()
	err = windows.Connect(sock, &dstSA)
	if err == nil {
		return dstV4.String(), float64(time.Since(start).Microseconds()) / 1000.0, true, true
	}

	deadline := time.Now().Add(timeout)
	pfd := wsaPollFD{FD: sock, Events: pollOut}

	for time.Now().Before(deadline) && ctx.Err() == nil {
		if icmpCh != nil {
			select {
			case ev := <-icmpCh:
				rtt := float64(ev.at.Sub(start).Microseconds()) / 1000.0
				if rtt < 0.01 {
					rtt = float64(time.Since(start).Microseconds()) / 1000.0
				}
				return ev.routerIP, rtt, true, ev.routerIP == dstV4.String()
			default:
			}
		}

		pfd.Revents = 0
		r, _, _ := procWSAPoll.Call(uintptr(unsafe.Pointer(&pfd)), 1, 25)
		if int32(r) > 0 {
			if pfd.Revents&pollOut != 0 {
				return dstV4.String(), float64(time.Since(start).Microseconds()) / 1000.0, true, true
			}
			if pfd.Revents&(pollErr|pollHup) != 0 {
				const soError = 0x1007
				soErr, gErr := windows.GetsockoptInt(sock, windows.SOL_SOCKET, soError)
				if gErr == nil && soErr == wsaEConnRefused {
					return dstV4.String(), float64(time.Since(start).Microseconds()) / 1000.0, true, true
				}
				if icmpCh != nil {
					select {
					case ev := <-icmpCh:
						return ev.routerIP, float64(ev.at.Sub(start).Microseconds()) / 1000.0, true, ev.routerIP == dstV4.String()
					case <-time.After(40 * time.Millisecond):
					}
				}
				return "", 0, false, false
			}
		}
	}

	if icmpCh != nil {
		select {
		case ev := <-icmpCh:
			return ev.routerIP, float64(ev.at.Sub(start).Microseconds()) / 1000.0, true, ev.routerIP == dstV4.String()
		default:
		}
	}
	return "", 0, false, false
}
