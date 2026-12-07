//go:build darwin

package netcore

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

type icmpTimeExceededListener struct {
	fd     int
	mu     sync.Mutex
	waiter map[tcpProbeKey]chan icmpTimeExceededEvent
	closed bool
}

func startICMPTimeExceededListener(ctx context.Context, localIP net.IP) (*icmpTimeExceededListener, error) {
	if localIP == nil || localIP.To4() == nil {
		return nil, fmt.Errorf("no local IPv4 for raw ICMP listener")
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_ICMP)
	if err != nil {
		return nil, err
	}

	tv := unix.Timeval{Sec: 0, Usec: 300000}
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)

	l := &icmpTimeExceededListener{
		fd:     fd,
		waiter: make(map[tcpProbeKey]chan icmpTimeExceededEvent),
	}
	go l.readLoop(ctx)
	return l, nil
}

func (l *icmpTimeExceededListener) Close() {
	l.mu.Lock()
	if !l.closed {
		l.closed = true
		_ = unix.Close(l.fd)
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
	for ctx.Err() == nil {
		n, _, err := unix.Recvfrom(l.fd, buf, 0)
		if err != nil {
			l.mu.Lock()
			closed := l.closed
			l.mu.Unlock()
			if closed {
				return
			}
			continue
		}
		routerIP, key, ok := parseICMPTimeExceededTCPKey(buf[:n])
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

	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, unix.IPPROTO_TCP)
	if err != nil {
		return "", 0, false, false
	}
	defer unix.Close(fd)

	if bind.IfIndex > 0 {
		_ = unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_BOUND_IF, int(bind.IfIndex))
	}
	var localSA unix.SockaddrInet4
	if src := bind.LocalIPv4(); src != nil {
		copy(localSA.Addr[:], src)
	}
	if err := unix.Bind(fd, &localSA); err != nil {
		return "", 0, false, false
	}

	var srcPort uint16
	if boundSA, gErr := unix.Getsockname(fd); gErr == nil {
		if sa4, ok := boundSA.(*unix.SockaddrInet4); ok {
			srcPort = uint16(sa4.Port)
		}
	}

	if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_TTL, ttl); err != nil {
		return "", 0, false, false
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		return "", 0, false, false
	}

	var icmpCh chan icmpTimeExceededEvent
	var key tcpProbeKey
	if sniffer != nil && srcPort > 0 {
		copy(key.dstIP[:], dstV4)
		key.srcPort = srcPort
		key.dstPort = uint16(dstPort)
		icmpCh = sniffer.register(key)
		defer sniffer.unregister(key)
	}

	var dstSA unix.SockaddrInet4
	copy(dstSA.Addr[:], dstV4)
	dstSA.Port = dstPort

	start := time.Now()
	err = unix.Connect(fd, &dstSA)
	if err == nil {
		return dstV4.String(), float64(time.Since(start).Microseconds()) / 1000.0, true, true
	}
	if !errors.Is(err, unix.EINPROGRESS) && !errors.Is(err, unix.EALREADY) {
		if errors.Is(err, unix.ECONNREFUSED) {
			return dstV4.String(), float64(time.Since(start).Microseconds()) / 1000.0, true, true
		}
		return "", 0, false, false
	}

	deadline := time.Now().Add(timeout)
	pfds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}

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

		pfds[0].Revents = 0
		n, pErr := unix.Poll(pfds, 25)
		if pErr == nil && n > 0 {
			soErr, gErr := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ERROR)
			if gErr == nil && soErr == 0 && pfds[0].Revents&unix.POLLOUT != 0 {
				return dstV4.String(), float64(time.Since(start).Microseconds()) / 1000.0, true, true
			}
			if gErr == nil && unix.Errno(soErr) == unix.ECONNREFUSED {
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

	if icmpCh != nil {
		select {
		case ev := <-icmpCh:
			return ev.routerIP, float64(ev.at.Sub(start).Microseconds()) / 1000.0, true, ev.routerIP == dstV4.String()
		default:
		}
	}
	return "", 0, false, false
}
