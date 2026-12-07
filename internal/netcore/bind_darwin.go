//go:build darwin

package netcore

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// MakeControl returns a net.Dialer Control callback that enforces macOS IP_BOUND_IF and optional IP_TTL.
func MakeControl(bind SourceBinding, ttl int) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		var sockErr error
		err := c.Control(func(fd uintptr) {
			if bind.IfIndex > 0 && (network == "tcp4" || network == "udp4" || network == "ip4") {
				_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, int(bind.IfIndex))
			}
			if ttl > 0 && (network == "tcp4" || network == "udp4" || network == "ip4") {
				sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL, ttl)
			}
		})
		if err != nil {
			return err
		}
		return sockErr
	}
}
