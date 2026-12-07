//go:build windows

package netcore

import (
	"encoding/binary"
	"syscall"

	"golang.org/x/sys/windows"
)

const (
	ipOptTTL       = 4
	ipOptUnicastIF = 31
)

func htonl(v uint32) uint32 {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return binary.LittleEndian.Uint32(b[:])
}

// MakeControl returns a net.Dialer Control callback that enforces IP_UNICAST_IF and optional IP_TTL.
func MakeControl(bind SourceBinding, ttl int) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		var sockErr error
		err := c.Control(func(fd uintptr) {
			h := windows.Handle(fd)
			if bind.IfIndex > 0 && (network == "tcp4" || network == "udp4" || network == "ip4") {
				_ = windows.SetsockoptInt(h, windows.IPPROTO_IP, ipOptUnicastIF, int(htonl(bind.IfIndex)))
			}
			if ttl > 0 && (network == "tcp4" || network == "udp4" || network == "ip4") {
				sockErr = windows.SetsockoptInt(h, windows.IPPROTO_IP, ipOptTTL, ttl)
			}
		})
		if err != nil {
			return err
		}
		return sockErr
	}
}
