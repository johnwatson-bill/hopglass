//go:build windows

package netcore

import (
	"encoding/binary"
	"fmt"
	"net"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	ipFlagDF = 0x02

	ipSuccess           = 0
	ipBufTooSmall       = 11001
	ipDestNetUnreach    = 11002
	ipDestHostUnreach   = 11003
	ipDestProtUnreach   = 11004
	ipDestPortUnreach   = 11005
	ipPacketTooBig      = 11009
	ipReqTimedOut       = 11010
	ipTTLExpiredTransit = 11013
	ipTTLExpiredReassem = 11014
)

var (
	procIcmpCreateFile  = modIphlpapi.NewProc("IcmpCreateFile")
	procIcmpCloseHandle = modIphlpapi.NewProc("IcmpCloseHandle")
	procIcmpSendEcho2Ex = modIphlpapi.NewProc("IcmpSendEcho2Ex")
)

// IP_OPTION_INFORMATION (x64 layout: 16 bytes)
type ipOptionInformation struct {
	Ttl         uint8
	Tos         uint8
	Flags       uint8
	OptionsSize uint8
	_           uint32
	OptionsData uintptr
}

// ICMP_ECHO_REPLY (x64 layout: 40 bytes)
type icmpEchoReply struct {
	Address       uint32
	Status        uint32
	RoundTripTime uint32
	DataSize      uint16
	Reserved      uint16
	Data          uintptr
	Options       ipOptionInformation
}

func ipv4ToUint32(ip net.IP) uint32 {
	v4 := ip.To4()
	if v4 == nil {
		return 0
	}
	// Windows IPAddr is network byte order stored in uint32 (little-endian host read of 4 bytes)
	return binary.LittleEndian.Uint32(v4)
}

func uint32ToIPv4(v uint32) net.IP {
	ip := make(net.IP, 4)
	binary.LittleEndian.PutUint32(ip, v)
	return ip
}

// SendICMPEcho sends an IPv4 ICMP Echo Request via Windows IcmpSendEcho2Ex.
// When srcIP is non-nil, the kernel binds the outgoing probe strictly to srcIP.
func SendICMPEcho(srcIP, dstIP net.IP, ttl uint8, payloadSize int, dontFragment bool, timeout time.Duration) ICMPResult {
	dstV4 := dstIP.To4()
	if dstV4 == nil {
		return ICMPResult{Err: fmt.Errorf("invalid IPv4 destination: %v", dstIP)}
	}

	h, _, callErr := procIcmpCreateFile.Call()
	if h == uintptr(windows.InvalidHandle) || h == 0 {
		return ICMPResult{Err: fmt.Errorf("IcmpCreateFile: %w", callErr)}
	}
	defer procIcmpCloseHandle.Call(h)

	if payloadSize < 0 {
		payloadSize = 0
	}
	if payloadSize > 65000 {
		payloadSize = 65000
	}
	payload := make([]byte, payloadSize)
	for i := range payload {
		payload[i] = byte('a' + (i % 26))
	}

	replySize := int(unsafe.Sizeof(icmpEchoReply{})) + payloadSize + 64
	if replySize < 256 {
		replySize = 256
	}
	replyBuf := make([]byte, replySize)

	var opts ipOptionInformation
	if ttl == 0 {
		ttl = 64
	}
	opts.Ttl = ttl
	if dontFragment {
		opts.Flags = ipFlagDF
	}

	srcAddr := uint32(0)
	if srcIP != nil {
		srcAddr = ipv4ToUint32(srcIP)
	}
	dstAddr := ipv4ToUint32(dstV4)

	timeoutMs := uint32(timeout.Milliseconds())
	if timeoutMs < 100 {
		timeoutMs = 100
	}

	var reqPtr uintptr
	if len(payload) > 0 {
		reqPtr = uintptr(unsafe.Pointer(&payload[0]))
	}

	start := time.Now()
	ret, _, sendErr := procIcmpSendEcho2Ex.Call(
		h,
		0, // Event
		0, // ApcRoutine
		0, // ApcContext
		uintptr(srcAddr),
		uintptr(dstAddr),
		reqPtr,
		uintptr(uint16(len(payload))),
		uintptr(unsafe.Pointer(&opts)),
		uintptr(unsafe.Pointer(&replyBuf[0])),
		uintptr(uint32(len(replyBuf))),
		uintptr(timeoutMs),
	)
	elapsed := time.Since(start)

	if ret == 0 {
		// Inspect Windows error code — Packet Too Big / Timeout often surface as GetLastError!
		if errno, ok := sendErr.(windows.Errno); ok {
			switch uint32(errno) {
			case ipPacketTooBig:
				return ICMPResult{Status: ipPacketTooBig, PacketTooBig: true, RTT: elapsed}
			case ipReqTimedOut:
				return ICMPResult{Status: ipReqTimedOut, TimedOut: true, RTT: elapsed}
			case ipTTLExpiredTransit, ipTTLExpiredReassem:
				rep := (*icmpEchoReply)(unsafe.Pointer(&replyBuf[0]))
				return ICMPResult{
					Status:     uint32(errno),
					ReplyIP:    uint32ToIPv4(rep.Address),
					RTT:        elapsed,
					TTLExpired: true,
				}
			}
		}
		return ICMPResult{TimedOut: true, RTT: elapsed, Err: sendErr}
	}

	rep := (*icmpEchoReply)(unsafe.Pointer(&replyBuf[0]))
	res := ICMPResult{
		Status:  rep.Status,
		ReplyIP: uint32ToIPv4(rep.Address),
		RTT:     elapsed,
	}

	// If kernel RoundTripTime is non-zero and differs vastly from wall clock, keep wall clock
	// (sub-millisecond precision) unless elapsed is impossibly tiny.
	if res.RTT <= 0 {
		res.RTT = time.Duration(rep.RoundTripTime) * time.Millisecond
	}

	switch rep.Status {
	case ipSuccess:
		res.Reached = true
	case ipTTLExpiredTransit, ipTTLExpiredReassem:
		res.TTLExpired = true
	case ipPacketTooBig:
		res.PacketTooBig = true
	case ipReqTimedOut:
		res.TimedOut = true
	case ipDestNetUnreach, ipDestHostUnreach, ipDestProtUnreach, ipDestPortUnreach:
		// Reached a responding router reporting unreachable
		res.TTLExpired = true
	default:
		res.TimedOut = true
	}

	return res
}
