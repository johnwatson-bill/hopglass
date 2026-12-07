//go:build windows

package netcore

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/sys/windows"
)

// --- 1. PuTTY Pageant Native Windows IPC Client (WM_COPYDATA + Shared Memory) ---

const (
	pageantCopyDataID = 0x804e50ba
	pageantMaxMsgLen  = 8192
	wmCopyData        = 0x004A
)

var (
	modUser32Agent      = windows.NewLazySystemDLL("user32.dll")
	procFindWindowW     = modUser32Agent.NewProc("FindWindowW")
	procSendMessageWAg  = modUser32Agent.NewProc("SendMessageW")
	modKernel32Agent    = windows.NewLazySystemDLL("kernel32.dll")
	procCreateFileMapW  = modKernel32Agent.NewProc("CreateFileMappingW")
	procMapViewOfFile   = modKernel32Agent.NewProc("MapViewOfFile")
	procUnmapViewOfFile = modKernel32Agent.NewProc("UnmapViewOfFile")
	procRtlMoveMemAgent = modKernel32Agent.NewProc("RtlMoveMemory")
	modAdvapi32Agent    = windows.NewLazySystemDLL("advapi32.dll")
	procInitSecDesc     = modAdvapi32Agent.NewProc("InitializeSecurityDescriptor")
	procSetSecDescOwner = modAdvapi32Agent.NewProc("SetSecurityDescriptorOwner")
)

type copyDataStruct struct {
	dwData uintptr
	cbData uint32
	lpData uintptr
}

func findPageantWindow() uintptr {
	cls, _ := syscall.UTF16PtrFromString("Pageant")
	hwnd, _, _ := procFindWindowW.Call(uintptr(unsafe.Pointer(cls)), uintptr(unsafe.Pointer(cls)))
	return hwnd
}

// buildUserOwnedSecAttr constructs a SECURITY_ATTRIBUTES whose owner is explicitly the logged-in
// TokenUser SID (NOT BUILTIN\Administrators), which PuTTY Pageant requires when called from an elevated process.
func buildUserOwnedSecAttr() (*windows.SecurityAttributes, []byte) {
	tok := windows.GetCurrentProcessToken()
	tu, err := tok.GetTokenUser()
	if err != nil || tu == nil || tu.User.Sid == nil {
		return nil, nil
	}
	// SECURITY_DESCRIPTOR min size is 40 bytes on x64; allocate 64 bytes safely.
	sdBuf := make([]byte, 64)
	r, _, _ := procInitSecDesc.Call(uintptr(unsafe.Pointer(&sdBuf[0])), 1 /* SECURITY_DESCRIPTOR_REVISION */)
	if r == 0 {
		return nil, nil
	}
	r, _, _ = procSetSecDescOwner.Call(uintptr(unsafe.Pointer(&sdBuf[0])), uintptr(unsafe.Pointer(tu.User.Sid)), 0)
	if r == 0 {
		return nil, nil
	}
	sa := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: (*windows.SECURITY_DESCRIPTOR)(unsafe.Pointer(&sdBuf[0])),
	}
	return sa, sdBuf
}

// queryPageant sends one SSH agent wire packet (4-byte big-endian length + body) to running PuTTY Pageant.
func queryPageant(msg []byte) ([]byte, error) {
	if len(msg) > pageantMaxMsgLen-4 {
		return nil, errors.New("pageant message too large")
	}
	hwnd := findPageantWindow()
	if hwnd == 0 {
		return nil, errors.New("PuTTY Pageant is not running")
	}

	mapName := fmt.Sprintf("PageantRequest%08x", windows.GetCurrentThreadId())
	mapNameU16, _ := syscall.UTF16PtrFromString(mapName)

	sa, sdKeepAlive := buildUserOwnedSecAttr()
	_ = sdKeepAlive
	var saPtr uintptr
	if sa != nil {
		saPtr = uintptr(unsafe.Pointer(sa))
	}

	hMap, _, callErr := procCreateFileMapW.Call(
		uintptr(windows.InvalidHandle),
		saPtr,
		windows.PAGE_READWRITE,
		0,
		pageantMaxMsgLen,
		uintptr(unsafe.Pointer(mapNameU16)),
	)
	if hMap == 0 {
		return nil, fmt.Errorf("CreateFileMappingW: %w", callErr)
	}
	defer windows.CloseHandle(windows.Handle(hMap))

	viewPtr, _, mapErr := procMapViewOfFile.Call(hMap, windows.FILE_MAP_WRITE, 0, 0, 0)
	if viewPtr == 0 {
		return nil, fmt.Errorf("MapViewOfFile: %w", mapErr)
	}
	defer procUnmapViewOfFile.Call(viewPtr)

	// Write [4-byte big-endian length][payload] into shared memory
	packet := make([]byte, 4+len(msg))
	binary.BigEndian.PutUint32(packet[:4], uint32(len(msg)))
	copy(packet[4:], msg)
	procRtlMoveMemAgent.Call(viewPtr, uintptr(unsafe.Pointer(&packet[0])), uintptr(len(packet)))

	// Pageant expects an ANSI NUL-terminated mapping name inside COPYDATASTRUCT
	nameANSI := append([]byte(mapName), 0)
	cds := copyDataStruct{
		dwData: pageantCopyDataID,
		cbData: uint32(len(nameANSI)),
		lpData: uintptr(unsafe.Pointer(&nameANSI[0])),
	}

	res, _, _ := procSendMessageWAg.Call(hwnd, wmCopyData, 0, uintptr(unsafe.Pointer(&cds)))
	if res == 0 {
		return nil, errors.New("pageant rejected request (check integrity/elevation or restart Pageant)")
	}

	// Read response length (first 4 bytes) then full response body
	var hdr [4]byte
	procRtlMoveMemAgent.Call(uintptr(unsafe.Pointer(&hdr[0])), viewPtr, 4)
	respLen := binary.BigEndian.Uint32(hdr[:])
	if respLen == 0 || respLen > pageantMaxMsgLen-4 {
		return nil, fmt.Errorf("invalid Pageant response length: %d", respLen)
	}
	out := make([]byte, 4+respLen)
	procRtlMoveMemAgent.Call(uintptr(unsafe.Pointer(&out[0])), viewPtr, uintptr(len(out)))
	return out, nil
}

// pageantRW adapts Pageant's synchronous message IPC to an io.ReadWriter for ssh/agent.NewClient.
type pageantRW struct {
	mu     sync.Mutex
	inBuf  bytes.Buffer
	outBuf bytes.Buffer
}

func (p *pageantRW) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.inBuf.Write(b)
	for p.inBuf.Len() >= 4 {
		raw := p.inBuf.Bytes()
		msgLen := int(binary.BigEndian.Uint32(raw[:4]))
		if p.inBuf.Len() < 4+msgLen {
			break
		}
		frame := make([]byte, msgLen)
		p.inBuf.Next(4)
		_, _ = p.inBuf.Read(frame)
		resp, err := queryPageant(frame)
		if err != nil {
			return 0, err
		}
		p.outBuf.Write(resp)
	}
	return len(b), nil
}

func (p *pageantRW) Read(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.outBuf.Len() == 0 {
		return 0, io.EOF
	}
	return p.outBuf.Read(b)
}

// findPageantPipes enumerates \\.\pipe\pageant.* named pipes exposed by PuTTY 0.75+ (works even when elevated!).
func findPageantPipes() []string {
	pattern, err := windows.UTF16PtrFromString(`\\.\pipe\pageant.*`)
	if err != nil {
		return nil
	}
	var fd windows.Win32finddata
	h, err := windows.FindFirstFile(pattern, &fd)
	if err != nil {
		return nil
	}
	defer windows.FindClose(h)

	var pipes []string
	for {
		name := windows.UTF16ToString(fd.FileName[:])
		if strings.HasPrefix(strings.ToLower(name), "pageant.") {
			pipes = append(pipes, `\\.\pipe\`+name)
		}
		if err := windows.FindNextFile(h, &fd); err != nil {
			break
		}
	}
	return pipes
}

func connectNamedPipeAgent(path string) (agent.ExtendedAgent, io.Closer, error) {
	pipePath, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, nil, err
	}
	// FILE_FLAG_OVERLAPPED is STRICTLY required on Windows named pipes so ssh/agent's
	// concurrent readLoop (ReadFile) and call (WriteFile) never serialize-deadlock!
	h, err := windows.CreateFile(
		pipePath,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		0,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OVERLAPPED,
		0,
	)
	if err != nil {
		return nil, nil, err
	}
	rw := &namedPipeRW{h: h}
	ag := agent.NewClient(rw)
	if _, err := ag.List(); err != nil {
		_ = rw.Close()
		return nil, nil, err
	}
	return ag, rw, nil
}

func connectPageantAgent() (agent.ExtendedAgent, io.Closer, error) {
	// 1. Prefer modern PuTTY 0.75+ Named Pipe (\\.\pipe\pageant.<user>.<hash>) — works across elevation & sessions!
	for _, pipe := range findPageantPipes() {
		if ag, cl, err := connectNamedPipeAgent(pipe); err == nil {
			return ag, cl, nil
		}
	}
	// 2. Fallback to classic Pageant WM_COPYDATA shared-memory IPC (with User-SID owner SD for Admin compatibility)
	if findPageantWindow() == 0 {
		return nil, nil, errors.New("pageant not running")
	}
	ag := agent.NewClient(&pageantRW{})
	if _, err := ag.List(); err != nil {
		return nil, nil, err
	}
	return ag, nil, nil
}

// --- 2. Overlapped Windows Named Pipe Reader/Writer (Pageant & OpenSSH Agent) ---

type namedPipeRW struct {
	h windows.Handle
}

func (n *namedPipeRW) waitOverlapped(ov *windows.Overlapped, timeoutMs uint32) (int, error) {
	w, err := windows.WaitForSingleObject(ov.HEvent, timeoutMs)
	if err != nil {
		_ = windows.CancelIoEx(n.h, ov)
		return 0, err
	}
	if w != windows.WAIT_OBJECT_0 {
		_ = windows.CancelIoEx(n.h, ov)
		return 0, errors.New("named pipe I/O timeout")
	}
	var done uint32
	if err := windows.GetOverlappedResult(n.h, ov, &done, false); err != nil {
		return int(done), err
	}
	return int(done), nil
}

func (n *namedPipeRW) Read(p []byte) (int, error) {
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(ev)

	var ov windows.Overlapped
	ov.HEvent = ev
	var done uint32
	err = windows.ReadFile(n.h, p, &done, &ov)
	if err == nil {
		return int(done), nil
	}
	if err == windows.ERROR_IO_PENDING {
		return n.waitOverlapped(&ov, 5000)
	}
	return int(done), err
}

func (n *namedPipeRW) Write(p []byte) (int, error) {
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(ev)

	var ov windows.Overlapped
	ov.HEvent = ev
	var done uint32
	err = windows.WriteFile(n.h, p, &done, &ov)
	if err == nil {
		return int(done), nil
	}
	if err == windows.ERROR_IO_PENDING {
		return n.waitOverlapped(&ov, 3000)
	}
	return int(done), err
}

func (n *namedPipeRW) Close() error {
	_ = windows.CancelIoEx(n.h, nil)
	return windows.CloseHandle(n.h)
}

func connectOpenSSHAgent() (agent.ExtendedAgent, io.Closer, error) {
	return connectNamedPipeAgent(`\\.\pipe\openssh-ssh-agent`)
}

// --- 3. Windows SSH Agent Discovery & Signers ---

// DetectSSHAgents probes running PuTTY Pageant (Named Pipe + WM_COPYDATA) and Windows OpenSSH Agent.
func DetectSSHAgents() SSHAgentSummary {
	var sum SSHAgentSummary

	if ag, cl, err := connectPageantAgent(); err == nil {
		sum.PageantRunning = true
		if keys, kErr := ag.List(); kErr == nil {
			sum.PageantKeys = len(keys)
			for _, k := range keys {
				c := k.Comment
				if c == "" {
					c = k.Format
				}
				sum.KeyComments = append(sum.KeyComments, "Pageant: "+c)
			}
		}
		if cl != nil {
			_ = cl.Close()
		}
	}

	if ag, closer, err := connectOpenSSHAgent(); err == nil {
		sum.OpenSSHRunning = true
		if keys, kErr := ag.List(); kErr == nil {
			sum.OpenSSHKeys = len(keys)
			for _, k := range keys {
				c := k.Comment
				if c == "" {
					c = k.Format
				}
				sum.KeyComments = append(sum.KeyComments, "OpenSSH: "+c)
			}
		}
		if closer != nil {
			_ = closer.Close()
		}
	}

	return sum
}

// collectAgentSigners gathers live ssh.Signer callbacks from Pageant and Windows OpenSSH Agent.
// Returns signers, a cleanup func to close any open agent pipe, and a human-readable source note.
func collectAgentSigners() ([]ssh.Signer, func(), []string) {
	var signers []ssh.Signer
	var closers []io.Closer
	var sources []string

	if ag, cl, err := connectPageantAgent(); err == nil {
		if list, lErr := ag.Signers(); lErr == nil && len(list) > 0 {
			signers = append(signers, list...)
			if cl != nil {
				closers = append(closers, cl)
			}
			sources = append(sources, fmt.Sprintf("PuTTY Pageant (%d)", len(list)))
		} else if cl != nil {
			_ = cl.Close()
		}
	}

	if ag, cl, err := connectOpenSSHAgent(); err == nil {
		if list, lErr := ag.Signers(); lErr == nil && len(list) > 0 {
			signers = append(signers, list...)
			if cl != nil {
				closers = append(closers, cl)
			}
			sources = append(sources, fmt.Sprintf("OpenSSH Agent (%d)", len(list)))
		} else if cl != nil {
			_ = cl.Close()
		}
	}

	cleanup := func() {
		for _, c := range closers {
			_ = c.Close()
		}
	}
	return signers, cleanup, sources
}
