package netcore

import (
	"bufio"
	"bytes"
	"context"
	"crypto/des"
	"encoding/binary"
	"fmt"
	"image"
	"image/color"
	"io"
	"net"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"hopglass/internal/i18n"
)

var reANSI = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*\x07|\x1b[@-Z\\-_]`)

func stripANSI(s string) string {
	s = reANSI.ReplaceAllString(s, "")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "")
	return s
}

// --- 1. Embedded Pure-Go Interactive SSH Client ---

type SSHSession struct {
	mu        sync.Mutex
	gen       uint64 // generation counter prevents stale goroutines from disrupting a newer connection
	label     string
	connected bool
	client    *ssh.Client
	session   *ssh.Session
	stdin     io.WriteCloser
	writeCh   chan []byte
	stopCh    chan struct{}
	term      *VTerm
	cols      int
	rows      int
	status    string
	onUpdate  func()
}

func NewSSHSession(label string, onUpdate func()) *SSHSession {
	s := &SSHSession{
		label:    label,
		term:     NewVTerm(100, 32),
		cols:     100,
		rows:     32,
		onUpdate: onUpdate,
		status:   i18n.T("Отключено", "Disconnected"),
	}
	s.term.SetReplyHandler(func(resp []byte) {
		s.WriteInput(resp)
	})
	return s
}

func (s *SSHSession) Label() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.label
}

func (s *SSHSession) SetLabel(l string) {
	s.mu.Lock()
	s.label = l
	s.mu.Unlock()
}

func (s *SSHSession) ClearOutput() {
	s.term.Clear()
	if s.onUpdate != nil {
		s.onUpdate()
	}
}

func (s *SSHSession) SendCtrlC() {
	s.WriteInput([]byte{0x03})
}

func (s *SSHSession) WriteInput(data []byte) {
	if len(data) == 0 {
		return
	}
	s.mu.Lock()
	ch := s.writeCh
	conn := s.connected
	s.mu.Unlock()
	if !conn || ch == nil {
		return
	}
	s.term.ScrollToBottom()
	cp := append([]byte(nil), data...)
	select {
	case ch <- cp:
	default:
		// Channel full (e.g. stalled TCP link) — never block the UI thread; write asynchronously
		go func() {
			select {
			case ch <- cp:
			case <-time.After(2 * time.Second):
			}
		}()
	}
}

func (s *SSHSession) Resize(cols, rows int) {
	if cols < 20 {
		cols = 20
	}
	if rows < 6 {
		rows = 6
	}
	changed := s.term.Resize(cols, rows)
	s.mu.Lock()
	s.cols = cols
	s.rows = rows
	sess := s.session
	conn := s.connected
	s.mu.Unlock()
	if changed && conn && sess != nil {
		go func() {
			_ = sess.WindowChange(rows, cols)
		}()
	}
}

func (s *SSHSession) Scroll(delta int) {
	s.term.Scroll(delta)
	if s.onUpdate != nil {
		s.onUpdate()
	}
}

func (s *SSHSession) TermSnapshot() TermSnapshot {
	return s.term.Snapshot()
}

func (s *SSHSession) PlainOutput() string {
	return s.term.PlainText()
}

func (s *SSHSession) appendLocal(txt string) {
	// Convert lone \n to \r\n for crisp VT100 rendering of local status notices
	norm := strings.ReplaceAll(strings.ReplaceAll(txt, "\r\n", "\n"), "\n", "\r\n")
	s.term.Write([]byte(norm))
	if s.onUpdate != nil {
		s.onUpdate()
	}
}

func (s *SSHSession) Connect(host string, port int, user, password, keyPath string, bind SourceBinding) {
	s.Disconnect()
	host = strings.TrimSpace(host)
	user = strings.TrimSpace(user)
	if port <= 0 {
		port = 22
	}
	if host == "" || user == "" {
		s.mu.Lock()
		s.status = i18n.T("Укажите хост и имя пользователя", "Enter host and username")
		s.mu.Unlock()
		if s.onUpdate != nil {
			s.onUpdate()
		}
		return
	}

	s.mu.Lock()
	s.gen++
	myGen := s.gen
	s.status = i18n.Tf("Подключение к %s@%s:%d...", "Connecting to %s@%s:%d...", user, host, port)
	s.mu.Unlock()
	s.term.Clear()
	s.appendLocal(fmt.Sprintf("\x1b[90m%s\x1b[0m\n", i18n.Tf("Подключение к %s@%s:%d...", "Connecting to %s@%s:%d...", user, host, port)))

	go func() {
		isCurrent := func() bool {
			s.mu.Lock()
			ok := s.gen == myGen
			s.mu.Unlock()
			return ok
		}

		var auths []ssh.AuthMethod
		var signers []ssh.Signer
		var authNotes []string

		// 1. Explicit key file (supports OpenSSH, PEM, and PuTTY .ppk v2/v3!)
		if keyPath = strings.TrimSpace(keyPath); keyPath != "" {
			signer, kErr := LoadSSHKeyFile(keyPath, password)
			if kErr != nil {
				if isCurrent() {
					s.setError(i18n.Tf("Ошибка ключа %s: %s", "Key error (%s): %s", filepath.Base(keyPath), kErr.Error()))
				}
				return
			}
			signers = append(signers, signer)
			authNotes = append(authNotes, i18n.T("файл ", "file ")+filepath.Base(keyPath))
		}

		// 2. Automatically pick up keys from running PuTTY Pageant & Windows OpenSSH Agent!
		agentSigners, cleanupAgents, agentSources := collectAgentSigners()
		defer cleanupAgents()
		if len(agentSigners) > 0 {
			signers = append(signers, agentSigners...)
			authNotes = append(authNotes, agentSources...)
		}

		// 3. Auto-fallback to default ~/.ssh/id_* keys when no explicit key was specified
		if keyPath == "" {
			if defKeys := loadDefaultSSHKeys(password); len(defKeys) > 0 {
				signers = append(signers, defKeys...)
				authNotes = append(authNotes, fmt.Sprintf("~/.ssh (%d)", len(defKeys)))
			}
		}

		if len(signers) > 0 {
			auths = append(auths, ssh.PublicKeys(signers...))
		}

		// 4. Password & Keyboard-Interactive authentication
		if password != "" {
			auths = append(auths, ssh.Password(password))
			auths = append(auths, ssh.KeyboardInteractive(func(u, instr string, qs []string, echos []bool) ([]string, error) {
				ans := make([]string, len(qs))
				for i := range ans {
					ans[i] = password
				}
				return ans, nil
			}))
			authNotes = append(authNotes, i18n.T("пароль", "password"))
		}

		if len(auths) == 0 {
			if isCurrent() {
				s.setError(i18n.T("Нет методов входа: введите пароль, выберите файл ключа (.ppk/.pem) или запустите PuTTY Pageant.", "No auth methods: enter a password, select a key file (.ppk/.pem), or start an SSH agent."))
			}
			return
		}

		if isCurrent() {
			s.appendLocal("\x1b[90m" + i18n.T("Методы входа: ", "Auth methods: ") + strings.Join(authNotes, ", ") + "\x1b[0m\n")
		}

		cfg := &ssh.ClientConfig{
			User:            user,
			Auth:            auths,
			HostKeyCallback: ssh.InsecureIgnoreHostKey(),
			Timeout:         10 * time.Second,
		}

		addr := net.JoinHostPort(CleanHostInput(host), fmt.Sprintf("%d", port))
		rawConn, err := MakeTCPDialer(bind, 10*time.Second, 0).Dial("tcp4", addr)
		if err != nil {
			if isCurrent() {
				s.setError(i18n.T("TCP ошибка: ", "TCP error: ") + err.Error())
			}
			return
		}
		if !isCurrent() {
			_ = rawConn.Close()
			return
		}
		c, chans, reqs, err := ssh.NewClientConn(rawConn, addr, cfg)
		if err != nil {
			_ = rawConn.Close()
			if isCurrent() {
				s.setError(i18n.T("SSH авторизация: ", "SSH auth error: ") + err.Error())
			}
			return
		}
		cli := ssh.NewClient(c, chans, reqs)
		sess, err := cli.NewSession()
		if err != nil {
			_ = cli.Close()
			if isCurrent() {
				s.setError(i18n.T("SSH сессия: ", "SSH session error: ") + err.Error())
			}
			return
		}

		s.mu.Lock()
		initCols, initRows := s.cols, s.rows
		s.mu.Unlock()
		if initCols < 20 {
			initCols = 100
		}
		if initRows < 6 {
			initRows = 30
		}

		modes := ssh.TerminalModes{
			ssh.ECHO:          1, // Full interactive terminal echo (autocomplete, history, vim/htop/nano!)
			ssh.TTY_OP_ISPEED: 14400,
			ssh.TTY_OP_OSPEED: 14400,
		}
		// Request real xterm-256color PTY; gracefully proceed without PTY if restricted server rejects it
		_ = sess.RequestPty("xterm-256color", initRows, initCols, modes)

		stdin, err := sess.StdinPipe()
		if err != nil {
			_ = sess.Close()
			_ = cli.Close()
			if isCurrent() {
				s.setError("Stdin pipe: " + err.Error())
			}
			return
		}
		stdout, err := sess.StdoutPipe()
		if err != nil {
			_ = sess.Close()
			_ = cli.Close()
			if isCurrent() {
				s.setError("Stdout pipe: " + err.Error())
			}
			return
		}
		stderr, _ := sess.StderrPipe()

		if err := sess.Shell(); err != nil {
			_ = sess.Close()
			_ = cli.Close()
			if isCurrent() {
				s.setError("Shell error: " + err.Error())
			}
			return
		}

		writeCh := make(chan []byte, 256)
		stopCh := make(chan struct{})

		s.mu.Lock()
		if s.gen != myGen {
			s.mu.Unlock()
			_ = sess.Close()
			_ = cli.Close()
			return
		}
		s.connected = true
		s.client = cli
		s.session = sess
		s.stdin = stdin
		s.writeCh = writeCh
		s.stopCh = stopCh
		curCols, curRows := s.cols, s.rows
		s.status = fmt.Sprintf("%s@%s:%d", user, host, port)
		s.mu.Unlock()
		if s.onUpdate != nil {
			s.onUpdate()
		}

		// Sync PTY size if the window resized while authenticating
		if curCols != initCols || curRows != initRows {
			go func() { _ = sess.WindowChange(curRows, curCols) }()
		}

		// Serialized non-blocking stdin writer so UI keystrokes/mouse never block Gio
		go func() {
			for {
				select {
				case <-stopCh:
					return
				case payload := <-writeCh:
					if len(payload) == 0 {
						continue
					}
					if _, wErr := stdin.Write(payload); wErr != nil {
						return
					}
				}
			}
		}()

		// Periodic SSH keepalive (every 25s) prevents NAT/router idle drops
		go func() {
			ticker := time.NewTicker(25 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-stopCh:
					return
				case <-ticker.C:
					if _, _, kErr := cli.SendRequest("keepalive@openssh.com", true, nil); kErr != nil {
						return
					}
				}
			}
		}()

		readStream := func(r io.Reader) {
			if r == nil {
				return
			}
			buf := make([]byte, 8192)
			for {
				n, rErr := r.Read(buf)
				if n > 0 && isCurrent() {
					s.term.Write(buf[:n])
					if s.onUpdate != nil {
						s.onUpdate()
					}
				}
				if rErr != nil {
					return
				}
			}
		}
		go readStream(stderr)
		readStream(stdout)

		if isCurrent() {
			s.appendLocal("\n\x1b[90m" + i18n.T("[Сеанс SSH завершён]", "[SSH session closed]") + "\x1b[0m\n")
			s.Disconnect()
		}
	}()
}

func (s *SSHSession) setError(msg string) {
	s.mu.Lock()
	s.connected = false
	s.status = msg
	s.mu.Unlock()
	s.appendLocal("\x1b[91m" + i18n.T("[Ошибка] ", "[Error] ") + msg + "\x1b[0m\n")
}

func (s *SSHSession) SendCommand(cmd string) {
	s.WriteInput([]byte(cmd + "\r"))
}

func (s *SSHSession) Disconnect() {
	s.mu.Lock()
	s.gen++
	sess := s.session
	cli := s.client
	stopCh := s.stopCh
	wasConn := s.connected
	s.session = nil
	s.client = nil
	s.stdin = nil
	s.writeCh = nil
	s.stopCh = nil
	s.connected = false
	if wasConn {
		s.status = i18n.T("Отключено", "Disconnected")
	}
	s.mu.Unlock()
	if stopCh != nil {
		close(stopCh)
	}
	if sess != nil {
		_ = sess.Close()
	}
	if cli != nil {
		_ = cli.Close()
	}
	s.term.ResetModes()
	if wasConn && s.onUpdate != nil {
		s.onUpdate()
	}
}

func (s *SSHSession) Snapshot() (connected bool, status, output string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.connected, s.status, s.term.PlainText()
}

// --- 2. Remote Desktop (RDP) Configuration ---

// RDPConfig configures a Remote Desktop connection (Windows mstsc.exe or macOS Windows App).
type RDPConfig struct {
	Host              string
	Port              int
	Username          string
	Domain            string
	Password          string // optional; on Windows encrypted with DPAPI into .rdp password 51:b:...
	Width             int
	Height            int
	Fullscreen        bool
	AdminMode         bool
	RedirectClipboard bool
	RedirectDrives    bool
}

// --- 3. Built-in Pure-Go Telnet / Raw TCP Console ---

type TelnetSession struct {
	mu        sync.Mutex
	connected bool
	conn      net.Conn
	logBuf    strings.Builder
	status    string
	onUpdate  func()
}

func NewTelnetSession(onUpdate func()) *TelnetSession {
	return &TelnetSession{onUpdate: onUpdate, status: i18n.T("Отключено", "Disconnected")}
}

func (t *TelnetSession) Connect(host string, port int, bind SourceBinding) {
	t.Disconnect()
	host = strings.TrimSpace(host)
	if port <= 0 {
		port = 23
	}
	if host == "" {
		t.mu.Lock()
		t.status = i18n.T("Укажите хост", "Enter host")
		t.mu.Unlock()
		return
	}
	t.mu.Lock()
	t.status = i18n.Tf("Подключение TCP/Telnet %s:%d...", "Connecting TCP/Telnet %s:%d...", host, port)
	t.logBuf.Reset()
	t.mu.Unlock()
	if t.onUpdate != nil {
		t.onUpdate()
	}

	go func() {
		addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
		conn, err := MakeTCPDialer(bind, 8*time.Second, 0).Dial("tcp4", addr)
		if err != nil {
			t.mu.Lock()
			t.status = i18n.T("Ошибка: ", "Error: ") + err.Error()
			t.logBuf.WriteString(i18n.T("[Ошибка] ", "[Error] ") + err.Error() + "\n")
			t.mu.Unlock()
			if t.onUpdate != nil {
				t.onUpdate()
			}
			return
		}
		t.mu.Lock()
		t.connected = true
		t.conn = conn
		t.status = i18n.Tf("Подключено: %s", "Connected: %s", addr)
		t.logBuf.WriteString(i18n.Tf("=== Telnet/TCP подключено к %s ===", "=== Telnet/TCP connected to %s ===", addr) + "\n")
		t.mu.Unlock()
		if t.onUpdate != nil {
			t.onUpdate()
		}

		buf := make([]byte, 4096)
		for {
			n, rErr := conn.Read(buf)
			if n > 0 {
				cleaned := filterTelnetIAC(conn, buf[:n])
				if len(cleaned) > 0 {
					t.mu.Lock()
					t.logBuf.WriteString(stripANSI(string(cleaned)))
					t.mu.Unlock()
					if t.onUpdate != nil {
						t.onUpdate()
					}
				}
			}
			if rErr != nil {
				break
			}
		}
		t.Disconnect()
	}()
}

// filterTelnetIAC replies WONT/DONT to telnet negotiation commands (0xFF) and returns clean display bytes.
func filterTelnetIAC(conn net.Conn, data []byte) []byte {
	out := make([]byte, 0, len(data))
	for i := 0; i < len(data); i++ {
		if data[i] == 0xFF && i+1 < len(data) {
			cmd := data[i+1]
			if cmd == 0xFF {
				out = append(out, 0xFF)
				i++
				continue
			}
			if (cmd == 0xFB || cmd == 0xFC || cmd == 0xFD || cmd == 0xFE) && i+2 < len(data) {
				opt := data[i+2]
				// Politely refuse options so remote sends clean plain text
				switch cmd {
				case 0xFD: // DO -> WONT
					_, _ = conn.Write([]byte{0xFF, 0xFC, opt})
				case 0xFB: // WILL -> DONT
					_, _ = conn.Write([]byte{0xFF, 0xFE, opt})
				}
				i += 2
				continue
			}
			i++
			continue
		}
		out = append(out, data[i])
	}
	return out
}

func (t *TelnetSession) SendLine(line string) {
	t.mu.Lock()
	c := t.conn
	ok := t.connected
	if ok {
		t.logBuf.WriteString("> " + line + "\n")
	}
	t.mu.Unlock()
	if ok && c != nil {
		_, _ = io.WriteString(c, line+"\r\n")
		if t.onUpdate != nil {
			t.onUpdate()
		}
	}
}

func (t *TelnetSession) Disconnect() {
	t.mu.Lock()
	c := t.conn
	was := t.connected
	t.conn = nil
	t.connected = false
	if was {
		t.status = i18n.T("Отключено", "Disconnected")
	}
	t.mu.Unlock()
	if c != nil {
		_ = c.Close()
	}
	if was && t.onUpdate != nil {
		t.onUpdate()
	}
}

func (t *TelnetSession) Snapshot() (connected bool, status, output string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.connected, t.status, t.logBuf.String()
}

// --- 4. Embedded Pure-Go VNC (RFB 3.8 / 3.3) Viewer ---

type VNCSession struct {
	mu          sync.RWMutex
	connected   bool
	conn        net.Conn
	writeMu     sync.Mutex
	fb          *image.RGBA
	fbVersion   uint64
	width       int
	height      int
	desktopName string
	status      string
	cancel      context.CancelFunc
	onUpdate    func()
}

func NewVNCSession(onUpdate func()) *VNCSession {
	return &VNCSession{onUpdate: onUpdate, status: i18n.T("Отключено", "Disconnected")}
}

func (v *VNCSession) Connect(host string, port int, password string, bind SourceBinding) {
	v.Disconnect()
	host = strings.TrimSpace(host)
	if port <= 0 {
		port = 5900
	}
	if host == "" {
		v.setStatus(i18n.T("Укажите хост или IP VNC-сервера", "Enter VNC server host or IP"))
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	v.mu.Lock()
	v.cancel = cancel
	v.status = i18n.Tf("Подключение VNC %s:%d...", "Connecting VNC %s:%d...", host, port)
	v.mu.Unlock()
	v.notify()

	go v.run(ctx, host, port, password, bind)
}

func (v *VNCSession) notify() {
	if v.onUpdate != nil {
		v.onUpdate()
	}
}

func (v *VNCSession) setStatus(s string) {
	v.mu.Lock()
	v.status = s
	v.mu.Unlock()
	v.notify()
}

func (v *VNCSession) Disconnect() {
	v.mu.Lock()
	cancel := v.cancel
	conn := v.conn
	was := v.connected
	v.cancel = nil
	v.conn = nil
	v.connected = false
	if was {
		v.status = i18n.T("Отключено", "Disconnected")
	}
	v.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if conn != nil {
		_ = conn.Close()
	}
	if was {
		v.notify()
	}
}

func (v *VNCSession) Snapshot() (connected bool, status, desktop string, img *image.RGBA, ver uint64) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.fb != nil {
		// Shallow snapshot safe for read-only paint.NewImageOp because updates replace/lock fb
		cp := image.NewRGBA(v.fb.Bounds())
		copy(cp.Pix, v.fb.Pix)
		img = cp
	}
	return v.connected, v.status, v.desktopName, img, v.fbVersion
}

func (v *VNCSession) SendPointer(x, y int, buttonMask uint8) {
	v.mu.RLock()
	conn := v.conn
	ok := v.connected
	w, h := v.width, v.height
	v.mu.RUnlock()
	if !ok || conn == nil || w <= 0 || h <= 0 {
		return
	}
	if x < 0 {
		x = 0
	}
	if y < 0 {
		y = 0
	}
	if x >= w {
		x = w - 1
	}
	if y >= h {
		y = h - 1
	}
	msg := [6]byte{5, buttonMask, byte(x >> 8), byte(x), byte(y >> 8), byte(y)}
	v.writeMu.Lock()
	_, _ = conn.Write(msg[:])
	v.writeMu.Unlock()
}

func (v *VNCSession) SendKey(keysym uint32, down bool) {
	v.mu.RLock()
	conn := v.conn
	ok := v.connected
	v.mu.RUnlock()
	if !ok || conn == nil {
		return
	}
	var d byte
	if down {
		d = 1
	}
	var msg [8]byte
	msg[0] = 4
	msg[1] = d
	binary.BigEndian.PutUint32(msg[4:8], keysym)
	v.writeMu.Lock()
	_, _ = conn.Write(msg[:])
	v.writeMu.Unlock()
}

func (v *VNCSession) SendText(text string) {
	for _, r := range text {
		ks := uint32(r)
		v.SendKey(ks, true)
		v.SendKey(ks, false)
	}
}

func reverseBitsByte(b byte) byte {
	var r byte
	for i := 0; i < 8; i++ {
		r = (r << 1) | (b & 1)
		b >>= 1
	}
	return r
}

func vncEncryptChallenge(password string, challenge []byte) ([]byte, error) {
	var key [8]byte
	for i := 0; i < 8 && i < len(password); i++ {
		key[i] = reverseBitsByte(password[i])
	}
	block, err := des.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	out := make([]byte, 16)
	block.Encrypt(out[0:8], challenge[0:8])
	block.Encrypt(out[8:16], challenge[8:16])
	return out, nil
}

func (v *VNCSession) run(ctx context.Context, host string, port int, password string, bind SourceBinding) {
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	conn, err := MakeTCPDialer(bind, 10*time.Second, 0).DialContext(ctx, "tcp4", addr)
	if err != nil {
		v.setStatus(i18n.T("Ошибка подключения VNC: ", "VNC connection error: ") + err.Error())
		return
	}
	v.mu.Lock()
	v.conn = conn
	v.mu.Unlock()
	defer v.Disconnect()

	rd := bufio.NewReaderSize(conn, 128*1024)

	// 1. ProtocolVersion handshake (12 bytes: "RFB 003.008\n")
	verBuf := make([]byte, 12)
	if _, err := io.ReadFull(rd, verBuf); err != nil {
		v.setStatus("RFB handshake error: " + err.Error())
		return
	}
	srvVer := string(verBuf)
	use38 := strings.Contains(srvVer, "003.008")
	if use38 {
		_, _ = conn.Write([]byte("RFB 003.008\n"))
	} else {
		_, _ = conn.Write([]byte("RFB 003.003\n"))
	}

	// 2. Security negotiation (None=1 or VNCAuth=2)
	var chosenSec byte
	if use38 {
		nSec, err := rd.ReadByte()
		if err != nil || nSec == 0 {
			v.setStatus(i18n.T("VNC сервер отклонил подключение", "VNC server rejected the connection"))
			return
		}
		secTypes := make([]byte, nSec)
		if _, err := io.ReadFull(rd, secTypes); err != nil {
			v.setStatus("RFB security read error: " + err.Error())
			return
		}
		for _, s := range secTypes {
			if s == 1 {
				chosenSec = 1
				break
			}
			if s == 2 {
				chosenSec = 2
			}
		}
		if chosenSec == 0 {
			v.setStatus(i18n.Tf("VNC требует неподдерживаемый тип авторизации (доступны: %v; включите VNC Password на сервере)", "VNC requires unsupported auth type (offered: %v; enable VNC Password on the server)", secTypes))
			return
		}
		_, _ = conn.Write([]byte{chosenSec})
	} else {
		var sec33 uint32
		if err := binary.Read(rd, binary.BigEndian, &sec33); err != nil {
			v.setStatus("RFB 3.3 auth error: " + err.Error())
			return
		}
		chosenSec = byte(sec33)
	}

	if chosenSec == 2 {
		challenge := make([]byte, 16)
		if _, err := io.ReadFull(rd, challenge); err != nil {
			v.setStatus("VNC challenge error: " + err.Error())
			return
		}
		resp, err := vncEncryptChallenge(password, challenge)
		if err != nil {
			v.setStatus("DES error: " + err.Error())
			return
		}
		_, _ = conn.Write(resp)
	}

	if use38 || chosenSec == 2 {
		var secRes uint32
		if err := binary.Read(rd, binary.BigEndian, &secRes); err != nil || secRes != 0 {
			v.setStatus(i18n.T("VNC авторизация не пройдена (проверьте пароль)", "VNC authentication failed (check password)"))
			return
		}
	}

	// 3. ClientInit (shared = 1)
	_, _ = conn.Write([]byte{1})

	// 4. ServerInit
	var srvInit struct {
		Width   uint16
		Height  uint16
		PF      [16]byte
		NameLen uint32
	}
	if err := binary.Read(rd, binary.BigEndian, &srvInit); err != nil {
		v.setStatus("VNC ServerInit error: " + err.Error())
		return
	}
	nameBytes := make([]byte, srvInit.NameLen)
	if srvInit.NameLen > 0 && srvInit.NameLen < 4096 {
		_, _ = io.ReadFull(rd, nameBytes)
	}

	w, h := int(srvInit.Width), int(srvInit.Height)
	if w <= 0 || h <= 0 || w > 8192 || h > 8192 {
		v.setStatus(i18n.T("Некорректный размер экрана VNC", "Invalid VNC framebuffer dimensions"))
		return
	}

	fb := image.NewRGBA(image.Rect(0, 0, w, h))
	for i := 3; i < len(fb.Pix); i += 4 {
		fb.Pix[i] = 255
	}

	v.mu.Lock()
	v.width = w
	v.height = h
	v.desktopName = string(nameBytes)
	v.fb = fb
	v.connected = true
	v.status = fmt.Sprintf("VNC: %s (%dx%d)", v.desktopName, w, h)
	v.mu.Unlock()
	v.notify()

	// 5. SetPixelFormat: 32bpp, 24 depth, little-endian, true-color, R@0, G@8, B@16 (matches Go image.RGBA!)
	pfMsg := []byte{
		0, 0, 0, 0,
		32, 24, 0, 1,
		0, 255, 0, 255, 0, 255,
		0, 8, 16,
		0, 0, 0,
	}
	_, _ = conn.Write(pfMsg)

	// 6. SetEncodings: Raw (0) + CopyRect (1)
	var encBuf bytes.Buffer
	encBuf.Write([]byte{2, 0})
	_ = binary.Write(&encBuf, binary.BigEndian, uint16(2))
	_ = binary.Write(&encBuf, binary.BigEndian, int32(1)) // CopyRect
	_ = binary.Write(&encBuf, binary.BigEndian, int32(0)) // Raw
	_, _ = conn.Write(encBuf.Bytes())

	sendFBReq := func(inc byte) error {
		var req [10]byte
		req[0] = 3
		req[1] = inc
		binary.BigEndian.PutUint16(req[6:8], uint16(w))
		binary.BigEndian.PutUint16(req[8:10], uint16(h))
		v.writeMu.Lock()
		_, wErr := conn.Write(req[:])
		v.writeMu.Unlock()
		return wErr
	}

	if err := sendFBReq(0); err != nil {
		return
	}

	// 7. FramebufferUpdate loop
	for ctx.Err() == nil {
		msgType, err := rd.ReadByte()
		if err != nil {
			return
		}
		switch msgType {
		case 0: // FramebufferUpdate
			_, _ = rd.ReadByte() // pad
			var numRects uint16
			if err := binary.Read(rd, binary.BigEndian, &numRects); err != nil {
				return
			}
			for r := 0; r < int(numRects); r++ {
				var hdr struct {
					X, Y, W, H uint16
					Enc        int32
				}
				if err := binary.Read(rd, binary.BigEndian, &hdr); err != nil {
					return
				}
				rx, ry, rw, rh := int(hdr.X), int(hdr.Y), int(hdr.W), int(hdr.H)
				switch hdr.Enc {
				case 0: // Raw
					raw := make([]byte, rw*rh*4)
					if _, err := io.ReadFull(rd, raw); err != nil {
						return
					}
					v.mu.Lock()
					for py := 0; py < rh && ry+py < h; py++ {
						srcOff := py * rw * 4
						dstOff := ((ry+py)*w + rx) * 4
						copyLen := rw * 4
						if rx+rw > w {
							copyLen = (w - rx) * 4
						}
						if copyLen > 0 {
							copy(v.fb.Pix[dstOff:dstOff+copyLen], raw[srcOff:srcOff+copyLen])
							for a := dstOff + 3; a < dstOff+copyLen; a += 4 {
								v.fb.Pix[a] = 255
							}
						}
					}
					v.fbVersion++
					v.mu.Unlock()
				case 1: // CopyRect
					var srcX, srcY uint16
					if err := binary.Read(rd, binary.BigEndian, &srcX); err != nil {
						return
					}
					if err := binary.Read(rd, binary.BigEndian, &srcY); err != nil {
						return
					}
					v.mu.Lock()
					tmp := image.NewRGBA(image.Rect(0, 0, rw, rh))
					for py := 0; py < rh; py++ {
						for px := 0; px < rw; px++ {
							sx, sy := int(srcX)+px, int(srcY)+py
							if sx < w && sy < h {
								tmp.SetRGBA(px, py, v.fb.RGBAAt(sx, sy))
							}
						}
					}
					for py := 0; py < rh && ry+py < h; py++ {
						for px := 0; px < rw && rx+px < w; px++ {
							v.fb.SetRGBA(rx+px, ry+py, tmp.RGBAAt(px, py))
						}
					}
					v.fbVersion++
					v.mu.Unlock()
				default:
					return
				}
			}
			v.notify()
			// Pace refresh at ~10 FPS to keep CPU/bandwidth super gentle
			select {
			case <-ctx.Done():
				return
			case <-time.After(100 * time.Millisecond):
			}
			if err := sendFBReq(1); err != nil {
				return
			}
		case 1: // SetColourMapEntries (skip)
			var skip [5]byte
			_, _ = io.ReadFull(rd, skip[:])
			cnt := binary.BigEndian.Uint16(skip[3:5])
			_, _ = io.CopyN(io.Discard, rd, int64(cnt)*6)
		case 2: // Bell
		case 3: // ServerCutText (skip)
			var skip [7]byte
			_, _ = io.ReadFull(rd, skip[:])
			ln := binary.BigEndian.Uint32(skip[3:7])
			_, _ = io.CopyN(io.Discard, rd, int64(ln))
		default:
			return
		}
	}
}

// Guard unused color import
var _ = color.RGBA{}
