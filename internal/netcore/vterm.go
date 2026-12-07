package netcore

import (
	"image/color"
	"strconv"
	"strings"
	"sync"
)

// TermCell represents one character cell in the VT100/ANSI terminal screen grid.
type TermCell struct {
	Ch      rune
	Fg      color.NRGBA
	Bg      color.NRGBA
	Bold    bool
	Inverse bool
}

// MouseMode indicates which xterm mouse reporting protocol the remote app requested.
type MouseMode int

const (
	MouseNone        MouseMode = iota // Local PuTTY selection / scrollback
	MouseX10                          // ?9h   — button press only
	MouseNormal                       // ?1000h — button press, release & wheel
	MouseButtonEvent                  // ?1002h — press, drag while held, release & wheel
	MouseAnyEvent                     // ?1003h — all motion, press, release & wheel
)

// TermSnapshot is an immutable frame of the terminal grid for UI rendering.
type TermSnapshot struct {
	Cols           int
	Rows           int
	CurX           int
	CurY           int
	CursorShow     bool
	Title          string
	Lines          [][]TermCell // visible viewport lines (scrollback + screen)
	ScrollMax      int
	ScrollOff      int
	AltScreen      bool
	AppCursorKeys  bool      // DECCKM (?1h): arrows/Home/End send SS3 (\x1bOA..) instead of CSI (\x1b[A..)
	MouseMode      MouseMode // Active xterm mouse reporting mode (?1000/?1002/?1003)
	MouseSGR       bool      // SGR extended mouse coordinates (?1006h)
	BracketedPaste bool      // Bracketed paste mode (?2004h)
}

// Apple Terminal / macOS Liquid Glass Dark ANSI 16-color palette
var ansi16Colors = [16]color.NRGBA{
	{R: 0x1C, G: 0x1C, B: 0x1E, A: 0xFF}, // 0 Black
	{R: 0xFF, G: 0x45, B: 0x3A, A: 0xFF}, // 1 Red
	{R: 0x30, G: 0xD1, B: 0x58, A: 0xFF}, // 2 Green
	{R: 0xFF, G: 0xD6, B: 0x0A, A: 0xFF}, // 3 Yellow
	{R: 0x0A, G: 0x84, B: 0xFF, A: 0xFF}, // 4 Blue
	{R: 0xBF, G: 0x5A, B: 0xF2, A: 0xFF}, // 5 Magenta
	{R: 0x64, G: 0xD2, B: 0xFF, A: 0xFF}, // 6 Cyan
	{R: 0xE5, G: 0xE5, B: 0xEA, A: 0xFF}, // 7 White
	{R: 0x63, G: 0x63, B: 0x66, A: 0xFF}, // 8 Bright Black
	{R: 0xFF, G: 0x69, B: 0x61, A: 0xFF}, // 9 Bright Red
	{R: 0x5E, G: 0xE8, B: 0x7A, A: 0xFF}, // 10 Bright Green
	{R: 0xFF, G: 0xE6, B: 0x5A, A: 0xFF}, // 11 Bright Yellow
	{R: 0x40, G: 0x9C, B: 0xFF, A: 0xFF}, // 12 Bright Blue
	{R: 0xDA, G: 0x8F, B: 0xFF, A: 0xFF}, // 13 Bright Magenta
	{R: 0x8C, G: 0xE2, B: 0xFF, A: 0xFF}, // 14 Bright Cyan
	{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF}, // 15 Bright White
}

var (
	TermDefaultFg = color.NRGBA{R: 0xF2, G: 0xF2, B: 0xF7, A: 0xFF}
	TermDefaultBg = color.NRGBA{R: 0x11, G: 0x12, B: 0x15, A: 0xFF}
)

func ansi256Color(idx int) color.NRGBA {
	if idx < 0 {
		return TermDefaultFg
	}
	if idx < 16 {
		return ansi16Colors[idx]
	}
	if idx < 232 {
		n := idx - 16
		r := (n / 36) % 6
		g := (n / 6) % 6
		b := n % 6
		step := func(v int) uint8 {
			if v == 0 {
				return 0
			}
			return uint8(55 + v*40)
		}
		return color.NRGBA{R: step(r), G: step(g), B: step(b), A: 0xFF}
	}
	gray := uint8(8 + (idx-232)*10)
	return color.NRGBA{R: gray, G: gray, B: gray, A: 0xFF}
}

type parseState int

const (
	stGround parseState = iota
	stEsc
	stCSI
	stOSC
	stCharset
)

// VTerm is a thread-safe VT100 / xterm-256color terminal emulator supporting
// interactive shells, colors, cursor motion, scrollback, and alternate screen (vim/nano/htop/mc).
type VTerm struct {
	mu sync.Mutex

	cols int
	rows int

	grid       [][]TermCell
	altGrid    [][]TermCell
	scrollback [][]TermCell
	maxScroll  int
	scrollOff  int

	altScreen      bool
	curX           int
	curY           int
	savedX         int
	savedY         int
	altSavedX      int
	altSavedY      int
	scrollTop      int
	scrollBot      int
	cursorShow     bool
	wrapNext       bool
	appCursorKeys  bool
	mouseMode      MouseMode
	mouseSGR       bool
	bracketedPaste bool
	g0DEC          bool // DEC Special Graphics line drawing charset (ESC ( 0)
	charsetTarget  byte
	lastRune       rune

	curFg   color.NRGBA
	curBg   color.NRGBA
	bold    bool
	dim     bool
	inverse bool

	state   parseState
	csiBuf  strings.Builder
	oscBuf  strings.Builder
	oscEsc  bool
	title   string
	utf8Buf []byte
	onReply func([]byte)
}

// NewVTerm creates a new VT100 terminal screen of cols x rows.
func NewVTerm(cols, rows int) *VTerm {
	if cols < 20 {
		cols = 80
	}
	if rows < 8 {
		rows = 24
	}
	v := &VTerm{
		cols:       cols,
		rows:       rows,
		maxScroll:  1500,
		scrollTop:  0,
		scrollBot:  rows - 1,
		cursorShow: true,
		curFg:      TermDefaultFg,
		curBg:      TermDefaultBg,
	}
	v.grid = makeGrid(cols, rows)
	return v
}

func blankCell() TermCell {
	return TermCell{Ch: ' ', Fg: TermDefaultFg, Bg: TermDefaultBg}
}

// eraseCell returns a blank cell painted with the current SGR background color (xterm BCE).
func (v *VTerm) eraseCell() TermCell {
	return TermCell{Ch: ' ', Fg: v.curFg, Bg: v.curBg}
}

func makeRowWith(cols int, fill TermCell) []TermCell {
	row := make([]TermCell, cols)
	for i := range row {
		row[i] = fill
	}
	return row
}

func makeRow(cols int) []TermCell {
	return makeRowWith(cols, blankCell())
}

// SetReplyHandler registers a callback used to send terminal query responses (e.g. CSI 6n / CSI c) back to SSH.
func (v *VTerm) SetReplyHandler(fn func([]byte)) {
	v.mu.Lock()
	v.onReply = fn
	v.mu.Unlock()
}

// ResetModes resets transient interactive modes (DECCKM, mouse reporting, bracketed paste, alt screen)
// so a dropped session never leaves the console stuck in application mouse/cursor mode.
func (v *VTerm) ResetModes() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.appCursorKeys = false
	v.mouseMode = MouseNone
	v.mouseSGR = false
	v.bracketedPaste = false
	v.g0DEC = false
	v.cursorShow = true
	if v.altScreen {
		v.leaveAltScreen()
	}
}

func makeGrid(cols, rows int) [][]TermCell {
	g := make([][]TermCell, rows)
	for y := 0; y < rows; y++ {
		g[y] = makeRow(cols)
	}
	return g
}

// Resize adjusts the terminal viewport grid dimensions cleanly.
func (v *VTerm) Resize(cols, rows int) bool {
	if cols < 20 {
		cols = 20
	}
	if rows < 6 {
		rows = 6
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if cols == v.cols && rows == v.rows {
		return false
	}

	newGrid := makeGrid(cols, rows)
	copyRows := rows
	if len(v.grid) < copyRows {
		copyRows = len(v.grid)
	}
	for y := 0; y < copyRows; y++ {
		copyCols := cols
		if len(v.grid[y]) < copyCols {
			copyCols = len(v.grid[y])
		}
		copy(newGrid[y][:copyCols], v.grid[y][:copyCols])
	}
	v.grid = newGrid
	if v.altGrid != nil {
		newAlt := makeGrid(cols, rows)
		cR := rows
		if len(v.altGrid) < cR {
			cR = len(v.altGrid)
		}
		for y := 0; y < cR; y++ {
			cC := cols
			if len(v.altGrid[y]) < cC {
				cC = len(v.altGrid[y])
			}
			copy(newAlt[y][:cC], v.altGrid[y][:cC])
		}
		v.altGrid = newAlt
	}
	v.cols = cols
	v.rows = rows
	v.scrollTop = 0
	v.scrollBot = rows - 1
	if v.curX >= cols {
		v.curX = cols - 1
	}
	if v.curY >= rows {
		v.curY = rows - 1
	}
	v.wrapNext = false
	return true
}

// Clear resets the screen and scrollback cleanly.
func (v *VTerm) Clear() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.grid = makeGrid(v.cols, v.rows)
	v.altGrid = nil
	v.altScreen = false
	v.scrollback = nil
	v.scrollOff = 0
	v.curX = 0
	v.curY = 0
	v.scrollTop = 0
	v.scrollBot = v.rows - 1
	v.wrapNext = false
	v.appCursorKeys = false
	v.mouseMode = MouseNone
	v.mouseSGR = false
	v.bracketedPaste = false
	v.g0DEC = false
	v.cursorShow = true
	v.curFg = TermDefaultFg
	v.curBg = TermDefaultBg
	v.bold = false
	v.dim = false
	v.inverse = false
}

// Scroll adjusts the scrollback offset (positive = scroll up into history, negative = down toward live).
func (v *VTerm) Scroll(delta int) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.altScreen {
		v.scrollOff = 0
		return
	}
	v.scrollOff += delta
	if v.scrollOff < 0 {
		v.scrollOff = 0
	}
	if v.scrollOff > len(v.scrollback) {
		v.scrollOff = len(v.scrollback)
	}
}

// ScrollToBottom jumps back to the live cursor viewport.
func (v *VTerm) ScrollToBottom() {
	v.mu.Lock()
	v.scrollOff = 0
	v.mu.Unlock()
}

// PlainText exports visible screen + scrollback as plain UTF-8 text for clipboard copy.
func (v *VTerm) PlainText() string {
	v.mu.Lock()
	defer v.mu.Unlock()
	var b strings.Builder
	writeRow := func(row []TermCell) {
		var lb strings.Builder
		for _, c := range row {
			ch := c.Ch
			if ch == 0 {
				ch = ' '
			}
			lb.WriteRune(ch)
		}
		b.WriteString(strings.TrimRight(lb.String(), " "))
		b.WriteByte('\n')
	}
	for _, r := range v.scrollback {
		writeRow(r)
	}
	for _, r := range v.grid {
		writeRow(r)
	}
	return strings.TrimRight(b.String(), "\n")
}

// Snapshot returns a thread-safe copy of the currently visible rows and cursor state.
func (v *VTerm) Snapshot() TermSnapshot {
	v.mu.Lock()
	defer v.mu.Unlock()

	off := v.scrollOff
	if v.altScreen {
		off = 0
	}
	if off > len(v.scrollback) {
		off = len(v.scrollback)
	}

	lines := make([][]TermCell, v.rows)
	sbLen := len(v.scrollback)
	for y := 0; y < v.rows; y++ {
		idx := sbLen - off + y
		var src []TermCell
		if idx < sbLen {
			src = v.scrollback[idx]
		} else {
			gy := idx - sbLen
			if gy >= 0 && gy < len(v.grid) {
				src = v.grid[gy]
			}
		}
		rowCopy := makeRow(v.cols)
		if src != nil {
			n := len(src)
			if n > v.cols {
				n = v.cols
			}
			copy(rowCopy[:n], src[:n])
		}
		lines[y] = rowCopy
	}

	curY := v.curY + off
	return TermSnapshot{
		Cols:           v.cols,
		Rows:           v.rows,
		CurX:           v.curX,
		CurY:           curY,
		CursorShow:     v.cursorShow && off == 0,
		Title:          v.title,
		Lines:          lines,
		ScrollMax:      sbLen,
		ScrollOff:      off,
		AltScreen:      v.altScreen,
		AppCursorKeys:  v.appCursorKeys,
		MouseMode:      v.mouseMode,
		MouseSGR:       v.mouseSGR,
		BracketedPaste: v.bracketedPaste,
	}
}

// Write feeds raw UTF-8 / VT100 bytes from the remote SSH server into the terminal state machine.
func (v *VTerm) Write(data []byte) {
	v.mu.Lock()
	defer v.mu.Unlock()

	// Append to any incomplete UTF-8 lead bytes from previous chunk
	if len(v.utf8Buf) > 0 {
		data = append(v.utf8Buf, data...)
		v.utf8Buf = nil
	}

	i := 0
	for i < len(data) {
		b := data[i]
		if v.state != stGround {
			v.handleEscapeByte(b)
			i++
			continue
		}

		// Control bytes
		if b < 0x20 || b == 0x7F {
			v.handleControlByte(b)
			i++
			continue
		}

		// Single-byte ASCII printable
		if b < 0x80 {
			v.putRune(rune(b))
			i++
			continue
		}

		// Decode multi-byte UTF-8 sequence safely
		need := utf8SeqLen(b)
		if i+need > len(data) {
			v.utf8Buf = append([]byte(nil), data[i:]...)
			return
		}
		r := decodeUTF8(data[i : i+need])
		v.putRune(r)
		i += need
	}
}

func utf8SeqLen(b byte) int {
	switch {
	case b&0xE0 == 0xC0:
		return 2
	case b&0xF0 == 0xE0:
		return 3
	case b&0xF8 == 0xF0:
		return 4
	default:
		return 1
	}
}

func decodeUTF8(seq []byte) rune {
	s := string(seq)
	for _, r := range s {
		return r
	}
	return ' '
}

func (v *VTerm) handleControlByte(b byte) {
	switch b {
	case 0x1B: // ESC
		v.state = stEsc
	case '\r':
		v.curX = 0
		v.wrapNext = false
	case '\n', '\v', '\f':
		v.lineFeed()
		v.wrapNext = false
	case '\b':
		if v.curX > 0 {
			v.curX--
		}
		v.wrapNext = false
	case '\t':
		nextTab := ((v.curX / 8) + 1) * 8
		if nextTab >= v.cols {
			nextTab = v.cols - 1
		}
		v.curX = nextTab
		v.wrapNext = false
	case 0x07: // BEL
	}
}

func (v *VTerm) handleEscapeByte(b byte) {
	switch v.state {
	case stEsc:
		switch b {
		case '[':
			v.state = stCSI
			v.csiBuf.Reset()
		case ']':
			v.state = stOSC
			v.oscBuf.Reset()
			v.oscEsc = false
		case '(', ')', '*', '+':
			v.charsetTarget = b
			v.state = stCharset
		case '=', '>': // DECKPAM / DECKPNM application/normal keypad
			v.state = stGround
		case '7': // DECSC save cursor
			v.savedX, v.savedY = v.curX, v.curY
			v.state = stGround
		case '8': // DECRC restore cursor
			v.curX, v.curY = v.savedX, v.savedY
			v.clampCursor()
			v.state = stGround
		case 'M': // RI reverse index (scroll down)
			if v.curY == v.scrollTop {
				v.scrollDownRegion(1)
			} else if v.curY > 0 {
				v.curY--
			}
			v.state = stGround
		case 'D': // IND index
			v.lineFeed()
			v.state = stGround
		case 'E': // NEL next line
			v.curX = 0
			v.lineFeed()
			v.state = stGround
		case 'c': // RIS full reset
			v.grid = makeGrid(v.cols, v.rows)
			v.altGrid = nil
			v.altScreen = false
			v.curX, v.curY = 0, 0
			v.curFg, v.curBg = TermDefaultFg, TermDefaultBg
			v.bold, v.dim, v.inverse = false, false, false
			v.appCursorKeys = false
			v.mouseMode = MouseNone
			v.mouseSGR = false
			v.bracketedPaste = false
			v.g0DEC = false
			v.cursorShow = true
			v.scrollTop, v.scrollBot = 0, v.rows-1
			v.state = stGround
		default:
			v.state = stGround
		}

	case stCharset:
		if v.charsetTarget == '(' {
			v.g0DEC = (b == '0')
		}
		v.state = stGround

	case stOSC:
		if b == 0x07 { // BEL terminates OSC
			v.applyOSC(v.oscBuf.String())
			v.state = stGround
			return
		}
		if v.oscEsc && b == '\\' { // ST (ESC \) terminates OSC
			s := v.oscBuf.String()
			if len(s) > 0 {
				s = s[:len(s)-1]
			}
			v.applyOSC(s)
			v.state = stGround
			return
		}
		v.oscEsc = (b == 0x1B)
		if v.oscBuf.Len() < 512 {
			v.oscBuf.WriteByte(b)
		}

	case stCSI:
		if b >= 0x40 && b <= 0x7E {
			v.execCSI(v.csiBuf.String(), b)
			v.state = stGround
		} else if v.csiBuf.Len() < 128 {
			v.csiBuf.WriteByte(b)
		}
	}
}

func (v *VTerm) applyOSC(raw string) {
	if semi := strings.IndexByte(raw, ';'); semi >= 0 {
		code := raw[:semi]
		if code == "0" || code == "2" {
			v.title = raw[semi+1:]
		}
	}
}

// decSpecialGraphics maps DEC Special Graphics (ESC ( 0) box-drawing chars to Unicode.
var decSpecialGraphics = map[rune]rune{
	'`': '◆', 'a': '▒', 'f': '°', 'g': '±',
	'j': '┘', 'k': '┐', 'l': '┌', 'm': '└', 'n': '┼',
	'o': '⎺', 'p': '⎻', 'q': '─', 'r': '⎼', 's': '⎽',
	't': '├', 'u': '┤', 'v': '┴', 'w': '┬', 'x': '│',
	'y': '≤', 'z': '≥', '{': 'π', '|': '≠', '}': '£', '~': '·',
}

func (v *VTerm) putRune(r rune) {
	if v.g0DEC {
		if mapped, ok := decSpecialGraphics[r]; ok {
			r = mapped
		}
	}
	v.lastRune = r
	if v.wrapNext {
		v.curX = 0
		v.lineFeed()
		v.wrapNext = false
	}
	v.clampCursor()
	fg := v.curFg
	if v.dim {
		fg = color.NRGBA{
			R: uint8(int(fg.R) * 2 / 3),
			G: uint8(int(fg.G) * 2 / 3),
			B: uint8(int(fg.B) * 2 / 3),
			A: fg.A,
		}
	}
	v.grid[v.curY][v.curX] = TermCell{
		Ch:      r,
		Fg:      fg,
		Bg:      v.curBg,
		Bold:    v.bold,
		Inverse: v.inverse,
	}
	if v.curX+1 >= v.cols {
		v.wrapNext = true
	} else {
		v.curX++
	}
}

func (v *VTerm) clampCursor() {
	if v.curX < 0 {
		v.curX = 0
	}
	if v.curX >= v.cols {
		v.curX = v.cols - 1
	}
	if v.curY < 0 {
		v.curY = 0
	}
	if v.curY >= v.rows {
		v.curY = v.rows - 1
	}
}

func (v *VTerm) lineFeed() {
	if v.curY == v.scrollBot {
		v.scrollUpRegion(1)
	} else if v.curY < v.rows-1 {
		v.curY++
	}
}

func (v *VTerm) scrollUpRegion(n int) {
	if n <= 0 {
		return
	}
	top, bot := v.scrollTop, v.scrollBot
	if top < 0 {
		top = 0
	}
	if bot >= v.rows {
		bot = v.rows - 1
	}
	if top > bot {
		return
	}
	for k := 0; k < n; k++ {
		if !v.altScreen && top == 0 && bot == v.rows-1 {
			v.scrollback = append(v.scrollback, v.grid[0])
			if len(v.scrollback) > v.maxScroll {
				v.scrollback = v.scrollback[len(v.scrollback)-v.maxScroll:]
			}
		}
		for y := top; y < bot; y++ {
			v.grid[y] = v.grid[y+1]
		}
		v.grid[bot] = makeRowWith(v.cols, v.eraseCell())
	}
}

func (v *VTerm) scrollDownRegion(n int) {
	if n <= 0 {
		return
	}
	top, bot := v.scrollTop, v.scrollBot
	if top < 0 {
		top = 0
	}
	if bot >= v.rows {
		bot = v.rows - 1
	}
	for k := 0; k < n; k++ {
		for y := bot; y > top; y-- {
			v.grid[y] = v.grid[y-1]
		}
		v.grid[top] = makeRowWith(v.cols, v.eraseCell())
	}
}

func (v *VTerm) execCSI(paramStr string, cmd byte) {
	private := false
	if strings.HasPrefix(paramStr, "?") {
		private = true
		paramStr = paramStr[1:]
	}
	// Strip intermediate bytes like '>' or '!'
	paramStr = strings.TrimLeft(paramStr, ">!=")

	var params []int
	if paramStr != "" {
		for _, tok := range strings.Split(paramStr, ";") {
			n, _ := strconv.Atoi(tok)
			params = append(params, n)
		}
	}
	pAt := func(idx, def int) int {
		if idx < len(params) && params[idx] > 0 {
			return params[idx]
		}
		return def
	}
	pZero := func(idx int) int {
		if idx < len(params) {
			return params[idx]
		}
		return 0
	}

	if private {
		switch cmd {
		case 'h': // DECSET
			for _, p := range params {
				switch p {
				case 1: // DECCKM — Application Cursor Keys (required for htop/mc/vim/nano arrows!)
					v.appCursorKeys = true
				case 9:
					v.mouseMode = MouseX10
				case 25:
					v.cursorShow = true
				case 1000:
					v.mouseMode = MouseNormal
				case 1002:
					v.mouseMode = MouseButtonEvent
				case 1003:
					v.mouseMode = MouseAnyEvent
				case 1006:
					v.mouseSGR = true
				case 1048:
					v.savedX, v.savedY = v.curX, v.curY
				case 1049, 1047, 47:
					v.enterAltScreen()
				case 2004:
					v.bracketedPaste = true
				}
			}
		case 'l': // DECRST
			for _, p := range params {
				switch p {
				case 1:
					v.appCursorKeys = false
				case 9:
					if v.mouseMode == MouseX10 {
						v.mouseMode = MouseNone
					}
				case 25:
					v.cursorShow = false
				case 1000:
					if v.mouseMode == MouseNormal {
						v.mouseMode = MouseNone
					}
				case 1002:
					if v.mouseMode == MouseButtonEvent {
						v.mouseMode = MouseNone
					}
				case 1003:
					if v.mouseMode == MouseAnyEvent {
						v.mouseMode = MouseNone
					}
				case 1006:
					v.mouseSGR = false
				case 1048:
					v.curX, v.curY = v.savedX, v.savedY
					v.clampCursor()
				case 1049, 1047, 47:
					v.leaveAltScreen()
				case 2004:
					v.bracketedPaste = false
				}
			}
		}
		return
	}

	v.wrapNext = false
	switch cmd {
	case 'A': // CUU
		v.curY -= pAt(0, 1)
		v.clampCursor()
	case 'B', 'e': // CUD
		v.curY += pAt(0, 1)
		v.clampCursor()
	case 'C', 'a': // CUF
		v.curX += pAt(0, 1)
		v.clampCursor()
	case 'D': // CUB
		v.curX -= pAt(0, 1)
		v.clampCursor()
	case 'E': // CNL
		v.curX = 0
		v.curY += pAt(0, 1)
		v.clampCursor()
	case 'F': // CPL
		v.curX = 0
		v.curY -= pAt(0, 1)
		v.clampCursor()
	case 'G', '`': // CHA
		v.curX = pAt(0, 1) - 1
		v.clampCursor()
	case 'd': // VPA
		v.curY = pAt(0, 1) - 1
		v.clampCursor()
	case 'H', 'f': // CUP
		v.curY = pAt(0, 1) - 1
		v.curX = pAt(1, 1) - 1
		v.clampCursor()
	case 'b': // REP Repeat preceding graphic character (heavily used by modern ncurses / htop!)
		if v.lastRune != 0 {
			n := pAt(0, 1)
			if n > v.cols*2 {
				n = v.cols * 2
			}
			ch := v.lastRune
			for k := 0; k < n; k++ {
				v.putRune(ch)
			}
		}
	case 'c': // DA Primary Device Attributes
		if pZero(0) == 0 && v.onReply != nil {
			go v.onReply([]byte("\x1b[?62;c"))
		}
	case 'n': // DSR Device Status Report
		if v.onReply != nil {
			switch pZero(0) {
			case 5:
				go v.onReply([]byte("\x1b[0n"))
			case 6:
				resp := "\x1b[" + strconv.Itoa(v.curY+1) + ";" + strconv.Itoa(v.curX+1) + "R"
				go v.onReply([]byte(resp))
			}
		}
	case 'J': // ED Erase Display (xterm BCE — respects current background color)
		mode := pZero(0)
		b := v.eraseCell()
		switch mode {
		case 0: // cursor to end
			for x := v.curX; x < v.cols; x++ {
				v.grid[v.curY][x] = b
			}
			for y := v.curY + 1; y < v.rows; y++ {
				v.grid[y] = makeRowWith(v.cols, b)
			}
		case 1: // start to cursor
			for y := 0; y < v.curY; y++ {
				v.grid[y] = makeRowWith(v.cols, b)
			}
			for x := 0; x <= v.curX && x < v.cols; x++ {
				v.grid[v.curY][x] = b
			}
		case 2, 3: // entire screen
			for y := 0; y < v.rows; y++ {
				v.grid[y] = makeRowWith(v.cols, b)
			}
			if mode == 3 {
				v.scrollback = nil
			}
		}
	case 'K': // EL Erase Line (xterm BCE — lets htop/mc highlight bars span full width)
		mode := pZero(0)
		b := v.eraseCell()
		switch mode {
		case 0:
			for x := v.curX; x < v.cols; x++ {
				v.grid[v.curY][x] = b
			}
		case 1:
			for x := 0; x <= v.curX && x < v.cols; x++ {
				v.grid[v.curY][x] = b
			}
		case 2:
			v.grid[v.curY] = makeRowWith(v.cols, b)
		}
	case 'X': // ECH Erase Chars
		n := pAt(0, 1)
		b := v.eraseCell()
		for x := v.curX; x < v.curX+n && x < v.cols; x++ {
			v.grid[v.curY][x] = b
		}
	case 'P': // DCH Delete Chars
		n := pAt(0, 1)
		row := v.grid[v.curY]
		if v.curX+n < v.cols {
			copy(row[v.curX:], row[v.curX+n:])
		}
		b := v.eraseCell()
		start := v.cols - n
		if start < v.curX {
			start = v.curX
		}
		for x := start; x < v.cols; x++ {
			row[x] = b
		}
	case '@': // ICH Insert Chars
		n := pAt(0, 1)
		row := v.grid[v.curY]
		if v.curX+n < v.cols {
			copy(row[v.curX+n:], row[v.curX:v.cols-n])
		}
		b := v.eraseCell()
		for x := v.curX; x < v.curX+n && x < v.cols; x++ {
			row[x] = b
		}
	case 'L': // IL Insert Lines
		n := pAt(0, 1)
		oldTop := v.scrollTop
		v.scrollTop = v.curY
		v.scrollDownRegion(n)
		v.scrollTop = oldTop
	case 'M': // DL Delete Lines
		n := pAt(0, 1)
		oldTop := v.scrollTop
		v.scrollTop = v.curY
		v.scrollUpRegion(n)
		v.scrollTop = oldTop
	case 'S': // SU Scroll Up
		v.scrollUpRegion(pAt(0, 1))
	case 'T': // SD Scroll Down
		v.scrollDownRegion(pAt(0, 1))
	case 'r': // DECSTBM Scroll region
		top := pAt(0, 1) - 1
		bot := pAt(1, v.rows) - 1
		if top < 0 {
			top = 0
		}
		if bot >= v.rows {
			bot = v.rows - 1
		}
		if top < bot {
			v.scrollTop = top
			v.scrollBot = bot
		}
		v.curX, v.curY = 0, 0
	case 's':
		v.savedX, v.savedY = v.curX, v.curY
	case 'u':
		v.curX, v.curY = v.savedX, v.savedY
		v.clampCursor()
	case 'm': // SGR Graphics Attributes
		v.applySGR(params)
	}
}

func (v *VTerm) enterAltScreen() {
	if v.altScreen {
		return
	}
	v.altGrid = v.grid
	v.altSavedX, v.altSavedY = v.curX, v.curY
	v.grid = makeGrid(v.cols, v.rows)
	v.curX, v.curY = 0, 0
	v.scrollTop, v.scrollBot = 0, v.rows-1
	v.altScreen = true
}

func (v *VTerm) leaveAltScreen() {
	if !v.altScreen {
		return
	}
	if v.altGrid != nil {
		v.grid = v.altGrid
		v.altGrid = nil
	}
	v.curX, v.curY = v.altSavedX, v.altSavedY
	v.clampCursor()
	v.scrollTop, v.scrollBot = 0, v.rows-1
	v.altScreen = false
}

func (v *VTerm) applySGR(params []int) {
	if len(params) == 0 {
		params = []int{0}
	}
	for i := 0; i < len(params); i++ {
		code := params[i]
		switch {
		case code == 0:
			v.curFg = TermDefaultFg
			v.curBg = TermDefaultBg
			v.bold = false
			v.dim = false
			v.inverse = false
		case code == 1:
			v.bold = true
		case code == 2:
			v.dim = true
		case code == 22:
			v.bold = false
			v.dim = false
		case code == 7:
			v.inverse = true
		case code == 27:
			v.inverse = false
		case code >= 30 && code <= 37:
			idx := code - 30
			if v.bold {
				idx += 8
			}
			v.curFg = ansi16Colors[idx]
		case code == 39:
			v.curFg = TermDefaultFg
		case code >= 40 && code <= 47:
			v.curBg = ansi16Colors[code-40]
		case code == 49:
			v.curBg = TermDefaultBg
		case code >= 90 && code <= 97:
			v.curFg = ansi16Colors[code-90+8]
		case code >= 100 && code <= 107:
			v.curBg = ansi16Colors[code-100+8]
		case code == 38 || code == 48:
			isFg := code == 38
			if i+2 < len(params) && params[i+1] == 5 {
				col := ansi256Color(params[i+2])
				if isFg {
					v.curFg = col
				} else {
					v.curBg = col
				}
				i += 2
			} else if i+4 < len(params) && params[i+1] == 2 {
				col := color.NRGBA{
					R: uint8(params[i+2]),
					G: uint8(params[i+3]),
					B: uint8(params[i+4]),
					A: 0xFF,
				}
				if isFg {
					v.curFg = col
				} else {
					v.curBg = col
				}
				i += 4
			}
		}
	}
}
