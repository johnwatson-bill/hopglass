package ui

import (
	"fmt"
	"image"
	"image/color"
	"math"
	"strings"
	"time"

	"gioui.org/font"
	"gioui.org/io/event"
	"gioui.org/io/key"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/unit"

	"hopglass/internal/netcore"
	"hopglass/internal/platform"
)

type termPos struct {
	row int
	col int
}

// TerminalWidget renders a live, directly interactive VT100/ANSI terminal inside Gio.
// Features exact sub-pixel cell width alignment, DECCKM application cursor keys (htop/mc/vim/nano),
// xterm/SGR mouse reporting (click/drag/wheel inside htop/mc/vim), PuTTY-style select-to-copy
// (always available, or via Shift+drag inside mouse-aware apps), Right-Click paste with Bracketed Paste,
// and scrollback wheel support.
type TerminalWidget struct {
	tag        int
	focused    bool
	wantFocus  bool
	measured   bool
	cellWF     float32 // exact floating-point character advance width (prevents cumulative cursor drift!)
	lineH      int
	lastPxPerS float32

	// PuTTY-style local text selection state
	selecting    bool
	hasSelection bool
	selAnchor    termPos
	selEnd       termPos
	copiedUntil  time.Time

	// Remote xterm mouse tracking state (when app enabled ?9/?1000/?1002/?1003)
	mouseDownBtn  int // -1 = none, 0 = left, 1 = middle, 2 = right
	mouseLastCell termPos
}

// Focus requests keyboard focus on the next frame.
func (w *TerminalWidget) Focus() {
	w.wantFocus = true
}

func (w *TerminalWidget) measureCell(gtx C, th *Theme) (float32, int) {
	if w.measured && w.lastPxPerS == gtx.Metric.PxPerSp && w.cellWF > 0 && w.lineH > 0 {
		return w.cellWF, w.lineH
	}
	// Measure 100 monospace characters to eliminate integer rounding drift over long lines!
	const sampleN = 100
	sample := strings.Repeat("M", sampleN)
	m := op.Record(gtx.Ops)
	mg := gtx
	mg.Constraints = layout.Constraints{Max: image.Pt(4000, 100)}
	d := SingleLineMono(mg, th, unit.Sp(12.5), font.Normal, netcore.TermDefaultFg, sample)
	_ = m.Stop()

	cwf := float32(d.Size.X) / float32(sampleN)
	if cwf < 5.0 {
		cwf = float32(gtx.Sp(unit.Sp(7.5)))
	}
	lh := d.Size.Y + gtx.Dp(unit.Dp(2))
	if lh < 14 {
		lh = gtx.Sp(unit.Sp(17))
	}
	w.cellWF = cwf
	w.lineH = lh
	w.lastPxPerS = gtx.Metric.PxPerSp
	w.measured = true
	return cwf, lh
}

func (w *TerminalWidget) colToX(pad int, col int) int {
	return pad + int(math.Round(float64(col)*float64(w.cellWF)))
}

func (w *TerminalWidget) pointToCell(posX, posY float32, pad, cols, rows int) termPos {
	c := int(math.Floor(float64(posX-float32(pad)) / float64(w.cellWF)))
	r := int(math.Floor(float64(posY-float32(pad)) / float64(w.lineH)))
	if c < 0 {
		c = 0
	}
	if c >= cols {
		c = cols - 1
	}
	if r < 0 {
		r = 0
	}
	if r >= rows {
		r = rows - 1
	}
	return termPos{row: r, col: c}
}

func normalizeSelection(a, b termPos) (termPos, termPos) {
	if a.row > b.row || (a.row == b.row && a.col > b.col) {
		return b, a
	}
	return a, b
}

// extractSelectedText extracts plain UTF-8 text from visible terminal rows between start and end (inclusive).
func extractSelectedText(lines [][]netcore.TermCell, a, b termPos) string {
	start, end := normalizeSelection(a, b)
	if start.row < 0 {
		start.row = 0
	}
	if end.row >= len(lines) {
		end.row = len(lines) - 1
	}
	if start.row > end.row || len(lines) == 0 {
		return ""
	}
	var out strings.Builder
	for r := start.row; r <= end.row; r++ {
		row := lines[r]
		c0 := 0
		c1 := len(row) - 1
		if r == start.row {
			c0 = start.col
		}
		if r == end.row {
			c1 = end.col
		}
		if c0 < 0 {
			c0 = 0
		}
		if c1 >= len(row) {
			c1 = len(row) - 1
		}
		var lb strings.Builder
		for c := c0; c <= c1; c++ {
			ch := row[c].Ch
			if ch == 0 {
				ch = ' '
			}
			lb.WriteRune(ch)
		}
		lineStr := strings.TrimRight(lb.String(), " ")
		out.WriteString(lineStr)
		if r < end.row {
			out.WriteByte('\n')
		}
	}
	return out.String()
}

func pasteClipboardToSSH(sess *netcore.SSHSession, bracketed bool) {
	go func() {
		clipTxt, err := platform.ReadClipboard()
		if err != nil || clipTxt == "" {
			return
		}
		norm := strings.ReplaceAll(clipTxt, "\r\n", "\r")
		norm = strings.ReplaceAll(norm, "\n", "\r")
		if bracketed {
			sess.WriteInput([]byte("\x1b[200~" + norm + "\x1b[201~"))
			return
		}
		sess.WriteInput([]byte(norm))
	}()
}

// encodeXtermMouse encodes a mouse press, release, motion, or wheel event in SGR (?1006) or legacy X10 format.
// col and row are 1-based terminal cell coordinates.
// button: 0=Left, 1=Middle, 2=Right, 64=WheelUp, 65=WheelDown.
func encodeXtermMouse(button int, mods key.Modifiers, col, row int, sgr, release, motion bool) []byte {
	if col < 1 {
		col = 1
	}
	if row < 1 {
		row = 1
	}
	modBits := 0
	if mods.Contain(key.ModShift) {
		modBits |= 4
	}
	if mods.Contain(key.ModAlt) {
		modBits |= 8
	}
	if mods.Contain(key.ModCtrl) {
		modBits |= 16
	}
	cb := button | modBits
	if motion {
		cb |= 32
	}

	if sgr {
		suffix := byte('M')
		if release {
			suffix = 'm'
		}
		return []byte(fmt.Sprintf("\x1b[<%d;%d;%d%c", cb, col, row, suffix))
	}

	// Legacy X10 / Normal xterm encoding (coordinates clamped to 1..223)
	if release {
		cb = 3 | modBits
	}
	if col > 223 {
		col = 223
	}
	if row > 223 {
		row = 223
	}
	return []byte{0x1b, '[', 'M', byte(32 + cb), byte(32 + col), byte(32 + row)}
}

// Layout draws the interactive terminal canvas and processes keyboard, xterm mouse reporting,
// PuTTY selection, and RMB paste.
func (w *TerminalWidget) Layout(gtx C, th *Theme, sess *netcore.SSHSession, connected bool) D {
	p := th.Palette
	size := gtx.Constraints.Max
	if size.X < 120 || size.Y < 80 {
		return D{Size: size}
	}

	if !w.measured {
		w.mouseDownBtn = -1
	}

	pad := gtx.Dp(unit.Dp(12))
	cellWF, lineH := w.measureCell(gtx, th)
	cols := int(float32(size.X-pad*2) / cellWF)
	rows := (size.Y - pad*2) / lineH
	if cols < 20 {
		cols = 20
	}
	if rows < 6 {
		rows = 6
	}
	sess.Resize(cols, rows)

	// Grab current snapshot before handling events so DECCKM, mouse mode, and text selection read live state
	snap := sess.TermSnapshot()

	border := p.Border
	if w.focused {
		border = p.Accent
	}
	FillRoundedRect(gtx, size, unit.Dp(10), netcore.TermDefaultBg, border)

	r := gtx.Dp(unit.Dp(10))
	area := clip.RRect{Rect: image.Rectangle{Max: size}, NE: r, NW: r, SE: r, SW: r}.Push(gtx.Ops)
	event.Op(gtx.Ops, &w.tag)
	if connected && snap.MouseMode != netcore.MouseNone {
		pointer.CursorDefault.Add(gtx.Ops)
	} else {
		pointer.CursorText.Add(gtx.Ops)
	}

	if w.wantFocus {
		w.wantFocus = false
		gtx.Execute(key.FocusCmd{Tag: &w.tag})
	}

	// Pointer events:
	// - When remote app (htop/mc/vim/tmux) enabled xterm mouse mode AND Shift is NOT held:
	//     LMB/MMB/RMB press, release, drag, and mouse wheel are sent directly to the remote app!
	// - Otherwise (normal shell OR Shift held inside mouse-aware apps, just like PuTTY / Windows Terminal):
	//     LMB Press + Drag + Release => PuTTY selection & instant auto-copy to clipboard!
	//     RMB Press => instant Paste from Windows clipboard!
	//     Mouse Wheel => scrollback history (or Up/Down arrows in AltScreen like less/man)
	for {
		ev, ok := gtx.Event(pointer.Filter{
			Target:  &w.tag,
			Kinds:   pointer.Press | pointer.Drag | pointer.Release | pointer.Cancel | pointer.Scroll,
			ScrollY: pointer.ScrollRange{Min: -1000, Max: 1000},
		})
		if !ok {
			break
		}
		if pe, ok := ev.(pointer.Event); ok {
			appMouse := connected && snap.MouseMode != netcore.MouseNone && !pe.Modifiers.Contain(key.ModShift)
			cell := w.pointToCell(pe.Position.X, pe.Position.Y, pad, cols, rows)

			switch pe.Kind {
			case pointer.Press:
				gtx.Execute(key.FocusCmd{Tag: &w.tag})
				if appMouse {
					btn := -1
					switch {
					case pe.Buttons.Contain(pointer.ButtonPrimary):
						btn = 0
					case pe.Buttons.Contain(pointer.ButtonTertiary):
						btn = 1
					case pe.Buttons.Contain(pointer.ButtonSecondary):
						btn = 2
					}
					if btn >= 0 {
						w.selecting = false
						w.hasSelection = false
						w.mouseDownBtn = btn
						w.mouseLastCell = cell
						sess.WriteInput(encodeXtermMouse(btn, pe.Modifiers, cell.col+1, cell.row+1, snap.MouseSGR, false, false))
					}
				} else {
					w.mouseDownBtn = -1
					if pe.Buttons.Contain(pointer.ButtonSecondary) {
						// PuTTY-style Right-Click Paste!
						w.selecting = false
						w.hasSelection = false
						if connected {
							pasteClipboardToSSH(sess, snap.BracketedPaste)
						}
					} else if pe.Buttons.Contain(pointer.ButtonPrimary) {
						w.selAnchor = cell
						w.selEnd = cell
						w.selecting = true
						w.hasSelection = false
					}
				}

			case pointer.Drag:
				if w.mouseDownBtn >= 0 && connected && snap.MouseMode != netcore.MouseNone {
					if (snap.MouseMode == netcore.MouseButtonEvent || snap.MouseMode == netcore.MouseAnyEvent) && cell != w.mouseLastCell {
						w.mouseLastCell = cell
						sess.WriteInput(encodeXtermMouse(w.mouseDownBtn, pe.Modifiers, cell.col+1, cell.row+1, snap.MouseSGR, false, true))
					}
				} else if w.selecting && pe.Buttons.Contain(pointer.ButtonPrimary) {
					w.selEnd = cell
					if w.selEnd != w.selAnchor {
						w.hasSelection = true
					}
				}

			case pointer.Release:
				if w.mouseDownBtn >= 0 {
					btn := w.mouseDownBtn
					w.mouseDownBtn = -1
					if connected && snap.MouseMode != netcore.MouseNone && snap.MouseMode != netcore.MouseX10 {
						sess.WriteInput(encodeXtermMouse(btn, pe.Modifiers, cell.col+1, cell.row+1, snap.MouseSGR, true, false))
					}
				} else if w.selecting {
					w.selecting = false
					if w.hasSelection {
						if txt := extractSelectedText(snap.Lines, w.selAnchor, w.selEnd); txt != "" {
							if err := platform.CopyToClipboard(txt); err == nil {
								w.copiedUntil = time.Now().Add(1500 * time.Millisecond)
							}
						}
					}
				}

			case pointer.Cancel:
				w.selecting = false
				w.mouseDownBtn = -1

			case pointer.Scroll:
				if appMouse && snap.MouseMode != netcore.MouseX10 {
					if pe.Scroll.Y < 0 {
						sess.WriteInput(encodeXtermMouse(64, pe.Modifiers, cell.col+1, cell.row+1, snap.MouseSGR, false, false))
					} else if pe.Scroll.Y > 0 {
						sess.WriteInput(encodeXtermMouse(65, pe.Modifiers, cell.col+1, cell.row+1, snap.MouseSGR, false, false))
					}
				} else if connected && snap.AltScreen {
					// Alternate screen without mouse mode (e.g. less / man / git log): translate wheel to Up/Down arrows
					upSeq, downSeq := "\x1b[A", "\x1b[B"
					if snap.AppCursorKeys {
						upSeq, downSeq = "\x1bOA", "\x1bOB"
					}
					if pe.Scroll.Y < 0 {
						sess.WriteInput([]byte(strings.Repeat(upSeq, 3)))
					} else if pe.Scroll.Y > 0 {
						sess.WriteInput([]byte(strings.Repeat(downSeq, 3)))
					}
				} else {
					if pe.Scroll.Y < 0 {
						sess.Scroll(3)
					} else if pe.Scroll.Y > 0 {
						sess.Scroll(-3)
					}
					w.hasSelection = false
				}
			}
		}
	}

	// Keyboard Focus + Direct Unicode EditEvent + Explicit Special Keys (so Gio never steals arrows/Tab/F-keys!)
	const allMods = key.ModCtrl | key.ModShift | key.ModAlt
	for {
		ev, ok := gtx.Event(
			key.FocusFilter{Target: &w.tag},
			key.Filter{Focus: &w.tag, Name: key.NameTab, Optional: allMods},
			key.Filter{Focus: &w.tag, Name: key.NameUpArrow, Optional: allMods},
			key.Filter{Focus: &w.tag, Name: key.NameDownArrow, Optional: allMods},
			key.Filter{Focus: &w.tag, Name: key.NameLeftArrow, Optional: allMods},
			key.Filter{Focus: &w.tag, Name: key.NameRightArrow, Optional: allMods},
			key.Filter{Focus: &w.tag, Name: key.NameHome, Optional: allMods},
			key.Filter{Focus: &w.tag, Name: key.NameEnd, Optional: allMods},
			key.Filter{Focus: &w.tag, Name: key.NamePageUp, Optional: allMods},
			key.Filter{Focus: &w.tag, Name: key.NamePageDown, Optional: allMods},
			key.Filter{Focus: &w.tag, Name: key.NameReturn, Optional: allMods},
			key.Filter{Focus: &w.tag, Name: key.NameEnter, Optional: allMods},
			key.Filter{Focus: &w.tag, Name: key.NameEscape, Optional: allMods},
			key.Filter{Focus: &w.tag, Name: key.NameDeleteBackward, Optional: allMods},
			key.Filter{Focus: &w.tag, Name: key.NameDeleteForward, Optional: allMods},
			key.Filter{Focus: &w.tag, Name: key.NameF1, Optional: allMods},
			key.Filter{Focus: &w.tag, Name: key.NameF2, Optional: allMods},
			key.Filter{Focus: &w.tag, Name: key.NameF3, Optional: allMods},
			key.Filter{Focus: &w.tag, Name: key.NameF4, Optional: allMods},
			key.Filter{Focus: &w.tag, Name: key.NameF5, Optional: allMods},
			key.Filter{Focus: &w.tag, Name: key.NameF6, Optional: allMods},
			key.Filter{Focus: &w.tag, Name: key.NameF7, Optional: allMods},
			key.Filter{Focus: &w.tag, Name: key.NameF8, Optional: allMods},
			key.Filter{Focus: &w.tag, Name: key.NameF9, Optional: allMods},
			key.Filter{Focus: &w.tag, Name: key.NameF10, Optional: allMods},
			key.Filter{Focus: &w.tag, Name: key.NameF11, Optional: allMods},
			key.Filter{Focus: &w.tag, Name: key.NameF12, Optional: allMods},
			key.Filter{Focus: &w.tag, Optional: allMods},
		)
		if !ok {
			break
		}
		switch e := ev.(type) {
		case key.FocusEvent:
			w.focused = e.Focus
		case key.EditEvent:
			if connected && e.Text != "" {
				w.hasSelection = false
				sess.WriteInput([]byte(e.Text))
			}
		case key.Event:
			if e.State != key.Press {
				continue
			}
			// Ctrl+Shift+V => Paste clipboard into SSH
			if e.Modifiers.Contain(key.ModCtrl) && e.Modifiers.Contain(key.ModShift) && e.Name == "V" {
				if connected {
					w.hasSelection = false
					pasteClipboardToSSH(sess, snap.BracketedPaste)
				}
				continue
			}
			// Ctrl+Shift+C => Copy selected text (or full terminal output if no selection)
			if e.Modifiers.Contain(key.ModCtrl) && e.Modifiers.Contain(key.ModShift) && e.Name == "C" {
				txt := sess.PlainOutput()
				if w.hasSelection {
					if sel := extractSelectedText(snap.Lines, w.selAnchor, w.selEnd); sel != "" {
						txt = sel
					}
				}
				if txt != "" {
					if err := platform.CopyToClipboard(txt); err == nil {
						w.copiedUntil = time.Now().Add(1500 * time.Millisecond)
					}
				}
				continue
			}
			if !connected {
				continue
			}
			if seq := mapKeyEventToVT100(e, snap.AppCursorKeys); len(seq) > 0 {
				w.hasSelection = false
				sess.WriteInput(seq)
			}
		}
	}

	// Draw PuTTY-style selection highlight behind text
	if w.hasSelection {
		s0, s1 := normalizeSelection(w.selAnchor, w.selEnd)
		selCol := color.NRGBA{R: 0x0A, G: 0x84, B: 0xFF, A: 0x62}
		for rIdx := s0.row; rIdx <= s1.row && rIdx < rows; rIdx++ {
			if rIdx < 0 {
				continue
			}
			c0 := 0
			c1 := cols - 1
			if rIdx == s0.row {
				c0 = s0.col
			}
			if rIdx == s1.row {
				c1 = s1.col
			}
			x0 := w.colToX(pad, c0)
			x1 := w.colToX(pad, c1+1)
			y0 := pad + rIdx*lineH
			if x1 > x0 {
				paint.FillShape(gtx.Ops, selCol, clip.Rect(image.Rect(x0, y0, x1, y0+lineH-1)).Op())
			}
		}
	}

	// Draw cursor BEHIND text at exact floating-point column coordinate so it NEVER overlaps/obscures text!
	if connected && snap.CursorShow && snap.CurY >= 0 && snap.CurY < rows && snap.CurX >= 0 && snap.CurX < cols {
		cx0 := w.colToX(pad, snap.CurX)
		cx1 := w.colToX(pad, snap.CurX+1)
		cy := pad + snap.CurY*lineH
		curRect := image.Rect(cx0, cy, cx1, cy+lineH-2)
		if w.focused {
			paint.FillShape(gtx.Ops, color.NRGBA{R: 0x0A, G: 0x84, B: 0xFF, A: 0xCC}, clip.RRect{
				Rect: curRect, NE: 2, NW: 2, SE: 2, SW: 2,
			}.Op(gtx.Ops))
		} else {
			paint.FillShape(gtx.Ops, color.NRGBA{R: 0x0A, G: 0x84, B: 0xFF, A: 0x99}, clip.Stroke{
				Path:  clip.RRect{Rect: curRect}.Path(gtx.Ops),
				Width: 1,
			}.Op())
		}
	}

	// Render terminal text rows
	for rowIdx, row := range snap.Lines {
		if rowIdx >= rows {
			break
		}
		y := pad + rowIdx*lineH
		w.renderRow(gtx, th, row, pad, y, lineH)
	}

	// Subtle hint overlay when disconnected and empty
	if !connected && snap.ScrollMax == 0 && len(strings.TrimSpace(sess.PlainOutput())) == 0 {
		off := op.Offset(image.Pt(pad+8, pad+8)).Push(gtx.Ops)
		Label(gtx, th, unit.Sp(12.5), font.Normal, p.TextDim,
			"Интерактивная SSH-консоль (VT100 / xterm-256color: htop, mc, vim, nano).\nВыберите сервер слева (кнопка «Старт») или нажмите «Подключить SSH» — вводите команды прямо здесь.\nКак в PuTTY: выделение ЛКМ копирует текст, ПКМ вставляет (в htop/mc/vim клики и колесо управляют приложением; с Shift — копирование/вставка).")
		off.Pop()
	}

	// Top-right ephemeral status badges ("Скопировано" or "↑ История")
	if time.Now().Before(w.copiedUntil) {
		gtx.Execute(op.InvalidateCmd{At: w.copiedUntil})
		off := op.Offset(image.Pt(size.X-gtx.Dp(unit.Dp(126)), pad)).Push(gtx.Ops)
		Badge(gtx, th, "Скопировано", p.GreenSoft, p.Green)
		off.Pop()
	} else if snap.ScrollOff > 0 {
		off := op.Offset(image.Pt(size.X-gtx.Dp(unit.Dp(120)), pad)).Push(gtx.Ops)
		Badge(gtx, th, "↑ История", p.AccentSoft, p.Accent)
		off.Pop()
	}

	area.Pop()
	return D{Size: size}
}

func (w *TerminalWidget) renderRow(gtx C, th *Theme, row []netcore.TermCell, pad, y, lineH int) {
	n := len(row)
	i := 0
	for i < n {
		c := row[i]
		fg, bg := c.Fg, c.Bg
		if c.Inverse {
			fg, bg = bg, fg
		}
		bold := c.Bold

		j := i + 1
		for j < n {
			c2 := row[j]
			fg2, bg2 := c2.Fg, c2.Bg
			if c2.Inverse {
				fg2, bg2 = bg2, fg2
			}
			if fg2 != fg || bg2 != bg || c2.Bold != bold {
				break
			}
			j++
		}

		runX0 := w.colToX(pad, i)
		runX1 := w.colToX(pad, j)
		runW := runX1 - runX0

		if bg != netcore.TermDefaultBg && runW > 0 {
			paint.FillShape(gtx.Ops, bg, clip.Rect(image.Rect(runX0, y, runX1, y+lineH)).Op())
		}

		hasVisible := false
		var sb strings.Builder
		sb.Grow(j - i)
		for k := i; k < j; k++ {
			ch := row[k].Ch
			if ch == 0 {
				ch = ' '
			}
			if ch != ' ' {
				hasVisible = true
			}
			sb.WriteRune(ch)
		}
		if hasVisible {
			off := op.Offset(image.Pt(runX0, y)).Push(gtx.Ops)
			rg := gtx
			rg.Constraints = layout.Constraints{Max: image.Pt(runW+int(math.Ceil(float64(w.cellWF)))+4, lineH)}
			wt := font.Normal
			if bold {
				wt = font.Bold
			}
			SingleLineMono(rg, th, unit.Sp(12.5), wt, fg, sb.String())
			off.Pop()
		}

		i = j
	}
}

// xtermModifierParam returns the xterm CSI modifier number (2..8), or 0 when no modifiers are pressed.
func xtermModifierParam(mods key.Modifiers) int {
	val := 0
	if mods.Contain(key.ModShift) {
		val |= 1
	}
	if mods.Contain(key.ModAlt) {
		val |= 2
	}
	if mods.Contain(key.ModCtrl) {
		val |= 4
	}
	if val == 0 {
		return 0
	}
	return val + 1
}

func cursorKeySeq(letter byte, mods key.Modifiers, appCursorKeys bool) []byte {
	if m := xtermModifierParam(mods); m > 0 {
		return []byte(fmt.Sprintf("\x1b[1;%d%c", m, letter))
	}
	if appCursorKeys {
		// DECCKM (?1h) SS3 sequence expected by ncurses keypad(TRUE) in htop/mc/vim/nano!
		return []byte{0x1b, 'O', letter}
	}
	return []byte{0x1b, '[', letter}
}

func tildeKeySeq(code int, mods key.Modifiers) []byte {
	if m := xtermModifierParam(mods); m > 0 {
		return []byte(fmt.Sprintf("\x1b[%d;%d~", code, m))
	}
	return []byte(fmt.Sprintf("\x1b[%d~", code))
}

func ss3FuncKeySeq(letter byte, mods key.Modifiers) []byte {
	if m := xtermModifierParam(mods); m > 0 {
		return []byte(fmt.Sprintf("\x1b[1;%d%c", m, letter))
	}
	return []byte{0x1b, 'O', letter}
}

func mapKeyEventToVT100(e key.Event, appCursorKeys bool) []byte {
	// Ctrl combinations (without Alt, so Windows AltGr stays intact for EditEvent)
	if e.Modifiers.Contain(key.ModCtrl) && !e.Modifiers.Contain(key.ModAlt) {
		if e.Name == key.NameSpace {
			return []byte{0x00}
		}
		if len(e.Name) == 1 {
			ch := e.Name[0]
			switch {
			case ch >= 'A' && ch <= 'Z':
				return []byte{ch - 'A' + 1}
			case ch >= 'a' && ch <= 'z':
				return []byte{ch - 'a' + 1}
			case ch == '[':
				return []byte{0x1b}
			case ch == '\\':
				return []byte{0x1c}
			case ch == ']':
				return []byte{0x1d}
			case ch == '^' || ch == '6':
				return []byte{0x1e}
			case ch == '_' || ch == '-':
				return []byte{0x1f}
			case ch == '2' || ch == '@':
				return []byte{0x00}
			}
		}
	}

	// Alt+<char> (Meta prefix for bash/zsh/nano/mc) — only when Ctrl is NOT pressed
	if e.Modifiers.Contain(key.ModAlt) && !e.Modifiers.Contain(key.ModCtrl) && len(e.Name) == 1 {
		ch := e.Name[0]
		if ch >= 'A' && ch <= 'Z' && !e.Modifiers.Contain(key.ModShift) {
			ch = ch - 'A' + 'a'
		}
		if ch >= 0x20 && ch <= 0x7e {
			return []byte{0x1b, ch}
		}
	}

	switch e.Name {
	case key.NameReturn, key.NameEnter:
		return []byte{'\r'}
	case key.NameDeleteBackward:
		if e.Modifiers.Contain(key.ModAlt) && !e.Modifiers.Contain(key.ModCtrl) {
			return []byte{0x1b, 0x7f}
		}
		if e.Modifiers.Contain(key.ModCtrl) {
			return []byte{0x08}
		}
		return []byte{0x7f}
	case key.NameDeleteForward:
		return tildeKeySeq(3, e.Modifiers)
	case key.NameTab:
		if e.Modifiers.Contain(key.ModShift) {
			return []byte("\x1b[Z")
		}
		return []byte{'\t'}
	case key.NameEscape:
		return []byte{0x1b}
	case key.NameUpArrow:
		return cursorKeySeq('A', e.Modifiers, appCursorKeys)
	case key.NameDownArrow:
		return cursorKeySeq('B', e.Modifiers, appCursorKeys)
	case key.NameRightArrow:
		return cursorKeySeq('C', e.Modifiers, appCursorKeys)
	case key.NameLeftArrow:
		return cursorKeySeq('D', e.Modifiers, appCursorKeys)
	case key.NameHome:
		return cursorKeySeq('H', e.Modifiers, appCursorKeys)
	case key.NameEnd:
		return cursorKeySeq('F', e.Modifiers, appCursorKeys)
	case key.NamePageUp:
		return tildeKeySeq(5, e.Modifiers)
	case key.NamePageDown:
		return tildeKeySeq(6, e.Modifiers)
	case key.NameF1:
		return ss3FuncKeySeq('P', e.Modifiers)
	case key.NameF2:
		return ss3FuncKeySeq('Q', e.Modifiers)
	case key.NameF3:
		return ss3FuncKeySeq('R', e.Modifiers)
	case key.NameF4:
		return ss3FuncKeySeq('S', e.Modifiers)
	case key.NameF5:
		return tildeKeySeq(15, e.Modifiers)
	case key.NameF6:
		return tildeKeySeq(17, e.Modifiers)
	case key.NameF7:
		return tildeKeySeq(18, e.Modifiers)
	case key.NameF8:
		return tildeKeySeq(19, e.Modifiers)
	case key.NameF9:
		return tildeKeySeq(20, e.Modifiers)
	case key.NameF10:
		return tildeKeySeq(21, e.Modifiers)
	case key.NameF11:
		return tildeKeySeq(23, e.Modifiers)
	case key.NameF12:
		return tildeKeySeq(24, e.Modifiers)
	}
	return nil
}
