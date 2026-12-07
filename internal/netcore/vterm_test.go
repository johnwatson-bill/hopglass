package netcore

import (
	"strings"
	"testing"
)

func TestVTermANSIAndAltScreen(t *testing.T) {
	vt := NewVTerm(40, 10)
	// Write green prompt + text + newline + cursor motion + erase
	vt.Write([]byte("\x1b[32mroot@srv\x1b[0m:~# ls\r\nfile1.txt  file2.txt\r\n"))
	snap := vt.Snapshot()
	if snap.Lines[0][0].Ch != 'r' || snap.Lines[0][0].Fg != ansi16Colors[2] {
		t.Fatalf("expected green 'r' at (0,0), got %q fg=%v", snap.Lines[0][0].Ch, snap.Lines[0][0].Fg)
	}
	txt := vt.PlainText()
	if !strings.Contains(txt, "root@srv:~# ls") || !strings.Contains(txt, "file1.txt") {
		t.Fatalf("unexpected plain text: %q", txt)
	}

	// Test alternate screen buffer (used by htop, vim, nano, mc)
	vt.Write([]byte("\x1b[?1049h\x1b[2J\x1b[1;1HTOP VIEW"))
	altSnap := vt.Snapshot()
	if !altSnap.AltScreen || altSnap.Lines[0][0].Ch != 'T' {
		t.Fatalf("alt screen failed: alt=%v ch=%q", altSnap.AltScreen, altSnap.Lines[0][0].Ch)
	}
	// Leave alternate screen -> original shell content must be restored!
	vt.Write([]byte("\x1b[?1049l"))
	restored := vt.Snapshot()
	if restored.AltScreen || restored.Lines[0][0].Ch != 'r' {
		t.Fatalf("restore from alt screen failed: alt=%v ch=%q", restored.AltScreen, restored.Lines[0][0].Ch)
	}

	// Resize cleanly
	if !vt.Resize(80, 24) {
		t.Fatalf("expected Resize to report changed=true")
	}
}

func TestVTermHtopModesREPBCEDECAndReplies(t *testing.T) {
	vt := NewVTerm(40, 10)
	replyCh := make(chan string, 4)
	vt.SetReplyHandler(func(b []byte) {
		replyCh <- string(b)
	})

	// Simulate htop startup: alt screen + DECCKM (?1h) + Normal & SGR mouse (?1000h/?1006h) + Bracketed Paste (?2004h)
	vt.Write([]byte("\x1b[?1049h\x1b[?1h\x1b=\x1b[?1000h\x1b[?1006h\x1b[?2004h"))
	snap := vt.Snapshot()
	if !snap.AltScreen || !snap.AppCursorKeys || snap.MouseMode != MouseNormal || !snap.MouseSGR || !snap.BracketedPaste {
		t.Fatalf("htop startup modes mismatch: alt=%v appCur=%v mouse=%v sgr=%v bp=%v",
			snap.AltScreen, snap.AppCursorKeys, snap.MouseMode, snap.MouseSGR, snap.BracketedPaste)
	}

	// Test BCE (Background Color Erase): set cyan bg (46) + print PID + CSI K must paint rest of line cyan
	vt.Write([]byte("\x1b[1;1H\x1b[46mPID\x1b[K"))
	// Test CSI b (REP): repeat '-' 5 times on row 2
	vt.Write([]byte("\x1b[2;1H\x1b[0m-\x1b[5b"))
	// Test DEC Special Graphics box drawing: ESC ( 0 lqqk ESC ( B
	vt.Write([]byte("\x1b[3;1H\x1b(0lqqk\x1b(B"))

	snap2 := vt.Snapshot()
	if snap2.Lines[0][39].Bg != ansi16Colors[6] {
		t.Fatalf("BCE failed: expected cyan bg at col 39, got %v", snap2.Lines[0][39].Bg)
	}
	for c := 0; c < 6; c++ {
		if snap2.Lines[1][c].Ch != '-' {
			t.Fatalf("CSI b (REP) failed at col %d: got %q", c, snap2.Lines[1][c].Ch)
		}
	}
	if snap2.Lines[2][0].Ch != '┌' || snap2.Lines[2][1].Ch != '─' || snap2.Lines[2][3].Ch != '┐' {
		t.Fatalf("DEC graphics failed: got %q%q%q", snap2.Lines[2][0].Ch, snap2.Lines[2][1].Ch, snap2.Lines[2][3].Ch)
	}

	// Test DSR cursor position query (CSI 6n)
	vt.Write([]byte("\x1b[4;7H\x1b[6n"))
	gotReply := <-replyCh
	if gotReply != "\x1b[4;7R" {
		t.Fatalf("CSI 6n reply = %q, want %q", gotReply, "\x1b[4;7R")
	}

	// Simulate htop exit
	vt.Write([]byte("\x1b[?1006l\x1b[?1000l\x1b[?1l\x1b>\x1b[?2004l\x1b[?1049l"))
	after := vt.Snapshot()
	if after.AltScreen || after.AppCursorKeys || after.MouseMode != MouseNone || after.MouseSGR || after.BracketedPaste {
		t.Fatalf("htop exit modes not cleared: %+v", after)
	}
}
