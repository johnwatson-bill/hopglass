package ui

import (
	"testing"

	"gioui.org/io/key"

	"hopglass/internal/netcore"
)

func TestExtractSelectedTextPuTTY(t *testing.T) {
	vt := netcore.NewVTerm(40, 5)
	vt.Write([]byte("user@demo-host:~# ping -c 1\r\n198.51.100.42 OK\r\n"))
	snap := vt.Snapshot()

	// Single-line selection ("ping -c 1")
	got := extractSelectedText(snap.Lines, termPos{row: 0, col: 18}, termPos{row: 0, col: 26})
	if got != "ping -c 1" {
		t.Fatalf("single-line selection = %q, want %q", got, "ping -c 1")
	}

	// Reverse drag selection ("198.51.100.42")
	got2 := extractSelectedText(snap.Lines, termPos{row: 1, col: 12}, termPos{row: 1, col: 0})
	if got2 != "198.51.100.42" {
		t.Fatalf("reverse selection = %q, want %q", got2, "198.51.100.42")
	}

	// Multi-line selection
	got3 := extractSelectedText(snap.Lines, termPos{row: 0, col: 18}, termPos{row: 1, col: 12})
	if got3 != "ping -c 1\n198.51.100.42" {
		t.Fatalf("multi-line selection = %q, want %q", got3, "ping -c 1\n198.51.100.42")
	}
}

func TestVT100KeysDECCKMAndXtermMouse(t *testing.T) {
	// Normal mode arrows (bash/zsh)
	if got := string(mapKeyEventToVT100(key.Event{Name: key.NameUpArrow, State: key.Press}, false)); got != "\x1b[A" {
		t.Fatalf("normal UpArrow = %q, want \\x1b[A", got)
	}
	if got := string(mapKeyEventToVT100(key.Event{Name: key.NameDownArrow, State: key.Press}, false)); got != "\x1b[B" {
		t.Fatalf("normal DownArrow = %q, want \\x1b[B", got)
	}

	// Application Cursor Mode (DECCKM ?1h — htop/mc/vim/nano!)
	if got := string(mapKeyEventToVT100(key.Event{Name: key.NameUpArrow, State: key.Press}, true)); got != "\x1bOA" {
		t.Fatalf("DECCKM UpArrow = %q, want \\x1bOA", got)
	}
	if got := string(mapKeyEventToVT100(key.Event{Name: key.NameDownArrow, State: key.Press}, true)); got != "\x1bOB" {
		t.Fatalf("DECCKM DownArrow = %q, want \\x1bOB", got)
	}
	if got := string(mapKeyEventToVT100(key.Event{Name: key.NameHome, State: key.Press}, true)); got != "\x1bOH" {
		t.Fatalf("DECCKM Home = %q, want \\x1bOH", got)
	}
	if got := string(mapKeyEventToVT100(key.Event{Name: key.NameRightArrow, Modifiers: key.ModCtrl, State: key.Press}, true)); got != "\x1b[1;5C" {
		t.Fatalf("Ctrl+Right = %q, want \\x1b[1;5C", got)
	}
	if got := string(mapKeyEventToVT100(key.Event{Name: key.NameF10, State: key.Press}, true)); got != "\x1b[21~" {
		t.Fatalf("F10 = %q, want \\x1b[21~", got)
	}
	if got := string(mapKeyEventToVT100(key.Event{Name: "B", Modifiers: key.ModAlt, State: key.Press}, false)); got != "\x1bb" {
		t.Fatalf("Alt+b = %q, want \\x1bb", got)
	}

	// SGR Mouse (?1006h): Left press, Left release, Wheel Down
	if got := string(encodeXtermMouse(0, 0, 12, 8, true, false, false)); got != "\x1b[<0;12;8M" {
		t.Fatalf("SGR press = %q, want \\x1b[<0;12;8M", got)
	}
	if got := string(encodeXtermMouse(0, 0, 12, 8, true, true, false)); got != "\x1b[<0;12;8m" {
		t.Fatalf("SGR release = %q, want \\x1b[<0;12;8m", got)
	}
	if got := string(encodeXtermMouse(65, 0, 12, 8, true, false, false)); got != "\x1b[<65;12;8M" {
		t.Fatalf("SGR wheel down = %q, want \\x1b[<65;12;8M", got)
	}

	// Legacy X10 Mouse: Left press at (10, 5)
	x10 := encodeXtermMouse(0, 0, 10, 5, false, false, false)
	if len(x10) != 6 || x10[3] != 32 || x10[4] != 42 || x10[5] != 37 {
		t.Fatalf("X10 press = %v, want [27 91 77 32 42 37]", x10)
	}
}
