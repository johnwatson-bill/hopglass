package platform

import (
	"encoding/binary"
	"math"
	"testing"
)

func TestGeigerClicksAndGainScaling(t *testing.T) {
	if got := GeigerClicksPerSec(-10); got != 1 {
		t.Fatalf("-10%% got %d clicks/s, want 1", got)
	}
	if got := GeigerClicksPerSec(0); got != 1 {
		t.Fatalf("0%% got %d clicks/s, want 1", got)
	}
	if got := GeigerClicksPerSec(100); got != 32 {
		t.Fatalf("100%% got %d clicks/s, want 32", got)
	}
	if got := GeigerClicksPerSec(150); got != 32 {
		t.Fatalf("150%% got %d clicks/s, want 32", got)
	}

	// Strictly monotonic increase in click density and volume as you approach the emitter
	cLow := GeigerClicksPerSec(15)
	cMid := GeigerClicksPerSec(55)
	cHot := GeigerClicksPerSec(92)
	if !(cLow < cMid && cMid < cHot) {
		t.Fatalf("expected click rate to increase with proximity: low=%d mid=%d hot=%d", cLow, cMid, cHot)
	}

	if g := GeigerGain(0); math.Abs(g-0.35) > 0.001 {
		t.Fatalf("0%% gain got %.3f, want 0.35", g)
	}
	if g := GeigerGain(100); math.Abs(g-0.95) > 0.001 {
		t.Fatalf("100%% gain got %.3f, want 0.95", g)
	}
	if GeigerGain(80) <= GeigerGain(20) {
		t.Fatalf("expected louder clicks when closer")
	}
}

func TestBuildGeigerWAVCrackleEnergyScalesWithProximity(t *testing.T) {
	cold := BuildGeigerWAV(10, 1)
	hot := BuildGeigerWAV(95, 1)

	energy := func(wav []byte, name string) float64 {
		if len(wav) <= 44 {
			t.Fatalf("%s: wav too short (%d bytes)", name, len(wav))
		}
		if string(wav[0:4]) != "RIFF" || string(wav[8:12]) != "WAVE" || string(wav[36:40]) != "data" {
			t.Fatalf("%s: invalid RIFF/WAVE header", name)
		}
		dataLen := int(binary.LittleEndian.Uint32(wav[40:44]))
		if dataLen != len(wav)-44 {
			t.Fatalf("%s: data chunk size %d != actual %d", name, dataLen, len(wav)-44)
		}
		var sumSq float64
		for off := 44; off+2 <= len(wav); off += 2 {
			s := float64(int16(binary.LittleEndian.Uint16(wav[off : off+2])))
			sumSq += s * s
		}
		return sumSq
	}

	eCold := energy(cold, "cold(10%)")
	eHot := energy(hot, "hot(95%)")
	if eCold <= 0 {
		t.Fatalf("cold WAV must contain audible click energy")
	}
	// Hot (95%, ~29 louder clicks) must have dramatically higher total click energy than cold (10%, 1-2 soft clicks)
	if eHot < eCold*10.0 {
		t.Fatalf("expected hot(95%%) crackle energy (%.0f) >> cold(10%%) (%.0f)", eHot, eCold)
	}
}
