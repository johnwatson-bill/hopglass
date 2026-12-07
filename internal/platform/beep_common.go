package platform

import (
	"encoding/binary"
	"math"
	"sync/atomic"
)

const (
	geigerSampleRate = 22050
	geigerWindowMs   = 940 // fits cleanly inside each 1-second live radar tick without overlap
	geigerClickMs    = 4   // ~4 ms crisp transient click (sounds like a dry click, never a tonal beep)
)

var (
	geigerBeepBusy atomic.Bool
	geigerSeedSeq  atomic.Uint32
)

// GeigerClicksPerSec maps Hot/Cold proximity [0..100%] to realistic Geiger-Muller click density [1..32 clicks/sec].
// Uses a steep power curve so the crackle speeds up dramatically as you approach the target.
func GeigerClicksPerSec(hotnessPct int) int {
	if hotnessPct <= 0 {
		return 1
	}
	if hotnessPct >= 100 {
		return 32
	}
	p := float64(hotnessPct) / 100.0
	clicks := 1 + int(math.Round(31.0*math.Pow(p, 1.85)))
	if clicks < 1 {
		return 1
	}
	if clicks > 32 {
		return 32
	}
	return clicks
}

// GeigerGain maps Hot/Cold proximity [0..100%] to click volume [0.35..0.95],
// so distant signals tick softly while close targets crackle clearly.
func GeigerGain(hotnessPct int) float64 {
	if hotnessPct <= 0 {
		return 0.35
	}
	if hotnessPct >= 100 {
		return 0.95
	}
	return 0.35 + 0.60*(float64(hotnessPct)/100.0)
}

// BuildGeigerWAV synthesizes a 16-bit mono PCM RIFF/WAVE burst of realistic short Geiger-Muller clicks.
// Both click rate (1..32/s) and loudness (35%..95%) scale with hotnessPct; seed adds natural organic jitter
// between consecutive bursts so it sounds like a real dosimeter rather than a mechanical metronome.
func BuildGeigerWAV(hotnessPct int, seed uint32) []byte {
	clicks := GeigerClicksPerSec(hotnessPct)
	gain := GeigerGain(hotnessPct)

	totalSamples := geigerSampleRate * geigerWindowMs / 1000
	clickSamples := geigerSampleRate * geigerClickMs / 1000
	if clickSamples < 24 {
		clickSamples = 24
	}

	pcm := make([]int32, totalSamples)
	rng := seed*1664525 + 1013904223
	nextRand := func() float64 {
		rng = rng*1664525 + 1013904223
		return float64(rng>>8) / float64(1<<24) // [0.0 .. 1.0)
	}

	// Place organic-jittered Geiger clicks across the 940ms window
	step := float64(totalSamples) / float64(clicks)
	for c := 0; c < clicks; c++ {
		basePos := (float64(c) + 0.15) * step
		jitter := (nextRand() - 0.5) * step * 0.62
		start := int(math.Round(basePos + jitter))
		if start < 0 {
			start = 0
		}
		if start+clickSamples >= totalSamples {
			start = totalSamples - clickSamples - 1
		}
		if start < 0 {
			start = 0
		}

		// Slight natural variation in each click's punch and timbre (like real tube discharges)
		clickAmp := (0.78 + 0.28*nextRand()) * gain * 27000.0
		// Crisp transient body (~1500..2100 Hz) + dry upper snap (~3300..4100 Hz), heavily damped (<1ms)
		fBody := 1500.0 + 600.0*nextRand()
		fSnap := 3300.0 + 800.0*nextRand()

		for i := 0; i < clickSamples && start+i < totalSamples; i++ {
			t := float64(i) / float64(geigerSampleRate)
			// Instant attack (~0.1ms) + sharp exponential decay (tau = 0.55 ms => dry crisp "tk", zero tonal whine)
			attack := 1.0
			if i < 3 {
				attack = float64(i+1) / 3.0
			}
			env := attack * math.Exp(-t/0.00055)
			noise := nextRand()*2.0 - 1.0
			body := math.Sin(2.0 * math.Pi * fBody * t)
			snap := math.Sin(2.0 * math.Pi * fSnap * t)
			sample := clickAmp * env * (0.48*noise + 0.34*body + 0.18*snap)
			pcm[start+i] += int32(math.Round(sample))
		}
	}

	dataSize := totalSamples * 2
	buf := make([]byte, 44+dataSize)

	// RIFF/WAVE header (44 bytes)
	copy(buf[0:4], "RIFF")
	binary.LittleEndian.PutUint32(buf[4:8], uint32(36+dataSize))
	copy(buf[8:12], "WAVE")
	copy(buf[12:16], "fmt ")
	binary.LittleEndian.PutUint32(buf[16:20], 16)
	binary.LittleEndian.PutUint16(buf[20:22], 1) // PCM
	binary.LittleEndian.PutUint16(buf[22:24], 1) // Mono
	binary.LittleEndian.PutUint32(buf[24:28], geigerSampleRate)
	binary.LittleEndian.PutUint32(buf[28:32], geigerSampleRate*2)
	binary.LittleEndian.PutUint16(buf[32:34], 2)
	binary.LittleEndian.PutUint16(buf[34:36], 16)
	copy(buf[36:40], "data")
	binary.LittleEndian.PutUint32(buf[40:44], uint32(dataSize))

	for i, v := range pcm {
		if v > 32767 {
			v = 32767
		} else if v < -32768 {
			v = -32768
		}
		off := 44 + i*2
		binary.LittleEndian.PutUint16(buf[off:off+2], uint16(int16(v)))
	}
	return buf
}
