package netcore

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"hopglass/internal/i18n"
)

// AdapterTrafficStats represents raw 64-bit counters for one network adapter.
type AdapterTrafficStats struct {
	IfIndex      uint32
	Alias        string
	Description  string
	IsUp         bool
	LinkSpeedBps uint64
	InOctets     uint64
	OutOctets    uint64
	InPackets    uint64
	OutPackets   uint64
	Errors       uint64
	Discards     uint64
}

// TrafficSnapshot is a thread-safe snapshot of real-time throughput & load history.
type TrafficSnapshot struct {
	InterfaceName  string
	LinkSpeedMbps  float64
	RxBytesPerSec  float64
	TxBytesPerSec  float64
	RxMbps         float64
	TxMbps         float64
	PeakRxMbps     float64
	PeakTxMbps     float64
	UtilizationPct float64
	PacketsPerSec  float64
	TotalRxBytes   uint64
	TotalTxBytes   uint64
	Errors         uint64
	Discards       uint64
	RxHistoryMbps  []float64 // up to 90 recent 1-second samples
	TxHistoryMbps  []float64
}

// TrafficMonitor continuously samples OS interface counters for live graphs.
type TrafficMonitor struct {
	mu           sync.RWMutex
	targetIndex  uint32 // 0 = aggregate all active adapters
	targetName   string
	cancel       context.CancelFunc
	prevSampleAt time.Time
	prevIn       uint64
	prevOut      uint64
	prevPkts     uint64
	hasPrev      bool
	snap         TrafficSnapshot
	onUpdate     func()
}

// NewTrafficMonitor constructs a TrafficMonitor.
func NewTrafficMonitor(onUpdate func()) *TrafficMonitor {
	return &TrafficMonitor{onUpdate: onUpdate}
}

// SetTarget switches which interface (IfIndex=0 for all active adapters) is monitored.
func (m *TrafficMonitor) SetTarget(ifIndex uint32, name string) {
	m.mu.Lock()
	if m.targetIndex != ifIndex {
		m.targetIndex = ifIndex
		m.targetName = name
		m.hasPrev = false
		m.snap = TrafficSnapshot{InterfaceName: name}
	}
	m.mu.Unlock()
}

// Start begins 1-second sampling in the background.
func (m *TrafficMonitor) Start() {
	m.Stop()
	ctx, cancel := context.WithCancel(context.Background())
	m.mu.Lock()
	m.cancel = cancel
	m.mu.Unlock()

	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		m.sampleOnce()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				m.sampleOnce()
			}
		}
	}()
}

// Stop halts background sampling.
func (m *TrafficMonitor) Stop() {
	m.mu.Lock()
	cancel := m.cancel
	m.cancel = nil
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// Snapshot returns an immutable copy of current traffic statistics and history.
func (m *TrafficMonitor) Snapshot() TrafficSnapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()
	cp := m.snap
	cp.RxHistoryMbps = append([]float64(nil), m.snap.RxHistoryMbps...)
	cp.TxHistoryMbps = append([]float64(nil), m.snap.TxHistoryMbps...)
	return cp
}

func (m *TrafficMonitor) sampleOnce() {
	list, err := ListAdapterTraffic()
	if err != nil {
		return
	}

	m.mu.Lock()
	tIdx := m.targetIndex
	tName := m.targetName
	m.mu.Unlock()

	var inOct, outOct, pkts, errs, disc, linkBps uint64
	matchedName := tName
	found := false

	for _, a := range list {
		if tIdx != 0 {
			if a.IfIndex == tIdx {
				inOct = a.InOctets
				outOct = a.OutOctets
				pkts = a.InPackets + a.OutPackets
				errs = a.Errors
				disc = a.Discards
				linkBps = a.LinkSpeedBps
				matchedName = a.Alias
				found = true
				break
			}
		} else if a.IsUp {
			inOct += a.InOctets
			outOct += a.OutOctets
			pkts += a.InPackets + a.OutPackets
			errs += a.Errors
			disc += a.Discards
			if a.LinkSpeedBps > linkBps {
				linkBps = a.LinkSpeedBps
			}
			found = true
		}
	}
	if !found {
		return
	}
	if tIdx == 0 {
		matchedName = i18n.T("Все активные интерфейсы", "All active interfaces")
	}

	now := time.Now()
	m.mu.Lock()
	defer func() {
		m.mu.Unlock()
		if m.onUpdate != nil {
			m.onUpdate()
		}
	}()

	m.snap.InterfaceName = matchedName
	m.snap.LinkSpeedMbps = float64(linkBps) / 1_000_000.0
	m.snap.TotalRxBytes = inOct
	m.snap.TotalTxBytes = outOct
	m.snap.Errors = errs
	m.snap.Discards = disc

	if m.hasPrev && now.After(m.prevSampleAt) {
		dt := now.Sub(m.prevSampleAt).Seconds()
		if dt > 0.1 {
			var dIn, dOut, dPkts float64
			if inOct >= m.prevIn {
				dIn = float64(inOct - m.prevIn)
			}
			if outOct >= m.prevOut {
				dOut = float64(outOct - m.prevOut)
			}
			if pkts >= m.prevPkts {
				dPkts = float64(pkts - m.prevPkts)
			}
			rxBps := dIn / dt
			txBps := dOut / dt
			rxMbps := (rxBps * 8.0) / 1_000_000.0
			txMbps := (txBps * 8.0) / 1_000_000.0

			m.snap.RxBytesPerSec = rxBps
			m.snap.TxBytesPerSec = txBps
			m.snap.RxMbps = rxMbps
			m.snap.TxMbps = txMbps
			m.snap.PacketsPerSec = dPkts / dt

			if rxMbps > m.snap.PeakRxMbps {
				m.snap.PeakRxMbps = rxMbps
			}
			if txMbps > m.snap.PeakTxMbps {
				m.snap.PeakTxMbps = txMbps
			}
			if m.snap.LinkSpeedMbps > 0 {
				util := ((rxMbps + txMbps) / m.snap.LinkSpeedMbps) * 100.0
				if util > 100 {
					util = 100
				}
				m.snap.UtilizationPct = util
			}

			m.snap.RxHistoryMbps = append(m.snap.RxHistoryMbps, rxMbps)
			m.snap.TxHistoryMbps = append(m.snap.TxHistoryMbps, txMbps)
			if len(m.snap.RxHistoryMbps) > 90 {
				m.snap.RxHistoryMbps = m.snap.RxHistoryMbps[len(m.snap.RxHistoryMbps)-90:]
				m.snap.TxHistoryMbps = m.snap.TxHistoryMbps[len(m.snap.TxHistoryMbps)-90:]
			}
		}
	}

	m.prevIn = inOct
	m.prevOut = outOct
	m.prevPkts = pkts
	m.prevSampleAt = now
	m.hasPrev = true
}

// ConnectionEntry represents one active socket or listener on the host machine.
type ConnectionEntry struct {
	Proto       string // TCP / UDP
	LocalAddr   string
	RemoteAddr  string
	State       string
	PID         uint32
	ProcessName string
}

func sortConnections(out []ConnectionEntry) {
	sort.SliceStable(out, func(i, j int) bool {
		score := func(s string) int {
			switch s {
			case "ESTABLISHED":
				return 0
			case "LISTEN":
				return 1
			default:
				return 2
			}
		}
		si, sj := score(out[i].State), score(out[j].State)
		if si != sj {
			return si < sj
		}
		if out[i].Proto != out[j].Proto {
			return out[i].Proto < out[j].Proto
		}
		return strings.ToLower(out[i].ProcessName) < strings.ToLower(out[j].ProcessName)
	})
}

// FormatBytes formats a byte count into human-readable B / KB / MB / GB / TB.
func FormatBytes(b uint64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := uint64(unit), 0
	for n := b / unit; n >= unit && exp < 4; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.2f %cB", float64(b)/float64(div), "KMGT"[exp])
}

// FormatRate formats bytes/sec as Mbps or Kbps cleanly.
func FormatRate(bytesPerSec float64) string {
	mbps := (bytesPerSec * 8.0) / 1_000_000.0
	if mbps >= 1.0 {
		return fmt.Sprintf("%.2f Mbps", mbps)
	}
	kbps := (bytesPerSec * 8.0) / 1_000.0
	return fmt.Sprintf("%.1f Kbps", kbps)
}
