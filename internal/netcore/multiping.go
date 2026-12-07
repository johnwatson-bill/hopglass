package netcore

import (
	"context"
	"math"
	"net"
	"strings"
	"sync"
	"time"
)

// PingTargetStats holds real-time statistics and chart history for one host in Multi-Ping.
type PingTargetStats struct {
	Host       string
	ResolvedIP string
	Sent       int
	Recv       int
	LossPct    float64
	LastMs     float64
	BestMs     float64
	AvgMs      float64
	WorstMs    float64
	JitterMs   float64
	Online     bool
	Error      string
	History    []float64 // up to 90 recent RTT samples in ms; -1 = timeout/loss
}

type pingTargetInternal struct {
	host       string
	resolvedIP net.IP
	sent       int
	recv       int
	sum        float64
	sumSq      float64
	best       float64
	worst      float64
	last       float64
	prevRTT    float64
	hasPrev    bool
	jitterSum  float64
	jitterCnt  int
	online     bool
	errMsg     string
	history    []float64
}

func (t *pingTargetInternal) snapshot() PingTargetStats {
	var loss, avg, jitter float64
	if t.sent > 0 {
		loss = float64(t.sent-t.recv) / float64(t.sent) * 100.0
	}
	if t.recv > 0 {
		avg = t.sum / float64(t.recv)
		if t.jitterCnt > 0 {
			jitter = t.jitterSum / float64(t.jitterCnt)
		} else {
			variance := (t.sumSq / float64(t.recv)) - (avg * avg)
			if variance > 0 {
				jitter = math.Sqrt(variance)
			}
		}
	}
	hist := make([]float64, len(t.history))
	copy(hist, t.history)
	ipStr := ""
	if t.resolvedIP != nil {
		ipStr = t.resolvedIP.String()
	}
	return PingTargetStats{
		Host:       t.host,
		ResolvedIP: ipStr,
		Sent:       t.sent,
		Recv:       t.recv,
		LossPct:    loss,
		LastMs:     t.last,
		BestMs:     t.best,
		AvgMs:      avg,
		WorstMs:    t.worst,
		JitterMs:   jitter,
		Online:     t.online,
		Error:      t.errMsg,
		History:    hist,
	}
}

// MultiPingSession runs parallel interface-bound ICMP pings against a list of hosts.
type MultiPingSession struct {
	mu       sync.RWMutex
	running  bool
	cancel   context.CancelFunc
	binding  SourceBinding
	interval time.Duration
	targets  []*pingTargetInternal
	onUpdate func()
}

// NewMultiPingSession constructs a MultiPingSession.
func NewMultiPingSession(initialHosts []string, onUpdate func()) *MultiPingSession {
	s := &MultiPingSession{
		interval: time.Second,
		onUpdate: onUpdate,
	}
	for _, h := range initialHosts {
		h = strings.TrimSpace(h)
		if h != "" {
			s.targets = append(s.targets, &pingTargetInternal{host: h})
		}
	}
	return s
}

func (s *MultiPingSession) notify() {
	if s.onUpdate != nil {
		s.onUpdate()
	}
}

// AddTarget adds a new host to the Multi-Ping list.
func (s *MultiPingSession) AddTarget(host string) bool {
	host = CleanHostInput(host)
	if host == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.targets {
		if strings.EqualFold(t.host, host) {
			return false
		}
	}
	s.targets = append(s.targets, &pingTargetInternal{host: host})
	return true
}

// SetBinding updates the outgoing source interface live without interrupting a running ping session.
func (s *MultiPingSession) SetBinding(binding SourceBinding) {
	s.mu.Lock()
	s.binding = binding
	for _, t := range s.targets {
		// Allow fresh DNS resolution if previously failed under another interface
		if t.errMsg != "" {
			t.resolvedIP = nil
		}
	}
	s.mu.Unlock()
}

// RemoveTarget removes a host by index.
func (s *MultiPingSession) RemoveTarget(idx int) {
	s.mu.Lock()
	if idx >= 0 && idx < len(s.targets) {
		s.targets = append(s.targets[:idx], s.targets[idx+1:]...)
	}
	s.mu.Unlock()
	s.notify()
}

// TargetHosts returns the configured list of target strings.
func (s *MultiPingSession) TargetHosts() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, len(s.targets))
	for i, t := range s.targets {
		out[i] = t.host
	}
	return out
}

// Start begins parallel pinging of all configured targets via binding.
func (s *MultiPingSession) Start(binding SourceBinding, interval time.Duration) {
	s.Stop()
	if interval < 250*time.Millisecond {
		interval = time.Second
	}
	ctx, cancel := context.WithCancel(context.Background())

	s.mu.Lock()
	s.binding = binding
	s.interval = interval
	s.running = true
	s.cancel = cancel
	s.mu.Unlock()
	s.notify()

	go s.loop(ctx, binding, interval)
}

// Stop pauses all active ping probes.
func (s *MultiPingSession) Stop() {
	s.mu.Lock()
	cancel := s.cancel
	s.cancel = nil
	s.running = false
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	s.notify()
}

// Reset clears statistics for all targets without removing them.
func (s *MultiPingSession) Reset() {
	s.mu.Lock()
	for _, t := range s.targets {
		t.sent = 0
		t.recv = 0
		t.sum = 0
		t.sumSq = 0
		t.best = 0
		t.worst = 0
		t.last = 0
		t.prevRTT = 0
		t.hasPrev = false
		t.jitterSum = 0
		t.jitterCnt = 0
		t.online = false
		t.errMsg = ""
		t.history = nil
	}
	s.mu.Unlock()
	s.notify()
}

// Snapshot returns running state and per-target statistics.
func (s *MultiPingSession) Snapshot() (bool, []PingTargetStats) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]PingTargetStats, len(s.targets))
	for i, t := range s.targets {
		out[i] = t.snapshot()
	}
	return s.running, out
}

func (s *MultiPingSession) loop(ctx context.Context, _ SourceBinding, interval time.Duration) {
	defer func() {
		s.mu.Lock()
		s.running = false
		s.mu.Unlock()
		s.notify()
	}()

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		s.mu.RLock()
		curBind := s.binding
		s.mu.RUnlock()
		s.pingAllOnce(ctx, curBind)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *MultiPingSession) pingAllOnce(ctx context.Context, binding SourceBinding) {
	s.mu.RLock()
	list := make([]*pingTargetInternal, len(s.targets))
	copy(list, s.targets)
	s.mu.RUnlock()

	var wg sync.WaitGroup
	srcIP := binding.LocalIPv4()

	for _, tgt := range list {
		wg.Add(1)
		go func(t *pingTargetInternal) {
			defer wg.Done()
			if ctx.Err() != nil {
				return
			}

			s.mu.RLock()
			ip := t.resolvedIP
			host := t.host
			s.mu.RUnlock()

			if ip == nil {
				rCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
				resolved, err := ResolveIPv4(rCtx, host, binding)
				cancel()
				if err != nil {
					s.mu.Lock()
					t.sent++
					t.online = false
					t.errMsg = "DNS error"
					t.history = append(t.history, -1)
					if len(t.history) > 90 {
						t.history = t.history[len(t.history)-90:]
					}
					s.mu.Unlock()
					return
				}
				ip = resolved
				s.mu.Lock()
				t.resolvedIP = ip
				t.errMsg = ""
				s.mu.Unlock()
			}

			res := SendICMPEcho(srcIP, ip, 64, 32, false, 1200*time.Millisecond)
			s.mu.Lock()
			t.sent++
			if res.Reached {
				rttMs := float64(res.RTT.Microseconds()) / 1000.0
				t.recv++
				t.online = true
				t.errMsg = ""
				t.last = rttMs
				t.sum += rttMs
				t.sumSq += rttMs * rttMs
				if t.recv == 1 || rttMs < t.best {
					t.best = rttMs
				}
				if rttMs > t.worst {
					t.worst = rttMs
				}
				if t.hasPrev {
					t.jitterSum += math.Abs(rttMs - t.prevRTT)
					t.jitterCnt++
				}
				t.prevRTT = rttMs
				t.hasPrev = true
				t.history = append(t.history, rttMs)
			} else {
				t.online = false
				t.history = append(t.history, -1)
			}
			if len(t.history) > 90 {
				t.history = t.history[len(t.history)-90:]
			}
			s.mu.Unlock()
		}(tgt)
	}
	wg.Wait()
	s.notify()
}
