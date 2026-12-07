package netcore

import (
	"context"
	"encoding/binary"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"strings"
	"sync"
	"time"

	"hopglass/internal/i18n"
)

// MTRMode controls whether MTR sends ICMP Echo or TCP SYN probes.
type MTRMode int

const (
	MTRModeICMP MTRMode = iota
	MTRModeTCP
)

func (m MTRMode) String() string {
	if m == MTRModeTCP {
		return "TCP SYN"
	}
	return "ICMP"
}

// MTRConfig holds parameters for an MTR trace session.
type MTRConfig struct {
	Target     string
	Mode       MTRMode
	TCPPort    int
	Interval   time.Duration
	PacketSize int
	ResolveDNS bool
	MaxHops    int
	Binding    SourceBinding
}

// HopStats holds live accumulated statistics for a single TTL hop.
type HopStats struct {
	TTL          int                 `json:"hop"`
	IP           string              `json:"ip"`
	Hostname     string              `json:"hostname"`
	Sent         int                 `json:"sent"`
	Recv         int                 `json:"recv"`
	LossPct      float64             `json:"loss_pct"`
	BestMs       float64             `json:"best_ms"`
	AvgMs        float64             `json:"avg_ms"`
	P95Ms        float64             `json:"p95_ms,omitempty"`
	WorstMs      float64             `json:"worst_ms"`
	LastMs       float64             `json:"last_ms"`
	JitterMs     float64             `json:"jitter_ms"`
	History      []float64           `json:"history"` // last 120 samples; -1 = timeout/loss
	Reached      bool                `json:"reached"`
	AltIPs       []string            `json:"alt_ips,omitempty"`
	RouteChanges int                 `json:"route_changes,omitempty"`
	Geo          HopGeoInfo          `json:"geo,omitempty"`
	DistanceKm   float64             `json:"distance_km,omitempty"`
	FiberMinMs   float64             `json:"fiber_min_ms,omitempty"`
	VacuumMinMs  float64             `json:"vacuum_min_ms,omitempty"`
	SpeedOfLight SpeedOfLightVerdict `json:"speed_of_light,omitempty"`
}

// MTRSnapshot is an immutable snapshot of the session state for UI rendering & export.
type MTRSnapshot struct {
	Running    bool         `json:"running"`
	Target     string       `json:"target"`
	ResolvedIP string       `json:"resolved_ip"`
	Mode       string       `json:"mode"`
	TCPPort    int          `json:"tcp_port,omitempty"`
	Interface  string       `json:"interface"`
	Rounds     int          `json:"rounds"`
	StatusNote string       `json:"status_note,omitempty"`
	Error      string       `json:"error,omitempty"`
	Home       HomeLocation `json:"home,omitempty"`
	Hops       []HopStats   `json:"hops"`
	StartedAt  time.Time    `json:"started_at"`
}

type hopInternal struct {
	ttl          int
	ip           string
	seenIPs      []string
	routeChanges int
	hostname     string
	sent         int
	recv         int
	mean         float64 // Welford online mean (numerically exact)
	m2           float64 // Welford sum of squared deviations
	best         float64
	worst        float64
	last         float64
	history      []float64
	reached      bool
}

const mtrHistoryLimit = 120

func (h *hopInternal) recordSuccess(ip string, rttMs float64, reached bool) {
	h.sent++
	h.recv++
	if ip != "" {
		if h.ip != "" && h.ip != ip {
			h.routeChanges++
		}
		h.ip = ip
		seen := false
		for _, prev := range h.seenIPs {
			if prev == ip {
				seen = true
				break
			}
		}
		if !seen && len(h.seenIPs) < 8 {
			h.seenIPs = append(h.seenIPs, ip)
		}
	}
	if reached {
		h.reached = true
	}
	h.last = rttMs
	delta := rttMs - h.mean
	h.mean += delta / float64(h.recv)
	delta2 := rttMs - h.mean
	h.m2 += delta * delta2
	if h.recv == 1 || rttMs < h.best {
		h.best = rttMs
	}
	if rttMs > h.worst {
		h.worst = rttMs
	}
	h.history = append(h.history, rttMs)
	if len(h.history) > mtrHistoryLimit {
		h.history = h.history[len(h.history)-mtrHistoryLimit:]
	}
}

func (h *hopInternal) recordLoss() {
	h.sent++
	h.history = append(h.history, -1)
	if len(h.history) > mtrHistoryLimit {
		h.history = h.history[len(h.history)-mtrHistoryLimit:]
	}
}

func (h *hopInternal) toStats() HopStats {
	var loss, avg, jitter float64
	if h.sent > 0 {
		loss = float64(h.sent-h.recv) / float64(h.sent) * 100.0
	}
	if h.recv > 0 {
		avg = h.mean
		if h.m2 > 0 {
			jitter = math.Sqrt(h.m2 / float64(h.recv))
		}
	}
	histCopy := make([]float64, len(h.history))
	copy(histCopy, h.history)
	ipStr := h.ip
	if ipStr == "" {
		ipStr = "*"
	}
	var altIPs []string
	if len(h.seenIPs) > 1 {
		altIPs = append([]string(nil), h.seenIPs...)
	}
	return HopStats{
		TTL:          h.ttl,
		IP:           ipStr,
		Hostname:     h.hostname,
		Sent:         h.sent,
		Recv:         h.recv,
		LossPct:      loss,
		BestMs:       h.best,
		AvgMs:        avg,
		P95Ms:        ComputePercentile95(histCopy),
		WorstMs:      h.worst,
		LastMs:       h.last,
		JitterMs:     jitter,
		History:      histCopy,
		Reached:      h.reached,
		AltIPs:       altIPs,
		RouteChanges: h.routeChanges,
	}
}

// MTRSession manages a running or paused MTR trace.
type MTRSession struct {
	mu          sync.RWMutex
	gen         uint64
	cfg         MTRConfig
	running     bool
	cancel      context.CancelFunc
	resolvedIP  net.IP
	startedAt   time.Time
	rounds      int
	statusNote  string
	errMsg      string
	hops        []*hopInternal
	reachedTTL  int
	home        HomeLocation
	localNets   *LocalNetworkMatcher
	geo         *HopGeoResolver
	ptrCache    map[string]string
	ptrInFlight map[string]bool
	onUpdate    func()
}

// NewMTRSession creates a new MTRSession controller.
func NewMTRSession(onUpdate func()) *MTRSession {
	return &MTRSession{
		geo:         NewHopGeoResolver(),
		ptrCache:    make(map[string]string),
		ptrInFlight: make(map[string]bool),
		onUpdate:    onUpdate,
	}
}

// SetHomeLocation updates the user's geographic anchor used for route origin and speed-of-light checks.
func (s *MTRSession) SetHomeLocation(loc HomeLocation) {
	s.mu.Lock()
	changed := s.home.IP != loc.IP || s.home.HasCoords != loc.HasCoords ||
		s.home.Latitude != loc.Latitude || s.home.Longitude != loc.Longitude ||
		s.home.City != loc.City
	s.home = loc
	s.mu.Unlock()
	if changed {
		s.notify()
	}
}

// SetGeoResolver replaces the HopGeoResolver (primarily for deterministic offline unit tests).
func (s *MTRSession) SetGeoResolver(r *HopGeoResolver) {
	if r == nil {
		return
	}
	s.mu.Lock()
	s.geo = r
	s.mu.Unlock()
}

// SetLocalNetworkMatcher sets the local adapter/gateway matcher (used automatically on Start and in unit tests).
func (s *MTRSession) SetLocalNetworkMatcher(m *LocalNetworkMatcher) {
	s.mu.Lock()
	s.localNets = m
	s.mu.Unlock()
}

func (s *MTRSession) notify() {
	if s.onUpdate != nil {
		s.onUpdate()
	}
}

// Start begins a new trace with the supplied configuration.
func (s *MTRSession) Start(cfg MTRConfig) {
	s.Stop()

	cfg.Target = CleanHostInput(cfg.Target)
	if cfg.MaxHops <= 0 || cfg.MaxHops > 64 {
		cfg.MaxHops = 30
	}
	if cfg.Interval < 200*time.Millisecond {
		cfg.Interval = time.Second
	}
	if cfg.PacketSize < 16 {
		cfg.PacketSize = 64
	}
	if cfg.PacketSize > 1400 {
		cfg.PacketSize = 1400
	}
	if cfg.TCPPort <= 0 || cfg.TCPPort > 65535 {
		cfg.TCPPort = 443
	}

	ctx, cancel := context.WithCancel(context.Background())

	s.mu.Lock()
	s.gen++
	runGen := s.gen
	s.cfg = cfg
	s.running = true
	s.cancel = cancel
	s.resolvedIP = nil
	s.startedAt = time.Now()
	s.rounds = 0
	s.statusNote = i18n.T("Поиск адреса...", "Resolving target...")
	s.errMsg = ""
	s.reachedTTL = cfg.MaxHops
	s.hops = make([]*hopInternal, cfg.MaxHops)
	for i := 0; i < cfg.MaxHops; i++ {
		s.hops[i] = &hopInternal{ttl: i + 1}
	}
	s.mu.Unlock()
	s.notify()

	go s.run(ctx, runGen, cfg)
}

// Stop halts an active MTR session while preserving collected statistics.
func (s *MTRSession) Stop() {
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

// Reset clears statistics while keeping running state cleanly stopped.
func (s *MTRSession) Reset() {
	s.Stop()
	s.mu.Lock()
	s.gen++
	s.hops = nil
	s.rounds = 0
	s.resolvedIP = nil
	s.errMsg = ""
	s.statusNote = ""
	s.mu.Unlock()
	s.notify()
}

// SetResolveDNS toggles live PTR hostname lookup without restarting the trace.
func (s *MTRSession) SetResolveDNS(enabled bool) {
	s.mu.Lock()
	s.cfg.ResolveDNS = enabled
	s.mu.Unlock()
}

// Snapshot returns a thread-safe copy of the current MTR table.
func (s *MTRSession) Snapshot() MTRSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()

	ifLabel := i18n.T("Авто (маршрут по умолчанию)", "Auto (Default Route)")
	if !s.cfg.Binding.IsAuto() {
		ifLabel = fmt.Sprintf("%s — %s", s.cfg.Binding.InterfaceName, s.cfg.Binding.LocalIP.String())
	}

	var resIP string
	if s.resolvedIP != nil {
		resIP = s.resolvedIP.String()
	}

	limit := len(s.hops)
	if s.reachedTTL > 0 && s.reachedTTL < limit {
		limit = s.reachedTTL
	}
	// Trim trailing completely empty hops beyond the last responding hop + 1 when not reached yet
	if s.reachedTTL >= len(s.hops) && limit > 0 {
		lastSeen := 0
		for i := 0; i < limit; i++ {
			if s.hops[i].ip != "" {
				lastSeen = i + 1
			}
		}
		if lastSeen > 0 && lastSeen+2 < limit {
			limit = lastSeen + 2
		}
	}

	outHops := make([]HopStats, 0, limit)
	for i := 0; i < limit; i++ {
		st := s.hops[i].toStats()
		if s.cfg.ResolveDNS && st.IP != "*" {
			if cached, ok := s.ptrCache[st.IP]; ok {
				st.Hostname = cached
			}
		} else {
			st.Hostname = ""
		}
		if s.geo != nil && st.IP != "*" {
			if g, ok := s.geo.GetCached(st.IP); ok {
				st.Geo = g
			}
		}
		outHops = append(outHops, st)
	}

	// Reclassify non-RFC1918 local subnets/gateways and pre-LAN router chain hops as local LAN
	ApplyLocalTopologyClassification(outHops, s.localNets)

	// Determine effective Home anchor: user's detected public IP location, or fallback to
	// the first geolocated non-destination hop (mirrors whilo-trace).
	home := s.home
	if !home.HasCoords {
		for _, h := range outHops {
			if h.Geo.HasCoords && !h.Reached {
				home = HomeLocation{
					IP:          h.IP,
					City:        h.Geo.City,
					Country:     h.Geo.Country,
					CountryCode: h.Geo.CountryCode,
					Latitude:    h.Geo.Latitude,
					Longitude:   h.Geo.Longitude,
					HasCoords:   true,
					ISP:         h.Geo.ISP,
					ASN:         h.Geo.ASN,
					IsFallback:  true,
				}
				break
			}
		}
	}

	if home.HasCoords {
		for i := range outHops {
			if !outHops[i].Geo.HasCoords {
				continue
			}
			dist := HaversineKm(home.Latitude, home.Longitude, outHops[i].Geo.Latitude, outHops[i].Geo.Longitude)
			outHops[i].DistanceKm = dist
			verdict, fiberMin, vacMin := EvaluateSpeedOfLight(dist, outHops[i].BestMs, outHops[i].Recv)
			outHops[i].SpeedOfLight = verdict
			outHops[i].FiberMinMs = fiberMin
			outHops[i].VacuumMinMs = vacMin
		}
	}

	return MTRSnapshot{
		Running:    s.running,
		Target:     s.cfg.Target,
		ResolvedIP: resIP,
		Mode:       s.cfg.Mode.String(),
		TCPPort:    s.cfg.TCPPort,
		Interface:  ifLabel,
		Rounds:     s.rounds,
		StatusNote: s.statusNote,
		Error:      s.errMsg,
		Home:       home,
		Hops:       outHops,
		StartedAt:  s.startedAt,
	}
}

func (s *MTRSession) run(ctx context.Context, runGen uint64, cfg MTRConfig) {
	defer func() {
		s.mu.Lock()
		if s.gen == runGen {
			s.running = false
		}
		s.mu.Unlock()
		s.notify()
	}()

	if cfg.Target == "" {
		s.mu.Lock()
		if s.gen == runGen {
			s.errMsg = i18n.T("Введите целевой хост (IP или домен).", "Enter target host (IP or domain).")
		}
		s.mu.Unlock()
		return
	}

	resolveCtx, resolveCancel := context.WithTimeout(ctx, 8*time.Second)
	dstIP, err := ResolveIPv4(resolveCtx, cfg.Target, cfg.Binding)
	resolveCancel()
	if err != nil {
		s.mu.Lock()
		if s.gen == runGen {
			s.errMsg = i18n.Tf("Не удалось разрешить %s: %v", "Failed to resolve %s: %v", cfg.Target, err)
			s.statusNote = ""
		}
		s.mu.Unlock()
		return
	}

	var localMatcher *LocalNetworkMatcher
	if ifaces, ifErr := ActiveBindableInterfaces(); ifErr == nil {
		localMatcher = NewLocalNetworkMatcher(ifaces)
	}

	s.mu.Lock()
	if s.gen != runGen {
		s.mu.Unlock()
		return
	}
	if localMatcher != nil {
		s.localNets = localMatcher
	}
	s.resolvedIP = dstIP
	s.statusNote = i18n.Tf("Трассировка %s (%s) через %s", "Tracing %s (%s) via %s", cfg.Target, dstIP.String(), cfg.Mode.String())
	s.mu.Unlock()
	s.notify()

	// For TCP SYN mode, launch raw ICMP listener so intermediate routers' Time Exceeded replies are captured.
	var tcpSniffer *icmpTimeExceededListener
	if cfg.Mode == MTRModeTCP {
		localIP := cfg.Binding.LocalIPv4()
		if localIP == nil {
			localIP = discoverOutboundIPv4(dstIP)
		}
		sniffer, sErr := startICMPTimeExceededListener(ctx, localIP)
		if sErr == nil {
			tcpSniffer = sniffer
			defer sniffer.Close()
		} else {
			s.mu.Lock()
			if s.gen == runGen {
				s.statusNote = i18n.Tf("TCP SYN %s:%d (для промежуточных хопов нужны права администратора)", "TCP SYN %s:%d (administrator privileges required for intermediate hops)", dstIP.String(), cfg.TCPPort)
			}
			s.mu.Unlock()
		}
	}

	probeTimeout := 900 * time.Millisecond
	if cfg.Interval < probeTimeout {
		probeTimeout = cfg.Interval - 100*time.Millisecond
		if probeTimeout < 250*time.Millisecond {
			probeTimeout = 250 * time.Millisecond
		}
	}

	// Execute first round immediately, then every cfg.Interval.
	ticker := time.NewTicker(cfg.Interval)
	defer ticker.Stop()

	for {
		s.runRound(ctx, runGen, cfg, dstIP, probeTimeout, tcpSniffer)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *MTRSession) runRound(ctx context.Context, runGen uint64, cfg MTRConfig, dstIP net.IP, timeout time.Duration, sniffer *icmpTimeExceededListener) {
	s.mu.RLock()
	maxTTL := s.reachedTTL
	if maxTTL <= 0 || maxTTL > cfg.MaxHops {
		maxTTL = cfg.MaxHops
	}
	// Always probe 1 hop beyond reachedTTL? No, once reached we keep probing 1..reachedTTL;
	// if destination moves farther (last hop lost 3 times in a row), expand again.
	if maxTTL < cfg.MaxHops {
		lastHop := s.hops[maxTTL-1]
		if lastHop.sent >= 3 && len(lastHop.history) >= 3 {
			allLost := true
			for _, v := range lastHop.history[len(lastHop.history)-3:] {
				if v >= 0 {
					allLost = false
					break
				}
			}
			if allLost {
				maxTTL = cfg.MaxHops
			}
		}
	}
	s.mu.RUnlock()

	type probeOut struct {
		ttl     int
		ip      string
		rttMs   float64
		ok      bool
		reached bool
	}

	results := make([]probeOut, maxTTL)
	var wg sync.WaitGroup
	srcIP := cfg.Binding.LocalIPv4()

	for ttl := 1; ttl <= maxTTL; ttl++ {
		wg.Add(1)
		go func(hopTTL int) {
			defer wg.Done()
			if ctx.Err() != nil {
				return
			}
			if cfg.Mode == MTRModeICMP {
				payload := cfg.PacketSize - 28
				if payload < 8 {
					payload = 8
				}
				res := SendICMPEcho(srcIP, dstIP, uint8(hopTTL), payload, false, timeout)
				if res.Reached || res.TTLExpired {
					ipStr := ""
					if res.ReplyIP != nil {
						ipStr = res.ReplyIP.String()
					}
					reached := res.Reached || ipStr == dstIP.String()
					results[hopTTL-1] = probeOut{
						ttl:     hopTTL,
						ip:      ipStr,
						rttMs:   float64(res.RTT.Microseconds()) / 1000.0,
						ok:      true,
						reached: reached,
					}
				} else {
					results[hopTTL-1] = probeOut{ttl: hopTTL, ok: false}
				}
			} else {
				ipStr, rttMs, ok, reached := probeTCPSYN(ctx, cfg.Binding, dstIP, cfg.TCPPort, hopTTL, timeout, sniffer)
				results[hopTTL-1] = probeOut{
					ttl:     hopTTL,
					ip:      ipStr,
					rttMs:   rttMs,
					ok:      ok,
					reached: reached,
				}
			}
		}(ttl)
	}
	wg.Wait()

	if ctx.Err() != nil {
		return
	}

	lowestReached := cfg.MaxHops
	var needGeoIPs []string
	var geoResolver *HopGeoResolver

	s.mu.Lock()
	if s.gen != runGen {
		s.mu.Unlock()
		return
	}
	geoResolver = s.geo
	s.rounds++
	for i := 0; i < maxTTL; i++ {
		r := results[i]
		hop := s.hops[i]
		if r.ok {
			hop.recordSuccess(r.ip, r.rttMs, r.reached)
			if r.reached && r.ttl < lowestReached {
				lowestReached = r.ttl
			}
			if s.cfg.ResolveDNS && r.ip != "" {
				s.schedulePTRLocked(ctx, runGen, r.ip)
			}
			if geoResolver != nil && r.ip != "" && !s.localNets.Contains(r.ip) && geoResolver.NeedsLookup(r.ip) {
				needGeoIPs = append(needGeoIPs, r.ip)
			}
		} else {
			hop.recordLoss()
		}
	}
	if lowestReached < cfg.MaxHops {
		s.reachedTTL = lowestReached
	} else if maxTTL == cfg.MaxHops {
		s.reachedTTL = cfg.MaxHops
	}
	s.mu.Unlock()
	s.notify()

	if len(needGeoIPs) > 0 && geoResolver != nil {
		go func(ips []string, bind SourceBinding) {
			geoResolver.ResolveBatch(ctx, bind, ips)
			s.mu.RLock()
			sameGen := s.gen == runGen
			s.mu.RUnlock()
			if sameGen {
				s.notify()
			}
		}(needGeoIPs, cfg.Binding)
	}
}

func (s *MTRSession) schedulePTRLocked(ctx context.Context, runGen uint64, ip string) {
	if _, ok := s.ptrCache[ip]; ok {
		return
	}
	if s.ptrInFlight[ip] {
		return
	}
	s.ptrInFlight[ip] = true
	bind := s.cfg.Binding
	go func() {
		lookupCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		names, err := MakeResolver(bind).LookupAddr(lookupCtx, ip)
		host := ""
		if err == nil && len(names) > 0 {
			host = strings.TrimSuffix(names[0], ".")
		}
		s.mu.Lock()
		s.ptrCache[ip] = host
		delete(s.ptrInFlight, ip)
		sameGen := s.gen == runGen
		s.mu.Unlock()
		if sameGen {
			s.notify()
		}
	}()
}

func truncateRunes(s string, maxRunes int) string {
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	if maxRunes <= 3 {
		return string(r[:maxRunes])
	}
	return string(r[:maxRunes-3]) + "..."
}

// ExportTXT formats the current MTR snapshot as a classic aligned text table with GeoIP & physics metadata.
func (snap MTRSnapshot) ExportTXT() string {
	var b strings.Builder
	fmt.Fprintf(&b, "HopGlass MTR Report — %s (%s)\n", snap.Target, snap.ResolvedIP)
	fmt.Fprintf(&b, "Mode: %s | Interface: %s | Rounds: %d | Started: %s\n",
		snap.Mode, snap.Interface, snap.Rounds, snap.StartedAt.Format(time.RFC3339))
	if snap.Home.HasCoords {
		fmt.Fprintf(&b, "Origin: %s (%s, %.2f, %.2f)\n",
			snap.Home.City, snap.Home.CountryCode, snap.Home.Latitude, snap.Home.Longitude)
	}
	b.WriteString(strings.Repeat("-", 146) + "\n")
	fmt.Fprintf(&b, "%-4s %-16s %-26s %-20s %-18s %6s %5s %5s %7s %7s %7s %7s %7s %7s %-10s\n",
		"Hop", "IP Address", "Hostname", "Location", "ASN/ISP", "Loss%", "Sent", "Recv", "Best", "Avg", "Worst", "Last", "Jitter", "DistKm", "LightChk")
	b.WriteString(strings.Repeat("-", 146) + "\n")
	for _, h := range snap.Hops {
		host := h.Hostname
		if host == "" {
			host = "-"
		}
		host = truncateRunes(host, 26)
		loc := truncateRunes(h.Geo.ShortLabel(), 20)
		prov := h.Geo.ProviderShort()
		if prov == "" {
			prov = "-"
		}
		prov = truncateRunes(prov, 18)
		sol := string(h.SpeedOfLight)
		if sol == "" {
			sol = "-"
		}
		fmt.Fprintf(&b, "%-4d %-16s %-26s %-20s %-18s %5.1f%% %5d %5d %7.2f %7.2f %7.2f %7.2f %7.2f %7.0f %-10s\n",
			h.TTL, h.IP, host, loc, prov, h.LossPct, h.Sent, h.Recv, h.BestMs, h.AvgMs, h.WorstMs, h.LastMs, h.JitterMs, h.DistanceKm, sol)
	}
	return b.String()
}

// ExportCSV formats the MTR snapshot as RFC 4180 CSV with geolocation and speed-of-light fields.
func (snap MTRSnapshot) ExportCSV() string {
	var b strings.Builder
	w := csv.NewWriter(&b)
	_ = w.Write([]string{
		"Hop", "IP", "Hostname", "Location", "ASN", "ISP", "Lat", "Lon",
		"DistanceKm", "SpeedOfLight", "LossPct", "Sent", "Recv", "BestMs", "AvgMs", "WorstMs", "LastMs", "JitterMs",
	})
	for _, h := range snap.Hops {
		latStr, lonStr := "", ""
		if h.Geo.HasCoords {
			latStr = fmt.Sprintf("%.4f", h.Geo.Latitude)
			lonStr = fmt.Sprintf("%.4f", h.Geo.Longitude)
		}
		distStr := ""
		if h.DistanceKm > 0 {
			distStr = fmt.Sprintf("%.1f", h.DistanceKm)
		}
		_ = w.Write([]string{
			fmt.Sprintf("%d", h.TTL),
			h.IP,
			h.Hostname,
			h.Geo.ShortLabel(),
			h.Geo.ASN,
			h.Geo.ISP,
			latStr,
			lonStr,
			distStr,
			string(h.SpeedOfLight),
			fmt.Sprintf("%.2f", h.LossPct),
			fmt.Sprintf("%d", h.Sent),
			fmt.Sprintf("%d", h.Recv),
			fmt.Sprintf("%.2f", h.BestMs),
			fmt.Sprintf("%.2f", h.AvgMs),
			fmt.Sprintf("%.2f", h.WorstMs),
			fmt.Sprintf("%.2f", h.LastMs),
			fmt.Sprintf("%.2f", h.JitterMs),
		})
	}
	w.Flush()
	return b.String()
}

// ExportJSON formats the MTR snapshot as pretty-printed JSON.
func (snap MTRSnapshot) ExportJSON() string {
	data, _ := json.MarshalIndent(snap, "", "  ")
	return string(data)
}

// --- TCP SYN MTR shared packet/key helpers ---

type tcpProbeKey struct {
	dstIP   [4]byte
	srcPort uint16
	dstPort uint16
}

type icmpTimeExceededEvent struct {
	routerIP string
	at       time.Time
}

const (
	ipprotoICMP = 1
	ipprotoTCP  = 6
)

func discoverOutboundIPv4(dst net.IP) net.IP {
	c, err := net.DialTimeout("udp4", fmt.Sprintf("%s:80", dst.String()), 500*time.Millisecond)
	if err != nil {
		return nil
	}
	defer c.Close()
	if ua, ok := c.LocalAddr().(*net.UDPAddr); ok {
		return ua.IP.To4()
	}
	return nil
}

// parseICMPTimeExceededTCPKey extracts (routerIP, original TCP probe key) from a raw IPv4 ICMP packet.
func parseICMPTimeExceededTCPKey(pkt []byte) (string, tcpProbeKey, bool) {
	if len(pkt) < 28 || pkt[0]>>4 != 4 {
		return "", tcpProbeKey{}, false
	}
	ihl := int(pkt[0]&0x0F) * 4
	if ihl < 20 || len(pkt) < ihl+8 || pkt[9] != ipprotoICMP {
		return "", tcpProbeKey{}, false
	}
	routerIP := net.IPv4(pkt[12], pkt[13], pkt[14], pkt[15]).String()
	icmp := pkt[ihl:]
	// Type 11 = Time Exceeded, Type 3 = Destination Unreachable
	if icmp[0] != 11 && icmp[0] != 3 {
		return "", tcpProbeKey{}, false
	}
	inner := icmp[8:]
	if len(inner) < 24 || inner[0]>>4 != 4 {
		return "", tcpProbeKey{}, false
	}
	innerIHL := int(inner[0]&0x0F) * 4
	if innerIHL < 20 || inner[9] != ipprotoTCP || len(inner) < innerIHL+4 {
		return "", tcpProbeKey{}, false
	}
	var key tcpProbeKey
	copy(key.dstIP[:], inner[16:20])
	key.srcPort = binary.BigEndian.Uint16(inner[innerIHL : innerIHL+2])
	key.dstPort = binary.BigEndian.Uint16(inner[innerIHL+2 : innerIHL+4])
	return routerIP, key, true
}
