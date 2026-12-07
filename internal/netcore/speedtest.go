package netcore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"hopglass/internal/i18n"
)

// SpeedProvider selects the speedtest backend engine.
type SpeedProvider int

const (
	SpeedProviderYandex     SpeedProvider = iota // Яндекс Интернетометр (CDN Яндекса + авторезерв Cloudflare)
	SpeedProviderCloudflare                      // Cloudflare CDN (speed.cloudflare.com)
)

// SpeedPhase describes the current stage of a running speedtest.
type SpeedPhase int

const (
	SpeedIdle SpeedPhase = iota
	SpeedDiscovering
	SpeedPing
	SpeedDownload
	SpeedUpload
	SpeedDone
	SpeedError
)

// SpeedSnapshot is a thread-safe live snapshot of an active or completed speedtest.
type SpeedSnapshot struct {
	Running         bool
	Phase           SpeedPhase
	PhaseText       string
	Progress        float32 // 0.0 .. 1.0
	ProviderName    string
	ServerHost      string
	ClientIP        string // Exact IP observed by the active speedtest provider (Yandex or Cloudflare!)
	FallbackNote    string
	PingMs          float64
	JitterMs        float64
	CurrentMbps     float64
	DownloadMbps    float64
	PeakDownMbps    float64
	UploadMbps      float64
	PeakUpMbps      float64
	DownloadedBytes uint64
	UploadedBytes   uint64
	DownHistory     []float64
	UpHistory       []float64
	Error           string
	FinishedAt      time.Time
}

// SpeedHistoryItem records one completed speedtest measurement.
type SpeedHistoryItem struct {
	Timestamp    time.Time
	ProviderName string
	ServerHost   string
	ClientIP     string
	DownloadMbps float64
	UploadMbps   float64
	PingMs       float64
	JitterMs     float64
	TotalBytes   uint64
}

// SpeedTestRunner orchestrates multi-stream Yandex Internetometer / Cloudflare speedtests.
type SpeedTestRunner struct {
	mu         sync.Mutex
	snap       SpeedSnapshot
	history    []SpeedHistoryItem
	cancel     context.CancelFunc
	onUpdate   func()
	onComplete func(SpeedHistoryItem)
	gen        uint64
}

// NewSpeedTestRunner creates a new speedtest controller.
func NewSpeedTestRunner(onUpdate func()) *SpeedTestRunner {
	return &SpeedTestRunner{
		onUpdate: onUpdate,
		snap: SpeedSnapshot{
			Phase:     SpeedIdle,
			PhaseText: i18n.T("Готов к замеру скорости", "Ready to run speedtest"),
		},
	}
}

// SetHistory loads previously persisted speedtest history from disk.
func (r *SpeedTestRunner) SetHistory(items []SpeedHistoryItem) {
	r.mu.Lock()
	r.history = append([]SpeedHistoryItem(nil), items...)
	r.mu.Unlock()
}

// ClearHistory wipes the in-memory history list.
func (r *SpeedTestRunner) ClearHistory() {
	r.mu.Lock()
	r.history = nil
	r.mu.Unlock()
	r.notify()
}

// SetOnComplete registers a callback fired whenever a speedtest completes so the caller can persist it.
func (r *SpeedTestRunner) SetOnComplete(fn func(SpeedHistoryItem)) {
	r.mu.Lock()
	r.onComplete = fn
	r.mu.Unlock()
}

// Snapshot returns a safe copy of current live telemetry and session history.
func (r *SpeedTestRunner) Snapshot() (SpeedSnapshot, []SpeedHistoryItem) {
	r.mu.Lock()
	defer r.mu.Unlock()
	cp := r.snap
	cp.DownHistory = append([]float64(nil), r.snap.DownHistory...)
	cp.UpHistory = append([]float64(nil), r.snap.UpHistory...)
	hist := append([]SpeedHistoryItem(nil), r.history...)
	return cp, hist
}

// Stop cancels any active speedtest immediately.
func (r *SpeedTestRunner) Stop() {
	r.mu.Lock()
	cancel := r.cancel
	r.cancel = nil
	if r.snap.Running {
		r.snap.Running = false
		r.snap.Phase = SpeedIdle
		r.snap.PhaseText = i18n.T("Остановлено пользователем", "Stopped by user")
		r.snap.CurrentMbps = 0
	}
	r.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if r.onUpdate != nil {
		r.onUpdate()
	}
}

// Start begins a full Ping -> Download -> Upload speedtest bound to the given network interface.
func (r *SpeedTestRunner) Start(provider SpeedProvider, bind SourceBinding) {
	r.mu.Lock()
	if r.cancel != nil {
		r.cancel()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	r.cancel = cancel
	r.gen++
	myGen := r.gen
	provLabel := i18n.T("Яндекс Интернетометр", "Yandex Internetometer")
	if provider == SpeedProviderCloudflare {
		provLabel = "Cloudflare CDN"
	}
	r.snap = SpeedSnapshot{
		Running:      true,
		Phase:        SpeedDiscovering,
		PhaseText:    i18n.Tf("Поиск ближайшего узла (%s)...", "Finding nearest node (%s)...", provLabel),
		Progress:     0.03,
		ProviderName: provLabel,
	}
	r.mu.Unlock()
	r.notify()

	go r.run(ctx, myGen, provider, bind)
}

func (r *SpeedTestRunner) notify() {
	if r.onUpdate != nil {
		r.onUpdate()
	}
}

func (r *SpeedTestRunner) update(gen uint64, fn func(*SpeedSnapshot)) bool {
	r.mu.Lock()
	if r.gen != gen {
		r.mu.Unlock()
		return false
	}
	fn(&r.snap)
	r.mu.Unlock()
	r.notify()
	return true
}

type speedPlan struct {
	providerName string
	isYandex     bool
	serverHost   string
	pingURLs     []string
	downURLs     []string
	upURLs       []string
	headers      map[string]string
}

type yandexProbesResp struct {
	Mid     string `json:"mid"`
	Latency struct {
		Probes []struct {
			URL         string `json:"url"`
			FallbackURL string `json:"fallbackUrl"`
		} `json:"probes"`
	} `json:"latency"`
	Download struct {
		Probes []struct {
			URL         string `json:"url"`
			FallbackURL string `json:"fallbackUrl"`
			Timeout     int    `json:"timeout"`
		} `json:"probes"`
	} `json:"download"`
	Upload struct {
		Probes []struct {
			Size        int    `json:"size"`
			URL         string `json:"url"`
			PostURL     string `json:"postUrl"`
			FallbackURL string `json:"fallbackUrl"`
			Timeout     int    `json:"timeout"`
		} `json:"probes"`
	} `json:"upload"`
}

func newSpeedHTTPClient(bind SourceBinding) *http.Client {
	dialer := MakeTCPDialer(bind, 7*time.Second, 0)
	return &http.Client{
		Transport: &http.Transport{
			DialContext:         dialer.DialContext,
			MaxIdleConns:        16,
			MaxIdleConnsPerHost: 16,
			IdleConnTimeout:     30 * time.Second,
			TLSHandshakeTimeout: 6 * time.Second,
			ForceAttemptHTTP2:   false, // HTTP/1.1 parallel TCP streams give truer saturation on high-speed links
			DisableCompression:  true,
		},
	}
}

func discoverYandexPlan(ctx context.Context, client *http.Client) (*speedPlan, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://yandex.ru/internet/api/v0/get-probes", nil)
	if err != nil {
		return nil, err
	}
	hdrs := map[string]string{
		"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
		"Origin":     "https://yandex.ru",
		"Referer":    "https://yandex.ru/internet",
	}
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	dCtx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	resp, err := client.Do(req.WithContext(dCtx))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("yandex get-probes HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return nil, err
	}
	var parsed yandexProbesResp
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, err
	}

	var pingURLs, downURLs, upURLs []string
	for _, p := range parsed.Latency.Probes {
		if p.URL != "" {
			pingURLs = append(pingURLs, p.URL)
		}
		if p.FallbackURL != "" {
			pingURLs = append(pingURLs, p.FallbackURL)
		}
	}
	// Prefer large 50mb probes for download saturation
	for _, p := range parsed.Download.Probes {
		if p.URL != "" && (strings.Contains(p.URL, "50mb") || p.Timeout == 0) {
			downURLs = append(downURLs, p.URL)
		}
	}
	for _, p := range parsed.Download.Probes {
		if p.FallbackURL != "" && strings.Contains(p.FallbackURL, "50mb") {
			downURLs = append(downURLs, p.FallbackURL)
		}
	}
	// Prefer primary upload URL + postUrl + fallbackUrl
	for _, p := range parsed.Upload.Probes {
		if p.URL != "" && p.Timeout == 0 {
			upURLs = append(upURLs, p.URL)
		}
	}
	for _, p := range parsed.Upload.Probes {
		if p.PostURL != "" && p.Timeout == 0 {
			upURLs = append(upURLs, p.PostURL)
		}
	}
	for _, p := range parsed.Upload.Probes {
		if p.FallbackURL != "" && p.Timeout == 0 {
			upURLs = append(upURLs, p.FallbackURL)
		}
	}

	if len(pingURLs) == 0 || len(downURLs) == 0 || len(upURLs) == 0 {
		return nil, errors.New(i18n.T("yandex get-probes вернул неполный список узлов", "yandex get-probes returned an incomplete node list"))
	}

	serverHost := "cdn.yandex.net"
	if u, err := url.Parse(downURLs[0]); err == nil && u.Host != "" {
		serverHost = u.Host
	}

	return &speedPlan{
		providerName: i18n.T("Яндекс Интернетометр", "Yandex Internetometer"),
		isYandex:     true,
		serverHost:   serverHost,
		pingURLs:     pingURLs,
		downURLs:     downURLs,
		upURLs:       upURLs,
		headers:      hdrs,
	}, nil
}

func cloudflarePlan() *speedPlan {
	return &speedPlan{
		providerName: "Cloudflare CDN",
		serverHost:   "speed.cloudflare.com",
		pingURLs:     []string{"https://speed.cloudflare.com/__down?bytes=0"},
		downURLs:     []string{"https://speed.cloudflare.com/__down?bytes=25000000"},
		upURLs:       []string{"https://speed.cloudflare.com/__up"},
		headers: map[string]string{
			"User-Agent": "HopGlass-Speedtest/1.5",
		},
	}
}

func (r *SpeedTestRunner) run(ctx context.Context, gen uint64, provider SpeedProvider, bind SourceBinding) {
	client := newSpeedHTTPClient(bind)
	defer client.CloseIdleConnections()

	var plan *speedPlan
	var fallbackNote string

	if provider == SpeedProviderYandex {
		yp, err := discoverYandexPlan(ctx, client)
		if err == nil {
			plan = yp
		} else {
			if ctx.Err() != nil {
				return
			}
			plan = cloudflarePlan()
			fallbackNote = i18n.Tf("Узел Яндекса недоступен (%s) — переключено на Cloudflare CDN", "Yandex node unavailable (%s) — switched to Cloudflare CDN", err.Error())
		}
	} else {
		plan = cloudflarePlan()
	}

	if !r.update(gen, func(s *SpeedSnapshot) {
		s.ProviderName = plan.providerName
		s.ServerHost = plan.serverHost
		s.FallbackNote = fallbackNote
		s.Phase = SpeedPing
		s.PhaseText = i18n.T("Измерение задержки (Ping / Jitter)...", "Measuring latency (Ping / Jitter)...")
		s.Progress = 0.08
	}) {
		return
	}

	// Capture the EXACT client IP observed by the active speedtest provider (Yandex or Cloudflare!)
	// Crucial for Split-VPN / Double-VPN setups where Yandex and Cloudflare see different exit IPs.
	ipCh := make(chan string, 1)
	go func() {
		ipCtx, ipCancel := context.WithTimeout(ctx, 6*time.Second)
		defer ipCancel()
		var obsIP string
		if plan.isYandex {
			obsIP = FetchYandexObservedIP(ipCtx, bind)
		} else {
			obsIP, _ = FetchCloudflareObservedIP(ipCtx, bind)
		}
		if obsIP == "" {
			if fallback := FetchPublicIPInfo(ipCtx, bind); fallback.IP != "" {
				obsIP = fallback.IP
			}
		}
		if obsIP != "" {
			r.update(gen, func(s *SpeedSnapshot) { s.ClientIP = obsIP })
		}
		ipCh <- obsIP
	}()

	// Phase 1: Ping & Jitter (8 HTTPS RTT samples over reused connection)
	pingMs, jitterMs, err := measureSpeedPing(ctx, client, plan)
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		r.fail(gen, i18n.T("Ошибка замера задержки: ", "Ping measurement error: ")+err.Error())
		return
	}
	if !r.update(gen, func(s *SpeedSnapshot) {
		s.PingMs = pingMs
		s.JitterMs = jitterMs
		s.Phase = SpeedDownload
		s.PhaseText = i18n.T("Измерение скорости приёма (Download, 4 потока)...", "Measuring download speed (4 streams)...")
		s.Progress = 0.16
	}) {
		return
	}

	// Phase 2: Multi-stream Download (7 seconds)
	dlMbps, dlPeak, dlBytes, err := r.measureDownload(ctx, gen, client, plan, 7*time.Second, 4)
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		r.fail(gen, i18n.T("Ошибка замера приёма: ", "Download measurement error: ")+err.Error())
		return
	}
	if !r.update(gen, func(s *SpeedSnapshot) {
		s.DownloadMbps = dlMbps
		s.PeakDownMbps = dlPeak
		s.DownloadedBytes = dlBytes
		s.CurrentMbps = 0
		s.Phase = SpeedUpload
		s.PhaseText = i18n.T("Измерение скорости отдачи (Upload, 4 потока)...", "Measuring upload speed (4 streams)...")
		s.Progress = 0.58
	}) {
		return
	}

	// Phase 3: Multi-stream Upload (7 seconds)
	ulMbps, ulPeak, ulBytes, err := r.measureUpload(ctx, gen, client, plan, 7*time.Second, 4)
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		r.fail(gen, i18n.T("Ошибка замера отдачи: ", "Upload measurement error: ")+err.Error())
		return
	}

	var observedIP string
	select {
	case observedIP = <-ipCh:
	case <-time.After(1500 * time.Millisecond):
	}

	now := time.Now()
	var completedItem *SpeedHistoryItem
	var cb func(SpeedHistoryItem)
	r.mu.Lock()
	if r.gen == gen {
		if observedIP == "" {
			observedIP = r.snap.ClientIP
		}
		r.snap.Running = false
		r.snap.Phase = SpeedDone
		r.snap.PhaseText = i18n.T("Замер завершён", "Test completed")
		r.snap.Progress = 1.0
		r.snap.CurrentMbps = 0
		r.snap.UploadMbps = ulMbps
		r.snap.PeakUpMbps = ulPeak
		r.snap.UploadedBytes = ulBytes
		r.snap.ClientIP = observedIP
		r.snap.FinishedAt = now
		item := SpeedHistoryItem{
			Timestamp:    now,
			ProviderName: plan.providerName,
			ServerHost:   plan.serverHost,
			ClientIP:     observedIP,
			DownloadMbps: dlMbps,
			UploadMbps:   ulMbps,
			PingMs:       pingMs,
			JitterMs:     jitterMs,
			TotalBytes:   dlBytes + ulBytes,
		}
		r.history = append([]SpeedHistoryItem{item}, r.history...)
		if len(r.history) > 500 {
			r.history = r.history[:500]
		}
		completedItem = &item
		cb = r.onComplete
	}
	r.mu.Unlock()
	if completedItem != nil && cb != nil {
		cb(*completedItem)
	}
	r.notify()
}

func (r *SpeedTestRunner) fail(gen uint64, msg string) {
	r.update(gen, func(s *SpeedSnapshot) {
		s.Running = false
		s.Phase = SpeedError
		s.PhaseText = i18n.T("Ошибка замера", "Measurement error")
		s.Error = msg
		s.CurrentMbps = 0
	})
}

func measureSpeedPing(ctx context.Context, client *http.Client, plan *speedPlan) (pingMs, jitterMs float64, err error) {
	var activeURL string
	// Find first responding latency probe + warm up TLS keep-alive
	for _, u := range plan.pingURLs {
		pCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		req, rErr := http.NewRequestWithContext(pCtx, http.MethodGet, u, nil)
		if rErr != nil {
			cancel()
			continue
		}
		for k, v := range plan.headers {
			req.Header.Set(k, v)
		}
		resp, dErr := client.Do(req)
		if dErr == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			cancel()
			if resp.StatusCode >= 200 && resp.StatusCode < 400 {
				activeURL = u
				break
			}
			continue
		}
		cancel()
	}
	if activeURL == "" {
		return 0, 0, errors.New(i18n.T("не удалось подключиться к узлу пинга", "failed to connect to ping node"))
	}

	var samples []float64
	for i := 0; i < 8; i++ {
		if ctx.Err() != nil {
			return 0, 0, ctx.Err()
		}
		pCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		req, _ := http.NewRequestWithContext(pCtx, http.MethodGet, activeURL, nil)
		for k, v := range plan.headers {
			req.Header.Set(k, v)
		}
		t0 := time.Now()
		resp, dErr := client.Do(req)
		if dErr == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			rtt := float64(time.Since(t0).Microseconds()) / 1000.0
			samples = append(samples, rtt)
		}
		cancel()
	}
	if len(samples) == 0 {
		return 0, 0, errors.New(i18n.T("нет ответа на ping-запросы", "no reply to ping probes"))
	}

	// Jitter = average absolute difference between consecutive samples
	if len(samples) > 1 {
		var diffSum float64
		for i := 1; i < len(samples); i++ {
			diffSum += math.Abs(samples[i] - samples[i-1])
		}
		jitterMs = diffSum / float64(len(samples)-1)
	}

	sorted := append([]float64(nil), samples...)
	sort.Float64s(sorted)
	// Use median of lower half / median for realistic clean latency
	mid := len(sorted) / 2
	if len(sorted)%2 == 1 {
		pingMs = sorted[mid]
	} else {
		pingMs = (sorted[mid-1] + sorted[mid]) / 2.0
	}
	return pingMs, jitterMs, nil
}

func (r *SpeedTestRunner) measureDownload(ctx context.Context, gen uint64, client *http.Client, plan *speedPlan, dur time.Duration, workers int) (avgMbps, peakMbps float64, total uint64, err error) {
	dCtx, cancel := context.WithTimeout(ctx, dur)
	defer cancel()

	var totalBytes int64
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			buf := make([]byte, 64*1024)
			urlIdx := workerID % len(plan.downURLs)
			for dCtx.Err() == nil {
				target := plan.downURLs[urlIdx%len(plan.downURLs)]
				req, rErr := http.NewRequestWithContext(dCtx, http.MethodGet, target, nil)
				if rErr != nil {
					urlIdx++
					continue
				}
				for k, v := range plan.headers {
					req.Header.Set(k, v)
				}
				resp, dErr := client.Do(req)
				if dErr != nil {
					urlIdx++
					time.Sleep(80 * time.Millisecond)
					continue
				}
				if resp.StatusCode < 200 || resp.StatusCode >= 300 {
					_ = resp.Body.Close()
					urlIdx++
					continue
				}
				for {
					n, readErr := resp.Body.Read(buf)
					if n > 0 {
						atomic.AddInt64(&totalBytes, int64(n))
					}
					if readErr != nil {
						break
					}
				}
				_ = resp.Body.Close()
			}
		}(w)
	}

	start := time.Now()
	const warmup = 900 * time.Millisecond
	var warmupBytes int64
	var warmupAt time.Time
	warmupRecorded := false

	prevBytes := int64(0)
	prevTime := start
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-dCtx.Done():
			wg.Wait()
			end := time.Now()
			finalBytes := atomic.LoadInt64(&totalBytes)
			if finalBytes == 0 {
				return 0, 0, 0, errors.New(i18n.T("не удалось получить данные приёма от сервера", "failed to receive download data from server"))
			}
			if warmupRecorded && end.Sub(warmupAt) >= 1200*time.Millisecond && finalBytes > warmupBytes {
				avgMbps = float64(finalBytes-warmupBytes) * 8.0 / (end.Sub(warmupAt).Seconds() * 1e6)
			} else {
				avgMbps = float64(finalBytes) * 8.0 / (end.Sub(start).Seconds() * 1e6)
			}
			if avgMbps > peakMbps {
				peakMbps = avgMbps
			}
			return avgMbps, peakMbps, uint64(finalBytes), nil

		case now := <-ticker.C:
			cur := atomic.LoadInt64(&totalBytes)
			dt := now.Sub(prevTime).Seconds()
			if dt <= 0 {
				dt = 0.2
			}
			instMbps := float64(cur-prevBytes) * 8.0 / (dt * 1e6)
			prevBytes = cur
			prevTime = now

			elapsed := now.Sub(start)
			if !warmupRecorded && elapsed >= warmup {
				warmupRecorded = true
				warmupBytes = cur
				warmupAt = now
			}
			if instMbps > peakMbps {
				peakMbps = instMbps
			}
			var runningAvg float64
			if warmupRecorded && now.Sub(warmupAt) > 250*time.Millisecond && cur > warmupBytes {
				runningAvg = float64(cur-warmupBytes) * 8.0 / (now.Sub(warmupAt).Seconds() * 1e6)
			} else if elapsed.Seconds() > 0 {
				runningAvg = float64(cur) * 8.0 / (elapsed.Seconds() * 1e6)
			}

			frac := float32(elapsed.Seconds() / dur.Seconds())
			if frac > 1 {
				frac = 1
			}
			r.update(gen, func(s *SpeedSnapshot) {
				s.CurrentMbps = instMbps
				s.DownloadMbps = runningAvg
				s.PeakDownMbps = peakMbps
				s.DownloadedBytes = uint64(cur)
				s.Progress = 0.16 + 0.42*frac
				s.DownHistory = append(s.DownHistory, instMbps)
				s.UpHistory = append(s.UpHistory, 0)
			})
		}
	}
}

// countingPayloadReader streams deterministic non-compressible pseudo-random bytes and counts bytes in real time.
type countingPayloadReader struct {
	payload []byte
	offset  int
	total   int
	counter *int64
}

func (c *countingPayloadReader) Read(p []byte) (int, error) {
	rem := c.total - c.offset
	if rem <= 0 {
		return 0, io.EOF
	}
	if len(p) > rem {
		p = p[:rem]
	}
	n := 0
	for n < len(p) {
		pos := (c.offset + n) % len(c.payload)
		copied := copy(p[n:], c.payload[pos:])
		n += copied
	}
	c.offset += n
	atomic.AddInt64(c.counter, int64(n))
	return n, nil
}

func makePseudoRandomChunk(size int) []byte {
	b := make([]byte, size)
	// Fast xorshift64 so payload is incompressible across proxies/TLS without touching crypto/rand overhead
	var x uint64 = 0x9e3779b97f4a7c15
	for i := 0; i < size; i++ {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		b[i] = byte(x)
	}
	return b
}

func (r *SpeedTestRunner) measureUpload(ctx context.Context, gen uint64, client *http.Client, plan *speedPlan, dur time.Duration, workers int) (avgMbps, peakMbps float64, total uint64, err error) {
	uCtx, cancel := context.WithTimeout(ctx, dur)
	defer cancel()

	// 256 KB reusable random tile streamed in 2 MB POST bodies
	tile := makePseudoRandomChunk(256 * 1024)
	const postChunkSize = 2 * 1024 * 1024

	var totalBytes int64
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			urlIdx := workerID % len(plan.upURLs)
			for uCtx.Err() == nil {
				target := plan.upURLs[urlIdx%len(plan.upURLs)]
				body := &countingPayloadReader{
					payload: tile,
					total:   postChunkSize,
					counter: &totalBytes,
				}
				req, rErr := http.NewRequestWithContext(uCtx, http.MethodPost, target, body)
				if rErr != nil {
					urlIdx++
					continue
				}
				req.ContentLength = postChunkSize
				req.Header.Set("Content-Type", "application/octet-stream")
				for k, v := range plan.headers {
					req.Header.Set(k, v)
				}
				resp, dErr := client.Do(req)
				if dErr != nil {
					urlIdx++
					time.Sleep(80 * time.Millisecond)
					continue
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode < 200 || resp.StatusCode >= 300 {
					urlIdx++
				}
			}
		}(w)
	}

	start := time.Now()
	const warmup = 900 * time.Millisecond
	var warmupBytes int64
	var warmupAt time.Time
	warmupRecorded := false

	prevBytes := int64(0)
	prevTime := start
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-uCtx.Done():
			wg.Wait()
			end := time.Now()
			finalBytes := atomic.LoadInt64(&totalBytes)
			if finalBytes == 0 {
				return 0, 0, 0, errors.New(i18n.T("не удалось передать данные отдачи на сервер", "failed to transmit upload data to server"))
			}
			if warmupRecorded && end.Sub(warmupAt) >= 1200*time.Millisecond && finalBytes > warmupBytes {
				avgMbps = float64(finalBytes-warmupBytes) * 8.0 / (end.Sub(warmupAt).Seconds() * 1e6)
			} else {
				avgMbps = float64(finalBytes) * 8.0 / (end.Sub(start).Seconds() * 1e6)
			}
			if avgMbps > peakMbps {
				peakMbps = avgMbps
			}
			return avgMbps, peakMbps, uint64(finalBytes), nil

		case now := <-ticker.C:
			cur := atomic.LoadInt64(&totalBytes)
			dt := now.Sub(prevTime).Seconds()
			if dt <= 0 {
				dt = 0.2
			}
			instMbps := float64(cur-prevBytes) * 8.0 / (dt * 1e6)
			prevBytes = cur
			prevTime = now

			elapsed := now.Sub(start)
			if !warmupRecorded && elapsed >= warmup {
				warmupRecorded = true
				warmupBytes = cur
				warmupAt = now
			}
			if instMbps > peakMbps {
				peakMbps = instMbps
			}
			var runningAvg float64
			if warmupRecorded && now.Sub(warmupAt) > 250*time.Millisecond && cur > warmupBytes {
				runningAvg = float64(cur-warmupBytes) * 8.0 / (now.Sub(warmupAt).Seconds() * 1e6)
			} else if elapsed.Seconds() > 0 {
				runningAvg = float64(cur) * 8.0 / (elapsed.Seconds() * 1e6)
			}

			frac := float32(elapsed.Seconds() / dur.Seconds())
			if frac > 1 {
				frac = 1
			}
			r.update(gen, func(s *SpeedSnapshot) {
				s.CurrentMbps = instMbps
				s.UploadMbps = runningAvg
				s.PeakUpMbps = peakMbps
				s.UploadedBytes = uint64(cur)
				s.Progress = 0.58 + 0.42*frac
				s.DownHistory = append(s.DownHistory, 0)
				s.UpHistory = append(s.UpHistory, instMbps)
			})
		}
	}
}
