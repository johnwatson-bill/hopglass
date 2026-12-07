package netcore

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"hopglass/internal/i18n"
)

// HopGeoKind classifies an IP address for map placement and privacy rules.
type HopGeoKind string

const (
	GeoUnknown      HopGeoKind = ""
	GeoPrivate      HopGeoKind = "private"
	GeoCGNAT        HopGeoKind = "cgnat"
	GeoPublic       HopGeoKind = "public"
	GeoLookupFailed HopGeoKind = "failed"
)

// SpeedOfLightVerdict classifies whether a hop's minimum RTT is physically plausible
// for its great-circle distance from Home (mirroring whilo-trace's speed-of-light check).
type SpeedOfLightVerdict string

const (
	SoLNone       SpeedOfLightVerdict = ""
	SoLOK         SpeedOfLightVerdict = "ok"
	SoLDoubtful   SpeedOfLightVerdict = "doubtful"
	SoLImpossible SpeedOfLightVerdict = "impossible"
)

const (
	earthRadiusKm           = 6371.0088
	speedOfLightKmPerMs     = 299.792458       // vacuum c in km/ms
	fiberSpeedKmPerMs       = 299.792458 / 1.5 // optical fiber ~c/1.5 in km/ms
	speedOfLightToleranceMs = 1.0              // 1 ms measurement tolerance (same as whilo-trace)
	LongJumpThresholdKm     = 4500.0           // transoceanic jump threshold in km (same as whilo-trace)
	defaultGeoCacheLimit    = 2048
	geoBatchChunkSize       = 100
	geoFallbackConcurrency  = 3
)

// HopGeoInfo holds geolocation and network ownership metadata for a single hop IP.
type HopGeoInfo struct {
	IP          string     `json:"ip,omitempty"`
	Kind        HopGeoKind `json:"kind,omitempty"`
	City        string     `json:"city,omitempty"`
	Region      string     `json:"region,omitempty"`
	Country     string     `json:"country,omitempty"`
	CountryCode string     `json:"country_code,omitempty"`
	Latitude    float64    `json:"lat,omitempty"`
	Longitude   float64    `json:"lon,omitempty"`
	HasCoords   bool       `json:"has_coords,omitempty"`
	ASN         string     `json:"asn,omitempty"`
	ISP         string     `json:"isp,omitempty"`
	Org         string     `json:"org,omitempty"`
	Source      string     `json:"source,omitempty"`
	Error       string     `json:"error,omitempty"`
}

// ShortLabel returns a compact human-readable location string for table rows and map labels.
func (g HopGeoInfo) ShortLabel() string {
	switch g.Kind {
	case GeoPrivate:
		return i18n.T("LAN (локальная сеть)", "LAN (local network)")
	case GeoCGNAT:
		return i18n.T("CGNAT (провайдер)", "CGNAT (ISP)")
	case GeoLookupFailed:
		return i18n.T("GeoIP недоступен", "GeoIP unavailable")
	}
	var parts []string
	if g.CountryCode != "" {
		parts = append(parts, g.CountryCode)
	}
	if g.City != "" {
		parts = append(parts, g.City)
	} else if g.Country != "" {
		parts = append(parts, g.Country)
	}
	if len(parts) == 0 {
		return "—"
	}
	return strings.Join(parts, " · ")
}

// CityOrCountry returns the shortest map-friendly place name.
func (g HopGeoInfo) CityOrCountry() string {
	if g.City != "" {
		if g.CountryCode != "" {
			return g.City + ", " + g.CountryCode
		}
		return g.City
	}
	if g.Country != "" {
		return g.Country
	}
	if g.CountryCode != "" {
		return g.CountryCode
	}
	return ""
}

// ProviderShort returns a compact ASN + ISP/Org summary.
func (g HopGeoInfo) ProviderShort() string {
	prov := g.ISP
	if prov == "" {
		prov = g.Org
	}
	if g.ASN != "" && prov != "" {
		if strings.HasPrefix(strings.ToUpper(prov), strings.ToUpper(g.ASN)) {
			return prov
		}
		return g.ASN + " " + prov
	}
	if prov != "" {
		return prov
	}
	return g.ASN
}

// HomeLocation describes the origin point of the trace (the user's external IP location
// or an inferred fallback from the first geolocated hop).
type HomeLocation struct {
	IP          string  `json:"ip,omitempty"`
	City        string  `json:"city,omitempty"`
	Country     string  `json:"country,omitempty"`
	CountryCode string  `json:"country_code,omitempty"`
	Latitude    float64 `json:"lat,omitempty"`
	Longitude   float64 `json:"lon,omitempty"`
	HasCoords   bool    `json:"has_coords,omitempty"`
	ISP         string  `json:"isp,omitempty"`
	ASN         string  `json:"asn,omitempty"`
	IsFallback  bool    `json:"is_fallback,omitempty"`
}

// HomeLocationFromPublicIP converts PublicIPInfo from monitorTab into HomeLocation.
func HomeLocationFromPublicIP(p PublicIPInfo) HomeLocation {
	hasCoords := isValidLatLon(p.Latitude, p.Longitude)
	return HomeLocation{
		IP:          p.IP,
		City:        p.City,
		Country:     p.Country,
		CountryCode: p.CountryCode,
		Latitude:    p.Latitude,
		Longitude:   p.Longitude,
		HasCoords:   hasCoords,
		ISP:         p.ISP,
		ASN:         p.ASN,
	}
}

func isValidLatLon(lat, lon float64) bool {
	if math.IsNaN(lat) || math.IsNaN(lon) || math.IsInf(lat, 0) || math.IsInf(lon, 0) {
		return false
	}
	if lat < -90 || lat > 90 || lon < -180 || lon > 180 {
		return false
	}
	// Exact (0, 0) is Null Island (Gulf of Guinea) and indicates missing coordinates from an API.
	if lat == 0 && lon == 0 {
		return false
	}
	return true
}

// LocalNetworkMatcher matches IP addresses that belong to any active Windows adapter's
// local subnet (CIDR) or configured gateway — even when an admin/router uses a non-RFC1918
// address space locally (for example 198.51.100.0/24 instead of 192.168.1.0/24).
type LocalNetworkMatcher struct {
	nets     []*net.IPNet
	gateways map[string]struct{}
}

// NewLocalNetworkMatcher builds a matcher from the host's active network interfaces.
func NewLocalNetworkMatcher(ifaces []InterfaceInfo) *LocalNetworkMatcher {
	m := &LocalNetworkMatcher{
		gateways: make(map[string]struct{}),
	}
	for _, inf := range ifaces {
		for _, cidr := range inf.IPv4 {
			_, ipNet, err := net.ParseCIDR(strings.TrimSpace(cidr))
			if err == nil && ipNet != nil {
				// Ignore /0 default catch-all if ever reported
				ones, _ := ipNet.Mask.Size()
				if ones >= 8 {
					m.nets = append(m.nets, ipNet)
				}
			}
		}
		if inf.IPv4Addr != "" {
			if ip := net.ParseIP(strings.TrimSpace(inf.IPv4Addr)); ip != nil {
				m.gateways[ip.String()] = struct{}{}
			}
		}
		for _, gw := range inf.Gateways {
			if ip := net.ParseIP(strings.TrimSpace(gw)); ip != nil && !ip.IsUnspecified() {
				m.gateways[ip.String()] = struct{}{}
			}
		}
	}
	return m
}

// Contains reports whether ipStr is a local adapter IP, gateway, or lies inside a local adapter subnet.
func (m *LocalNetworkMatcher) Contains(ipStr string) bool {
	if m == nil {
		return false
	}
	s := strings.TrimSpace(ipStr)
	if s == "" || s == "*" {
		return false
	}
	if _, ok := m.gateways[s]; ok {
		return true
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return false
	}
	for _, n := range m.nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// ApplyLocalTopologyClassification reclassifies hops that belong to a local adapter subnet/gateway
// OR sit before a local-latency (<15ms) RFC1918 LAN hop in the initial router chain (e.g. a router
// configured with non-RFC1918 198.51.100.1 followed by 192.168.1.1 and 192.168.2.1).
// Distant private targets behind a public VPN tunnel (>15ms or Reached) are NOT affected.
func ApplyLocalTopologyClassification(hops []HopStats, local *LocalNetworkMatcher) {
	// Pass 1: Explicit match against host's local adapters/subnets/gateways
	if local != nil {
		for i := range hops {
			if hops[i].IP != "" && hops[i].IP != "*" && local.Contains(hops[i].IP) {
				hops[i].Geo = HopGeoInfo{
					IP:     hops[i].IP,
					Kind:   GeoPrivate,
					Source: "local-if",
				}
			}
		}
	}

	// Pass 2: Any non-destination hop with low local latency (<15ms) preceding a low-latency
	// GeoPrivate hop must also be inside the local router chain — packets cannot travel to
	// another continent and return to a local 192.168.x.x router at <15ms.
	const maxLocalHopMs = 15.0
	lastLocalLANIdx := -1
	for i, h := range hops {
		if h.Reached {
			break
		}
		if h.Geo.Kind == GeoPrivate && (h.Recv == 0 || h.BestMs < maxLocalHopMs) {
			lastLocalLANIdx = i
		}
	}
	if lastLocalLANIdx > 0 {
		for i := 0; i < lastLocalLANIdx; i++ {
			h := &hops[i]
			if h.IP == "" || h.IP == "*" || h.Reached {
				continue
			}
			if h.Geo.Kind == GeoPrivate || h.Geo.Kind == GeoCGNAT {
				continue
			}
			if h.Recv == 0 || h.BestMs < maxLocalHopMs {
				h.Geo = HopGeoInfo{
					IP:     h.IP,
					Kind:   GeoPrivate,
					Source: "local-topo",
				}
			}
		}
	}
}

// ClassifyIPScope determines whether an IP string is private/LAN, CGNAT (RFC 6598), public, or unknown.
func ClassifyIPScope(ipStr string) HopGeoKind {
	s := strings.TrimSpace(ipStr)
	if s == "" || s == "*" {
		return GeoUnknown
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return GeoUnknown
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
		return GeoPrivate
	}
	if v4 := ip.To4(); v4 != nil {
		// RFC 6598 Shared Address Space (Carrier-Grade NAT): 100.64.0.0/10
		if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
			return GeoCGNAT
		}
		// Multicast / documentation / benchmark ranges are not routable public targets
		if ip.IsMulticast() {
			return GeoPrivate
		}
	}
	return GeoPublic
}

// MaskIPForPrivacy hides sensitive local, home, and first-mile ISP IPs for safe screenshot sharing.
func MaskIPForPrivacy(ipStr string, kind HopGeoKind, ttl int, isHome bool) string {
	s := strings.TrimSpace(ipStr)
	if s == "" || s == "*" {
		return s
	}
	if isHome {
		return "xxx.xxx.x.x"
	}
	if kind == GeoPrivate {
		return i18n.T("[скрыто LAN]", "[hidden LAN]")
	}
	if kind == GeoCGNAT {
		return i18n.T("[скрыто CGNAT]", "[hidden CGNAT]")
	}
	// Hide first two hops of local ISP perimeter (mirrors whilo-trace publish/privacy mode).
	if ttl > 0 && ttl <= 2 {
		return "xxx.xxx.x.x"
	}
	return s
}

// HaversineKm calculates the great-circle distance in kilometers between two WGS84 points.
func HaversineKm(lat1, lon1, lat2, lon2 float64) float64 {
	if math.IsNaN(lat1) || math.IsNaN(lon1) || math.IsNaN(lat2) || math.IsNaN(lon2) {
		return 0
	}
	const deg2rad = math.Pi / 180.0
	phi1 := lat1 * deg2rad
	phi2 := lat2 * deg2rad
	dPhi := (lat2 - lat1) * deg2rad
	dLam := (lon2 - lon1) * deg2rad

	sinHalfPhi := math.Sin(dPhi / 2.0)
	sinHalfLam := math.Sin(dLam / 2.0)
	a := sinHalfPhi*sinHalfPhi + math.Cos(phi1)*math.Cos(phi2)*sinHalfLam*sinHalfLam
	if a > 1.0 {
		a = 1.0
	}
	if a < 0.0 {
		a = 0.0
	}
	c := 2.0 * math.Atan2(math.Sqrt(a), math.Sqrt(1.0-a))
	return earthRadiusKm * c
}

// EvaluateSpeedOfLight checks whether the best observed round-trip time (bestMs) is physically
// possible for a given great-circle distance (distKm) in optical fiber (~c/1.5) and vacuum (c).
// Returns (verdict, fiberMinRTTMs, vacuumMinRTTMs).
func EvaluateSpeedOfLight(distKm, bestMs float64, recv int) (SpeedOfLightVerdict, float64, float64) {
	if recv <= 0 || distKm <= 0 || math.IsNaN(distKm) || math.IsNaN(bestMs) || bestMs < 0 {
		return SoLNone, 0, 0
	}
	vacuumMinMs := 2.0 * distKm / speedOfLightKmPerMs
	fiberMinMs := 2.0 * distKm / fiberSpeedKmPerMs

	if bestMs+speedOfLightToleranceMs < vacuumMinMs {
		return SoLImpossible, fiberMinMs, vacuumMinMs
	}
	if bestMs+speedOfLightToleranceMs < fiberMinMs {
		return SoLDoubtful, fiberMinMs, vacuumMinMs
	}
	return SoLOK, fiberMinMs, vacuumMinMs
}

// GreatCircleSegments generates smooth spherical linear interpolation (SLERP) points along the
// shortest path between (lat1, lon1) and (lat2, lon2). Each returned polyline is a slice of
// [2]float64{lat, lon}; when an arc crosses the antimeridian (±180° longitude), it is cleanly
// split into two segments at the map edge so it never streaks horizontally across the map.
func GreatCircleSegments(lat1, lon1, lat2, lon2 float64, steps int) [][][2]float64 {
	if steps < 2 {
		steps = 2
	}
	if steps > 128 {
		steps = 128
	}

	const deg2rad = math.Pi / 180.0
	const rad2deg = 180.0 / math.Pi

	toVec := func(lat, lon float64) (float64, float64, float64) {
		p := lat * deg2rad
		l := lon * deg2rad
		cp := math.Cos(p)
		return cp * math.Cos(l), cp * math.Sin(l), math.Sin(p)
	}

	x1, y1, z1 := toVec(lat1, lon1)
	x2, y2, z2 := toVec(lat2, lon2)
	dot := x1*x2 + y1*y2 + z1*z2
	if dot > 1.0 {
		dot = 1.0
	}
	if dot < -1.0 {
		dot = -1.0
	}
	omega := math.Acos(dot)

	// Very close or identical points
	if omega < 1e-6 {
		return [][][2]float64{{{lat1, lon1}, {lat2, lon2}}}
	}

	sinOmega := math.Sin(omega)
	pts := make([][2]float64, 0, steps+1)
	for i := 0; i <= steps; i++ {
		t := float64(i) / float64(steps)
		var x, y, z float64
		if sinOmega < 1e-6 {
			// Nearly antipodal fallback: linear interpolation normalized
			x = (1-t)*x1 + t*x2
			y = (1-t)*y1 + t*y2
			z = (1-t)*z1 + t*z2
			n := math.Sqrt(x*x + y*y + z*z)
			if n > 0 {
				x, y, z = x/n, y/n, z/n
			}
		} else {
			a := math.Sin((1-t)*omega) / sinOmega
			b := math.Sin(t*omega) / sinOmega
			x = a*x1 + b*x2
			y = a*y1 + b*y2
			z = a*z1 + b*z2
		}
		lat := math.Atan2(z, math.Sqrt(x*x+y*y)) * rad2deg
		lon := math.Atan2(y, x) * rad2deg
		pts = append(pts, [2]float64{lat, lon})
	}

	// Split at antimeridian crossings (|lon[i] - lon[i-1]| > 180)
	var segments [][][2]float64
	cur := [][2]float64{pts[0]}
	for i := 1; i < len(pts); i++ {
		prev := pts[i-1]
		next := pts[i]
		dLon := next[1] - prev[1]
		if math.Abs(dLon) > 180.0 {
			// Compute crossing latitude where unwrapped longitude hits ±180
			var edgeFrom, edgeTo float64
			var frac float64
			if dLon > 180.0 {
				// Crossed from negative (-179) to positive (+179) -> edge is -180 -> +180
				edgeFrom = -180.0
				edgeTo = 180.0
				span := (prev[1] - (-180.0)) + (180.0 - next[1])
				if span > 0 {
					frac = (prev[1] - (-180.0)) / span
				}
			} else {
				// Crossed from positive (+179) to negative (-179) -> edge is +180 -> -180
				edgeFrom = 180.0
				edgeTo = -180.0
				span := (180.0 - prev[1]) + (next[1] - (-180.0))
				if span > 0 {
					frac = (180.0 - prev[1]) / span
				}
			}
			crossLat := prev[0] + frac*(next[0]-prev[0])
			cur = append(cur, [2]float64{crossLat, edgeFrom})
			segments = append(segments, cur)
			cur = [][2]float64{{crossLat, edgeTo}, next}
		} else {
			cur = append(cur, next)
		}
	}
	if len(cur) > 0 {
		segments = append(segments, cur)
	}
	return segments
}

// FindLongJumpIndex scans consecutive [lat, lon] points and returns the index of the first
// segment whose great-circle distance exceeds LongJumpThresholdKm (4500 km), or (-1, 0).
func FindLongJumpIndex(points [][2]float64) (int, float64) {
	for i := 0; i+1 < len(points); i++ {
		d := HaversineKm(points[i][0], points[i][1], points[i+1][0], points[i+1][1])
		if d > LongJumpThresholdKm {
			return i, d
		}
	}
	return -1, 0
}

// HopGeoResolver resolves public hop IPs into city/country/coordinates/ASN via batched HTTP APIs
// with bounded caching, singleflight deduplication, and multi-provider fallback.
type HopGeoResolver struct {
	mu             sync.Mutex
	cache          map[string]HopGeoInfo
	cacheOrder     []string
	maxCache       int
	inFlight       map[string]struct{}
	ipAPIBatchURL  string
	ipWhoisBaseURL string
	ipInfoBaseURL  string
	clientFactory  func(SourceBinding) *http.Client
}

// NewHopGeoResolver constructs a resolver using ip-api.com/batch with HTTPS fallbacks
// ipwho.is and ipinfo.io (same trusted providers already used in ipinfo.go).
func NewHopGeoResolver() *HopGeoResolver {
	return &HopGeoResolver{
		cache:    make(map[string]HopGeoInfo),
		maxCache: defaultGeoCacheLimit,
		inFlight: make(map[string]struct{}),
		// JUSTIFIED-BY: ip-api.com free batch endpoint supports up to 100 IPs per POST only over HTTP (HTTPS requires paid key); HTTPS fallbacks ipwho.is and ipinfo.io are tried automatically if batch fails. | UPGRADE: switch to HTTPS or bundled offline DB if binary size limit is raised or a free HTTPS batch GeoIP endpoint becomes available.
		ipAPIBatchURL:  "http://ip-api.com/batch?fields=status,message,query,country,countryCode,regionName,city,lat,lon,isp,org,as&lang=ru",
		ipWhoisBaseURL: "https://ipwho.is/",
		ipInfoBaseURL:  "https://ipinfo.io/",
		clientFactory:  defaultGeoHTTPClient,
	}
}

func defaultGeoHTTPClient(bind SourceBinding) *http.Client {
	dialer := MakeTCPDialer(bind, 5*time.Second, 0)
	return &http.Client{
		Timeout: 7 * time.Second,
		Transport: &http.Transport{
			DialContext:         dialer.DialContext,
			ForceAttemptHTTP2:   true,
			TLSHandshakeTimeout: 4 * time.Second,
			DisableKeepAlives:   true,
		},
	}
}

// GetCached returns cached geolocation for an IP or immediately classifies local/CGNAT IPs.
func (r *HopGeoResolver) GetCached(ip string) (HopGeoInfo, bool) {
	s := strings.TrimSpace(ip)
	scope := ClassifyIPScope(s)
	switch scope {
	case GeoUnknown:
		return HopGeoInfo{}, false
	case GeoPrivate:
		return HopGeoInfo{IP: s, Kind: GeoPrivate, Source: "local"}, true
	case GeoCGNAT:
		return HopGeoInfo{IP: s, Kind: GeoCGNAT, Source: "local"}, true
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	info, ok := r.cache[s]
	return info, ok
}

// NeedsLookup returns true if ip is a public IP not yet cached and not currently in flight.
func (r *HopGeoResolver) NeedsLookup(ip string) bool {
	s := strings.TrimSpace(ip)
	if ClassifyIPScope(s) != GeoPublic {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.cache[s]; ok {
		return false
	}
	if _, busy := r.inFlight[s]; busy {
		return false
	}
	return true
}

func (r *HopGeoResolver) putCacheLocked(ip string, info HopGeoInfo) {
	if _, exists := r.cache[ip]; !exists {
		if r.maxCache > 0 && len(r.cacheOrder) >= r.maxCache {
			evict := r.cacheOrder[0]
			r.cacheOrder = r.cacheOrder[1:]
			delete(r.cache, evict)
		}
		r.cacheOrder = append(r.cacheOrder, ip)
	}
	r.cache[ip] = info
}

// ResolveBatch resolves a batch of IPs, skipping private/CGNAT and cached entries, and stores
// results in the bounded cache. Cancelled lookups are not cached as permanent failures.
func (r *HopGeoResolver) ResolveBatch(ctx context.Context, bind SourceBinding, ips []string) map[string]HopGeoInfo {
	out := make(map[string]HopGeoInfo, len(ips))
	var toFetch []string
	seen := make(map[string]struct{}, len(ips))

	r.mu.Lock()
	for _, raw := range ips {
		ip := strings.TrimSpace(raw)
		if ip == "" || ip == "*" {
			continue
		}
		if _, dup := seen[ip]; dup {
			continue
		}
		seen[ip] = struct{}{}

		scope := ClassifyIPScope(ip)
		switch scope {
		case GeoUnknown:
			continue
		case GeoPrivate:
			out[ip] = HopGeoInfo{IP: ip, Kind: GeoPrivate, Source: "local"}
			continue
		case GeoCGNAT:
			out[ip] = HopGeoInfo{IP: ip, Kind: GeoCGNAT, Source: "local"}
			continue
		}

		if cached, ok := r.cache[ip]; ok {
			out[ip] = cached
			continue
		}
		if _, busy := r.inFlight[ip]; busy {
			continue
		}
		r.inFlight[ip] = struct{}{}
		toFetch = append(toFetch, ip)
	}
	r.mu.Unlock()

	if len(toFetch) == 0 {
		return out
	}

	defer func() {
		r.mu.Lock()
		for _, ip := range toFetch {
			delete(r.inFlight, ip)
		}
		r.mu.Unlock()
	}()

	client := r.clientFactory(bind)
	resolved := make(map[string]HopGeoInfo, len(toFetch))
	var missing []string

	// Step 1: Try ip-api.com batch in chunks of 100
	if r.ipAPIBatchURL != "" {
		for start := 0; start < len(toFetch); start += geoBatchChunkSize {
			if ctx.Err() != nil {
				return out
			}
			end := start + geoBatchChunkSize
			if end > len(toFetch) {
				end = len(toFetch)
			}
			chunk := toFetch[start:end]
			batchCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
			batchRes, err := r.fetchIPAPIBatch(batchCtx, client, chunk)
			cancel()
			if err == nil {
				for ip, info := range batchRes {
					resolved[ip] = info
				}
			}
		}
	}

	for _, ip := range toFetch {
		if _, ok := resolved[ip]; !ok {
			missing = append(missing, ip)
		}
	}

	// Step 2: Per-IP HTTPS fallbacks (ipwho.is -> ipinfo.io) with bounded concurrency
	if len(missing) > 0 && ctx.Err() == nil {
		sem := make(chan struct{}, geoFallbackConcurrency)
		var wg sync.WaitGroup
		var resMu sync.Mutex

		for _, ip := range missing {
			if ctx.Err() != nil {
				break
			}
			wg.Add(1)
			sem <- struct{}{}
			go func(targetIP string) {
				defer wg.Done()
				defer func() { <-sem }()

				info, cancelled := r.fetchSingleFallback(ctx, client, targetIP)
				if cancelled {
					return
				}
				resMu.Lock()
				resolved[targetIP] = info
				resMu.Unlock()
			}(ip)
		}
		wg.Wait()
	}

	// Commit resolved entries (including explicit GeoLookupFailed) unless context was cancelled
	r.mu.Lock()
	for ip, info := range resolved {
		r.putCacheLocked(ip, info)
		out[ip] = info
	}
	r.mu.Unlock()
	return out
}

func (r *HopGeoResolver) fetchIPAPIBatch(ctx context.Context, client *http.Client, ips []string) (map[string]HopGeoInfo, error) {
	payload, err := json.Marshal(ips)
	if err != nil {
		return nil, err
	}
	batchURL := r.ipAPIBatchURL
	if strings.HasSuffix(batchURL, "&lang=ru") {
		batchURL = strings.TrimSuffix(batchURL, "ru") + i18n.T("ru", "en")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, batchURL, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "HopGlass/2.0 (+https://update.pcheck.info)")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("ip-api batch HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return nil, err
	}

	var rows []struct {
		Status      string  `json:"status"`
		Message     string  `json:"message"`
		Query       string  `json:"query"`
		Country     string  `json:"country"`
		CountryCode string  `json:"countryCode"`
		RegionName  string  `json:"regionName"`
		City        string  `json:"city"`
		Lat         float64 `json:"lat"`
		Lon         float64 `json:"lon"`
		ISP         string  `json:"isp"`
		Org         string  `json:"org"`
		AS          string  `json:"as"`
	}
	if err := json.Unmarshal(body, &rows); err != nil {
		return nil, err
	}

	out := make(map[string]HopGeoInfo, len(rows))
	for _, row := range rows {
		if row.Status != "success" || row.Query == "" {
			continue
		}
		if !isValidLatLon(row.Lat, row.Lon) {
			continue
		}
		asn := ""
		if fields := strings.Fields(row.AS); len(fields) > 0 && strings.HasPrefix(strings.ToUpper(fields[0]), "AS") {
			asn = strings.ToUpper(fields[0])
		}
		out[row.Query] = HopGeoInfo{
			IP:          row.Query,
			Kind:        GeoPublic,
			City:        row.City,
			Region:      row.RegionName,
			Country:     row.Country,
			CountryCode: strings.ToUpper(row.CountryCode),
			Latitude:    row.Lat,
			Longitude:   row.Lon,
			HasCoords:   true,
			ASN:         asn,
			ISP:         row.ISP,
			Org:         row.Org,
			Source:      "ip-api.com",
		}
	}
	return out, nil
}

func (r *HopGeoResolver) fetchSingleFallback(ctx context.Context, client *http.Client, ip string) (HopGeoInfo, bool) {
	if ctx.Err() != nil {
		return HopGeoInfo{}, true
	}
	var lastErr error

	if r.ipWhoisBaseURL != "" {
		wCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		info, err := r.fetchFromIPWhoisSingle(wCtx, client, ip)
		cancel()
		if err == nil && info.HasCoords {
			return info, false
		}
		if ctx.Err() != nil {
			return HopGeoInfo{}, true
		}
		if err != nil {
			lastErr = err
		}
	}

	if r.ipInfoBaseURL != "" {
		iCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		info, err := r.fetchFromIPInfoSingle(iCtx, client, ip)
		cancel()
		if err == nil && info.HasCoords {
			return info, false
		}
		if ctx.Err() != nil {
			return HopGeoInfo{}, true
		}
		if err != nil {
			lastErr = err
		}
	}

	errText := i18n.T("GeoIP сервисы не вернули координаты", "GeoIP services did not return coordinates")
	if lastErr != nil {
		errText = lastErr.Error()
	}
	return HopGeoInfo{
		IP:        ip,
		Kind:      GeoLookupFailed,
		HasCoords: false,
		Error:     errText,
	}, false
}

func (r *HopGeoResolver) fetchFromIPWhoisSingle(ctx context.Context, client *http.Client, ip string) (HopGeoInfo, error) {
	var resp ipWhoisAPIResponse
	url := strings.TrimRight(r.ipWhoisBaseURL, "/") + "/" + ip + "?lang=" + i18n.T("ru", "en")
	if err := doJSONGet(ctx, client, url, &resp); err != nil {
		return HopGeoInfo{}, err
	}
	if !resp.Success {
		if resp.Message != "" {
			return HopGeoInfo{}, fmt.Errorf("ipwho.is: %s", resp.Message)
		}
		return HopGeoInfo{}, fmt.Errorf("ipwho.is: lookup failed")
	}
	if !isValidLatLon(resp.Latitude, resp.Longitude) {
		return HopGeoInfo{}, fmt.Errorf("ipwho.is: missing coordinates")
	}
	asn := ""
	if resp.Connection.ASN > 0 {
		asn = fmt.Sprintf("AS%d", resp.Connection.ASN)
	}
	return HopGeoInfo{
		IP:          ip,
		Kind:        GeoPublic,
		City:        resp.City,
		Region:      resp.Region,
		Country:     resp.Country,
		CountryCode: strings.ToUpper(resp.CountryCode),
		Latitude:    resp.Latitude,
		Longitude:   resp.Longitude,
		HasCoords:   true,
		ASN:         asn,
		ISP:         resp.Connection.ISP,
		Org:         resp.Connection.Org,
		Source:      "ipwho.is",
	}, nil
}

func (r *HopGeoResolver) fetchFromIPInfoSingle(ctx context.Context, client *http.Client, ip string) (HopGeoInfo, error) {
	var resp ipInfoAPIResponse
	url := strings.TrimRight(r.ipInfoBaseURL, "/") + "/" + ip + "/json"
	if err := doJSONGet(ctx, client, url, &resp); err != nil {
		return HopGeoInfo{}, err
	}
	lat, lon, ok := parseLocPair(resp.Loc)
	if !ok || !isValidLatLon(lat, lon) {
		return HopGeoInfo{}, fmt.Errorf("ipinfo.io: missing or invalid coordinates")
	}
	asn, isp := splitASNOrg(resp.Org)
	return HopGeoInfo{
		IP:          ip,
		Kind:        GeoPublic,
		City:        resp.City,
		Region:      resp.Region,
		CountryCode: strings.ToUpper(resp.Country),
		Latitude:    lat,
		Longitude:   lon,
		HasCoords:   true,
		ASN:         asn,
		ISP:         isp,
		Org:         isp,
		Source:      "ipinfo.io",
	}, nil
}
