package netcore

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"hopglass/internal/i18n"
)

// MTRDiagnosis summarizes automated whilo-trace-style route health diagnostics.
type MTRDiagnosis struct {
	Severity          string // "ok", "info", "warn", "crit"
	Headline          string
	Detail            string
	ProblemTTL        int
	Zone              string // "локальная сеть / роутер", "сеть провайдера", "магистральный участок"
	RateLimitedTTLs   []int
	TotalRouteChanges int
	TargetLossPct     float64
	TargetAvgMs       float64
	TargetP95Ms       float64
}

// ComputePercentile95 returns the 95th percentile (nearest-rank) of valid (>=0) RTT samples.
func ComputePercentile95(samples []float64) float64 {
	var valid []float64
	for _, v := range samples {
		if v >= 0 && !math.IsNaN(v) && !math.IsInf(v, 0) {
			valid = append(valid, v)
		}
	}
	if len(valid) == 0 {
		return 0
	}
	sort.Float64s(valid)
	idx := int(math.Ceil(0.95*float64(len(valid)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(valid) {
		idx = len(valid) - 1
	}
	return valid[idx]
}

// DiagnoseMTRRoute analyzes an MTRSnapshot to separate real packet loss from intermediate router
// ICMP rate-limiting, pinpoint where sustained loss begins, detect route changes, and flag jitter.
func DiagnoseMTRRoute(snap MTRSnapshot) MTRDiagnosis {
	if len(snap.Hops) == 0 || snap.Rounds == 0 {
		return MTRDiagnosis{
			Severity: "info",
			Headline: i18n.T("Запустите трассировку для автоматической диагностики маршрута", "Start a trace for automatic route diagnostics"),
		}
	}

	totalChanges := 0
	for _, h := range snap.Hops {
		totalChanges += h.RouteChanges
	}

	// Locate destination hop (prefer first Reached hop, else last hop that responded at least once)
	targetIdx := -1
	for i, h := range snap.Hops {
		if h.Reached {
			targetIdx = i
			break
		}
	}
	if targetIdx < 0 {
		for i := len(snap.Hops) - 1; i >= 0; i-- {
			if snap.Hops[i].Recv > 0 {
				targetIdx = i
				break
			}
		}
	}

	if targetIdx < 0 {
		return MTRDiagnosis{
			Severity:          "crit",
			Headline:          i18n.T("Ни один узел маршрута не отвечает", "No route hops are responding"),
			Detail:            i18n.T("Проверьте подключение к сети, выбранный адаптер или попробуйте режим TCP SYN.", "Check your network connection, selected adapter, or try TCP SYN mode."),
			TotalRouteChanges: totalChanges,
		}
	}

	tgt := snap.Hops[targetIdx]
	diag := MTRDiagnosis{
		TotalRouteChanges: totalChanges,
		TargetLossPct:     tgt.LossPct,
		TargetAvgMs:       tgt.AvgMs,
		TargetP95Ms:       tgt.P95Ms,
	}

	// 1. Real sustained packet loss reaching the destination (>= 2% loss on target)
	if tgt.Sent >= 2 && tgt.LossPct >= 2.0 {
		// Walk backward from destination to find the earliest hop where continuous loss (>= 2%) starts
		startIdx := targetIdx
		for i := targetIdx - 1; i >= 0; i-- {
			h := snap.Hops[i]
			if h.Sent == 0 {
				continue
			}
			// Ignore silent "*" hops that never answer ICMP; stop when we hit a healthy responding hop (< 2% loss)
			if h.Recv > 0 && h.LossPct < 2.0 {
				break
			}
			if h.Recv > 0 && h.LossPct >= 2.0 {
				startIdx = i
			}
		}
		prob := snap.Hops[startIdx]
		zone := classifyProblemZone(prob)
		diag.ProblemTTL = prob.TTL
		diag.Zone = zone
		if tgt.LossPct >= 15.0 {
			diag.Severity = "crit"
		} else {
			diag.Severity = "warn"
		}
		diag.Headline = i18n.Tf("Потери пакетов (%.1f%%) начинаются с хопа #%d — %s", "Packet loss (%.1f%%) starts at hop #%d — %s", tgt.LossPct, prob.TTL, zone)
		where := prob.IP
		if lbl := prob.Geo.ShortLabel(); lbl != "—" {
			where += " · " + lbl
		}
		if prov := prob.Geo.ProviderShort(); prov != "" {
			where += " · " + prov
		}
		diag.Detail = i18n.Tf("Проблемный узел: %s (потери %.1f%%). Это реальные потери, доходящие до цели.", "Problem hop: %s (loss %.1f%%). Real packet loss reaching the destination.", where, prob.LossPct)
		return diag
	}

	// 2. Destination is healthy (< 2% loss): check if intermediate hops show ICMP rate-limiting (> 5% loss)
	var rateLimited []int
	for i := 0; i < targetIdx; i++ {
		h := snap.Hops[i]
		if h.Sent >= 3 && h.Recv > 0 && h.LossPct > 5.0 {
			rateLimited = append(rateLimited, h.TTL)
		}
	}
	diag.RateLimitedTTLs = rateLimited

	// 3. Check high jitter or high latency on destination
	if tgt.Recv >= 3 && tgt.JitterMs >= 25.0 {
		diag.Severity = "warn"
		diag.Headline = i18n.Tf("Нестабильный пинг (джиттер %.1f ms, P95 %.1f ms)", "Unstable ping (jitter %.1f ms, P95 %.1f ms)", tgt.JitterMs, tgt.P95Ms)
		diag.Detail = i18n.T("Потерь на цели нет, но задержка заметно скачет — возможна перегрузка Wi-Fi или канала.", "No packet loss at destination, but latency spikes noticeably — possible Wi-Fi or link congestion.")
		return diag
	}

	if totalChanges > 0 {
		diag.Severity = "info"
		diag.Headline = i18n.Tf("Маршрут стабилен, но были переключения пути (%d)", "Route is stable, but path changes occurred (%d)", totalChanges)
		diag.Detail = i18n.Tf("Цель отвечает без потерь (Avg %.1f ms, P95 %.1f ms). Балансировка или смена маршрута на промежуточных хопах.", "Destination responds with no loss (Avg %.1f ms, P95 %.1f ms). Load balancing or routing change on intermediate hops.", tgt.AvgMs, tgt.P95Ms)
		return diag
	}

	if len(rateLimited) > 0 {
		var nums []string
		for _, ttl := range rateLimited {
			nums = append(nums, fmt.Sprintf("#%d", ttl))
		}
		diag.Severity = "info"
		diag.Headline = i18n.Tf("Маршрут исправен (ICMP rate-limit на %s)", "Route is healthy (ICMP rate-limit at %s)", strings.Join(nums, ", "))
		diag.Detail = i18n.Tf("Промежуточный роутер ограничивает ответы на пинг, но трафик до цели идёт без потерь (Avg %.1f ms, P95 %.1f ms).", "An intermediate router rate-limits ICMP replies, while traffic to the destination has no loss (Avg %.1f ms, P95 %.1f ms).", tgt.AvgMs, tgt.P95Ms)
		return diag
	}

	if !tgt.Reached && snap.Rounds >= 2 {
		diag.Severity = "info"
		diag.Headline = i18n.Tf("Доступно %d хопов (конечный сервер не отвечает на %s)", "%d hops reachable (destination does not reply to %s)", targetIdx+1, snap.Mode)
		diag.Detail = i18n.T("Сервер может блокировать ICMP — попробуйте переключить режим на TCP SYN (порт 443).", "The server may block ICMP — try switching mode to TCP SYN (port 443).")
		return diag
	}

	diag.Severity = "ok"
	diag.Headline = i18n.Tf("Маршрут стабилен · Avg %.1f ms · P95 %.1f ms · Потери 0%%", "Route is stable · Avg %.1f ms · P95 %.1f ms · Loss 0%%", tgt.AvgMs, tgt.P95Ms)
	if snap.Rounds < 5 {
		diag.Detail = i18n.T("Соберите 10–30 раундов для более точной диагностики.", "Collect 10–30 rounds for a more accurate diagnosis.")
	} else {
		diag.Detail = i18n.Tf("Проверено %d раундов без потерь и смен маршрута.", "Checked %d rounds with no packet loss or route changes.", snap.Rounds)
	}
	return diag
}

func classifyProblemZone(h HopStats) string {
	if h.Geo.Kind == GeoPrivate || h.TTL == 1 {
		return i18n.T("локальная сеть / ваш роутер", "local network / your router")
	}
	if h.Geo.Kind == GeoCGNAT || h.TTL <= 3 {
		return i18n.T("сеть вашего провайдера", "your ISP network")
	}
	return i18n.T("магистральный / удалённый участок", "backbone / remote segment")
}

// FormatISPReport formats a concise, ISP-ready diagnostic report (whilo-trace style)
// that respects Privacy Mode by masking local, home, and first-mile ISP IPs.
func FormatISPReport(snap MTRSnapshot, privacyMode bool) string {
	diag := DiagnoseMTRRoute(snap)
	var b strings.Builder

	fmt.Fprintf(&b, "%s\n", i18n.T("=== HopGlass Visual MTR — Отчёт для техподдержки провайдера ===", "=== HopGlass Visual MTR — ISP Support Diagnostic Report ==="))
	fmt.Fprintf(&b, "%s\n", i18n.Tf(
		"Цель: %s (%s) | Режим: %s | Раундов: %d | Дата: %s",
		"Target: %s (%s) | Mode: %s | Rounds: %d | Date: %s",
		snap.Target, snap.ResolvedIP, snap.Mode, snap.Rounds, time.Now().Format("2006-01-02 15:04:05"),
	))
	if snap.Home.HasCoords && !privacyMode {
		fmt.Fprintf(&b, "%s\n", i18n.Tf(
			"Точка старта: %s (%s) · %s %s",
			"Origin: %s (%s) · %s %s",
			snap.Home.City, snap.Home.CountryCode, snap.Home.ASN, snap.Home.ISP,
		))
	} else if privacyMode {
		fmt.Fprintf(&b, "%s\n", i18n.T(
			"Режим приватности: включён (домашний IP и локальные узлы скрыты)",
			"Privacy mode: enabled (home IP and local hops hidden)",
		))
	}
	fmt.Fprintf(&b, "\n%s: %s\n", i18n.T("Диагноз", "Diagnosis"), diag.Headline)
	if diag.Detail != "" {
		fmt.Fprintf(&b, "%s:  %s\n", i18n.T("Детали", "Details"), diag.Detail)
	}
	if diag.TotalRouteChanges > 0 {
		fmt.Fprintf(&b, "%s\n", i18n.Tf("Смены маршрута за сессию: %d", "Route changes during session: %d", diag.TotalRouteChanges))
	}

	b.WriteString("\n")
	b.WriteString(strings.Repeat("-", 122) + "\n")
	fmt.Fprintf(&b, "%-4s %-16s %-22s %-20s %6s %7s %7s %7s %7s %-10s\n",
		"Hop", "IP Address", "Location", "ASN/ISP", "Loss%", "Best", "Avg", "P95", "Worst", "LightChk")
	b.WriteString(strings.Repeat("-", 122) + "\n")

	for _, h := range snap.Hops {
		ipStr := h.IP
		loc := h.Geo.ShortLabel()
		prov := h.Geo.ProviderShort()
		if privacyMode {
			masked := MaskIPForPrivacy(h.IP, h.Geo.Kind, h.TTL, false)
			if masked != h.IP {
				ipStr = masked
				if h.Geo.Kind == GeoPublic {
					loc = i18n.T("[скрыто]", "[hidden]")
					prov = i18n.T("[скрыто]", "[hidden]")
				}
			}
		}
		if prov == "" {
			prov = "-"
		}
		sol := string(h.SpeedOfLight)
		if sol == "" {
			sol = "-"
		}
		fmt.Fprintf(&b, "%-4d %-16s %-22s %-20s %5.1f%% %7.1f %7.1f %7.1f %7.1f %-10s\n",
			h.TTL,
			truncateRunes(ipStr, 16),
			truncateRunes(loc, 22),
			truncateRunes(prov, 20),
			h.LossPct, h.BestMs, h.AvgMs, h.P95Ms, h.WorstMs, sol)
	}
	return b.String()
}
