package netcore

import (
	"fmt"
	"math"

	"hopglass/internal/i18n"
)

// WifiAP describes one visible nearby Wi-Fi Access Point (BSSID).
type WifiAP struct {
	SSID            string
	BSSID           string
	Band            string // "2.4 GHz", "5 GHz", "6 GHz"
	Channel         int
	FrequencyMHz    int
	ChannelWidthMHz int
	RSSI            int
	SignalPct       int
	PhyType         string
	Security        string // "Open", "WEP", "WPA", "WPA2", "WPA2/WPA3", "WPA3", "Enterprise"
	WPSEnabled      bool
	DeviceModel     string
	HasQBSS         bool
	StationCount    int
	ChannelUtilPct  int
	IsDroneRemoteID bool
	DroneID         string
	DeviceClass     WifiDeviceClass
	Vendor          string
	IsCurrent       bool
}

// ChannelLoad quantifies congestion on a single Wi-Fi channel.
type ChannelLoad struct {
	Channel    int
	Band       string
	APCount    int
	OverlapCnt int
	LoadScore  int // 0..100 congestion score
	IsCurrent  bool
	IsBest     bool
}

// WifiStatus holds the full diagnostic report for the active Wi-Fi adapter.
type WifiStatus struct {
	Available       bool
	LocationBlocked bool
	InterfaceName   string
	Connected       bool
	CurrentSSID     string
	CurrentBSSID    string
	CurrentBand     string
	CurrentChannel  int
	CurrentFreqMHz  int
	SignalPct       int
	RSSI            int
	RxMbps          float64
	TxMbps          float64
	PhyType         string
	Security        string
	APs             []WifiAP
	Channels24      []ChannelLoad
	Channels5       []ChannelLoad
	Channels6       []ChannelLoad
	RecommendedCh   int
	RecommendedBand string
	Congested       bool
	AdviceTitle     string
	AdviceDetail    string
	Error           string
}

// SavedWifiProfile represents one OS saved Wi-Fi network profile.
type SavedWifiProfile struct {
	Name           string
	Auth           string
	Encryption     string
	ConnectionMode string // "auto" / "manual"
	Password       string
	Protected      bool
}

func formatBSSID(b [6]byte) string {
	return fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X", b[0], b[1], b[2], b[3], b[4], b[5])
}

func freqKHzToBandChannel(khz uint32) (string, int, int) {
	mhz := int(khz / 1000)
	switch {
	case mhz == 2484:
		return "2.4 GHz", 14, mhz
	case mhz >= 2412 && mhz <= 2472:
		return "2.4 GHz", (mhz - 2407) / 5, mhz
	case mhz >= 5160 && mhz <= 5885:
		return "5 GHz", (mhz - 5000) / 5, mhz
	case mhz >= 5955 && mhz <= 7115:
		return "6 GHz", (mhz - 5950) / 5, mhz
	default:
		return "Unknown", 0, mhz
	}
}

// channelBandToFreqMHz converts a Wi-Fi band ("2.4 GHz", "5 GHz", "6 GHz") and channel number into center frequency in MHz.
func channelBandToFreqMHz(band string, ch int) int {
	switch band {
	case "2.4 GHz":
		if ch == 14 {
			return 2484
		}
		if ch >= 1 && ch <= 13 {
			return 2407 + ch*5
		}
	case "5 GHz":
		if ch >= 32 && ch <= 177 {
			return 5000 + ch*5
		}
	case "6 GHz":
		if ch >= 1 && ch <= 233 {
			return 5950 + ch*5
		}
	}
	return 0
}

func rssiToQuality(rssi int) int {
	if rssi <= -100 {
		return 0
	}
	if rssi >= -50 {
		return 100
	}
	return 2 * (rssi + 100)
}

func analyzeChannels(st *WifiStatus) {
	// Weight an interfering AP by signal strength (stronger neighbor = higher interference).
	apWeight := func(rssi int) float64 {
		w := (float64(rssi) + 100.0) / 60.0
		if w < 0.12 {
			w = 0.12
		}
		if w > 1.0 {
			w = 1.0
		}
		return w
	}

	// 2.4 GHz channels 1..13 (with adjacent channel overlap penalty!)
	st.Channels24 = make([]ChannelLoad, 0, 13)
	for ch := 1; ch <= 13; ch++ {
		var score float64
		apCnt := 0
		overlapCnt := 0
		for _, ap := range st.APs {
			if ap.Band != "2.4 GHz" || ap.IsCurrent {
				continue
			}
			diff := int(math.Abs(float64(ap.Channel - ch)))
			maxOverlap := 3
			if ap.ChannelWidthMHz >= 40 {
				maxOverlap = 5
			}
			if diff == 0 {
				apCnt++
				score += 24.0 * apWeight(ap.RSSI)
			} else if diff <= maxOverlap {
				overlapCnt++
				factor := 1.0 - float64(diff)/(float64(maxOverlap)+1.5)
				score += 20.0 * factor * apWeight(ap.RSSI)
			}
		}
		load := int(math.Min(100, math.Round(score)))
		st.Channels24 = append(st.Channels24, ChannelLoad{
			Channel:    ch,
			Band:       "2.4 GHz",
			APCount:    apCnt,
			OverlapCnt: overlapCnt,
			LoadScore:  load,
			IsCurrent:  st.CurrentBand == "2.4 GHz" && st.CurrentChannel == ch,
		})
	}

	// 5 GHz standard channels (all UNII-1/2/2e/3 20 MHz centers)
	ch5List := []int{36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165}
	nonDFS5 := map[int]bool{36: true, 40: true, 44: true, 48: true, 149: true, 153: true, 157: true, 161: true, 165: true}
	st.Channels5 = make([]ChannelLoad, 0, len(ch5List))
	for _, ch := range ch5List {
		var score float64
		apCnt := 0
		overlapCnt := 0
		for _, ap := range st.APs {
			if ap.Band != "5 GHz" || ap.IsCurrent {
				continue
			}
			diff := int(math.Abs(float64(ap.Channel - ch)))
			if diff == 0 {
				apCnt++
				score += 26.0 * apWeight(ap.RSSI)
			} else {
				span := 0
				switch {
				case ap.ChannelWidthMHz >= 160:
					span = 28
				case ap.ChannelWidthMHz >= 80:
					span = 12
				case ap.ChannelWidthMHz >= 40:
					span = 4
				}
				if span > 0 && diff <= span {
					overlapCnt++
					score += 14.0 * apWeight(ap.RSSI)
				}
			}
		}
		load := int(math.Min(100, math.Round(score)))
		st.Channels5 = append(st.Channels5, ChannelLoad{
			Channel:    ch,
			Band:       "5 GHz",
			APCount:    apCnt,
			OverlapCnt: overlapCnt,
			LoadScore:  load,
			IsCurrent:  st.CurrentBand == "5 GHz" && st.CurrentChannel == ch,
		})
	}

	// 6 GHz Preferred Scanning Channels (PSC: every 16th channel starting at 5)
	ch6List := []int{5, 21, 37, 53, 69, 85, 101, 117, 133, 149, 165, 181, 197, 213, 229}
	st.Channels6 = make([]ChannelLoad, 0, len(ch6List))
	for _, ch := range ch6List {
		var score float64
		apCnt := 0
		overlapCnt := 0
		for _, ap := range st.APs {
			if ap.Band != "6 GHz" || ap.IsCurrent {
				continue
			}
			diff := int(math.Abs(float64(ap.Channel - ch)))
			if diff == 0 {
				apCnt++
				score += 26.0 * apWeight(ap.RSSI)
			} else if ap.ChannelWidthMHz >= 160 && diff <= 16 {
				overlapCnt++
				score += 12.0 * apWeight(ap.RSSI)
			}
		}
		load := int(math.Min(100, math.Round(score)))
		st.Channels6 = append(st.Channels6, ChannelLoad{
			Channel:    ch,
			Band:       "6 GHz",
			APCount:    apCnt,
			OverlapCnt: overlapCnt,
			LoadScore:  load,
			IsCurrent:  st.CurrentBand == "6 GHz" && st.CurrentChannel == ch,
		})
	}

	st.Congested = false
	st.RecommendedCh = 0
	st.RecommendedBand = ""
	st.AdviceTitle = ""
	st.AdviceDetail = ""

	if st.CurrentBand == "6 GHz" && len(st.Channels6) > 0 {
		applyHighBandAdvice(st, st.Channels6, "6 GHz", i18n.T("6 ГГц", "6 GHz"), nil, apWeight)
	} else if st.CurrentBand == "5 GHz" && len(st.Channels5) > 0 {
		applyHighBandAdvice(st, st.Channels5, "5 GHz", i18n.T("5 ГГц", "5 GHz"), nonDFS5, apWeight)
	} else {
		nonOverlap := []int{0, 5, 10} // indices for channels 1, 6, 11
		bestIdx := nonOverlap[0]
		for _, idx := range nonOverlap {
			if st.Channels24[idx].LoadScore < st.Channels24[bestIdx].LoadScore {
				bestIdx = idx
			}
		}
		st.Channels24[bestIdx].IsBest = true
		best := st.Channels24[bestIdx]
		st.RecommendedCh = best.Channel
		st.RecommendedBand = "2.4 GHz"

		if !st.Connected {
			st.AdviceTitle = i18n.Tf("Наиболее свободный канал 2.4 ГГц: %d", "Least congested 2.4 GHz channel: %d", best.Channel)
			st.AdviceDetail = i18n.Tf("Нагрузка канала %d составляет %d%% (соседних сетей: %d). Для 2.4 ГГц всегда лучше выбирать непересекающиеся каналы 1, 6 или 11.",
				"Channel %d load is %d%% (neighboring APs: %d). For 2.4 GHz, non-overlapping channels 1, 6, or 11 are always recommended.",
				best.Channel, best.LoadScore, best.APCount)
			return
		}

		curLoad := 0
		curNeighbors := 0
		for _, c := range st.Channels24 {
			if c.IsCurrent {
				curLoad = c.LoadScore
				curNeighbors = c.APCount + c.OverlapCnt
				break
			}
		}
		if (curLoad >= 35 || (st.CurrentChannel != 1 && st.CurrentChannel != 6 && st.CurrentChannel != 11 && curNeighbors > 0)) &&
			best.Channel != st.CurrentChannel && (curLoad-best.LoadScore) >= 12 {
			st.Congested = true
			st.AdviceTitle = i18n.Tf("Канал 2.4 ГГц перегружен — перейдите на канал %d", "2.4 GHz channel is congested — switch to channel %d", best.Channel)
			st.AdviceDetail = i18n.Tf("Текущий канал %d имеет нагрузку %d%% (пересекающихся сетей: %d). Непересекающийся канал %d свободнее (нагрузка %d%%) — смена снизит задержки и потери пакетов.",
				"Current channel %d load is %d%% (overlapping APs: %d). Non-overlapping channel %d is clearer (load %d%%) — switching reduces latency and packet loss.",
				st.CurrentChannel, curLoad, curNeighbors, best.Channel, best.LoadScore)
		} else {
			st.AdviceTitle = i18n.Tf("Текущий канал %d (2.4 ГГц) оптимален", "Current channel %d (2.4 GHz) is optimal", st.CurrentChannel)
			st.AdviceDetail = i18n.Tf("Загруженность эфира: %d%% (соседей: %d). При возможности для максимальной скорости используйте диапазон 5 ГГц.", "Channel load: %d%% (neighbors: %d). Use 5 GHz when available for maximum throughput.", curLoad, curNeighbors)
		}
	}
}

func applyHighBandAdvice(st *WifiStatus, channels []ChannelLoad, bandKey, bandLabel string, preferSet map[int]bool, apWeight func(int) float64) {
	bestIdx := 0
	for i := range channels {
		c := channels[i]
		b := channels[bestIdx]
		if c.LoadScore < b.LoadScore || (c.LoadScore == b.LoadScore && preferSet != nil && preferSet[c.Channel] && !preferSet[b.Channel]) {
			bestIdx = i
		}
	}
	channels[bestIdx].IsBest = true
	best := channels[bestIdx]
	st.RecommendedCh = best.Channel
	st.RecommendedBand = bandKey

	curLoad := 0
	curNeighbors := 0
	foundCurrent := false
	for _, c := range channels {
		if c.IsCurrent {
			curLoad = c.LoadScore
			curNeighbors = c.APCount + c.OverlapCnt
			foundCurrent = true
			break
		}
	}
	if !foundCurrent && st.CurrentChannel > 0 {
		var score float64
		for _, ap := range st.APs {
			if ap.Band != bandKey || ap.IsCurrent {
				continue
			}
			diff := int(math.Abs(float64(ap.Channel - st.CurrentChannel)))
			if diff == 0 {
				curNeighbors++
				score += 26.0 * apWeight(ap.RSSI)
			} else if ap.ChannelWidthMHz >= 160 && diff <= 16 {
				curNeighbors++
				score += 12.0 * apWeight(ap.RSSI)
			}
		}
		curLoad = int(math.Min(100, math.Round(score)))
	}

	if curLoad >= 35 && best.Channel != st.CurrentChannel && (curLoad-best.LoadScore) >= 15 {
		st.Congested = true
		st.AdviceTitle = i18n.Tf("Рекомендуется сменить канал %s: %d → %d", "Recommended %s channel switch: %d → %d", bandLabel, st.CurrentChannel, best.Channel)
		st.AdviceDetail = i18n.Tf("Текущий канал %d нагружен (%d%%, соседних сетей: %d). Канал %d заметно свободнее (нагрузка %d%%) — переключите его в настройках роутера.",
			"Current channel %d is congested (%d%%, neighboring APs: %d). Channel %d is noticeably clearer (load %d%%) — change it in router settings.",
			st.CurrentChannel, curLoad, curNeighbors, best.Channel, best.LoadScore)
	} else {
		st.AdviceTitle = i18n.Tf("Канал %s (%d) в хорошем состоянии", "%s channel (%d) is in good condition", bandLabel, st.CurrentChannel)
		st.AdviceDetail = i18n.Tf("Текущая нагрузка канала: %d%% (соседних точек: %d). Смена канала сейчас не требуется.", "Current channel load: %d%% (neighboring APs: %d). No channel change needed.", curLoad, curNeighbors)
	}
}
