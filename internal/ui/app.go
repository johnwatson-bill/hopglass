package ui

import (
	"context"
	"fmt"
	"image"
	"image/color"
	"strings"
	"sync"
	"sync/atomic"

	"gioui.org/app"
	"gioui.org/font"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/unit"
	"gioui.org/widget"

	"hopglass/internal/i18n"
	"hopglass/internal/netcore"
	"hopglass/internal/platform"
	"hopglass/internal/settings"
	"hopglass/internal/updater"
)

// BuildInfo carries compile-time metadata displayed in the sidebar and About panel.
type BuildInfo struct {
	Version   string
	BuildDate string
	GitCommit string
}

type navItem struct {
	id         int
	sectionRU  string
	sectionEN  string
	titleRU    string
	titleEN    string
	subtitleRU string
	subtitleEN string
}

func (n navItem) section() string  { return i18n.T(n.sectionRU, n.sectionEN) }
func (n navItem) title() string    { return i18n.T(n.titleRU, n.titleEN) }
func (n navItem) subtitle() string { return i18n.T(n.subtitleRU, n.subtitleEN) }

var navItems = []navItem{
	{
		id: 0, sectionRU: "МОНИТОРИНГ", sectionEN: "MONITORING",
		titleRU: "Сеть и IP", titleEN: "Network & IP",
		subtitleRU: "Внешний IP, Split-VPN, роутер/шлюз, графики Rx/Tx и активные подключения",
		subtitleEN: "Public IP, Split-VPN, router/gateway, live Rx/Tx graphs and active connections",
	},
	{
		id: 1, sectionRU: "МОНИТОРИНГ", sectionEN: "MONITORING",
		titleRU: "Спидтест", titleEN: "Speedtest",
		subtitleRU: "Встроенный замер скорости (Яндекс Интернетометр / Cloudflare) с постоянной историей",
		subtitleEN: "Built-in speed test (Yandex Internetometer / Cloudflare) with persistent history",
	},
	{
		id: 2, sectionRU: "МОНИТОРИНГ", sectionEN: "MONITORING",
		titleRU: "Wi-Fi Анализатор", titleEN: "Wi-Fi Analyzer",
		subtitleRU: "Спектр каналов, живая карта-радар с дистанцией, Live-монитор сигнала, OUI и пароли Wi-Fi",
		subtitleEN: "Channel spectrum, live distance radar, signal finder, OUI lookup and saved Wi-Fi profiles",
	},
	{
		id: 3, sectionRU: "МОНИТОРИНГ", sectionEN: "MONITORING",
		titleRU: "Multi-Ping", titleEN: "Multi-Ping",
		subtitleRU: "Параллельный пинг узлов, джиттер и график задержек",
		subtitleEN: "Parallel host ping, jitter and live latency chart",
	},
	{
		id: 4, sectionRU: "ДИАГНОСТИКА", sectionEN: "DIAGNOSTICS",
		titleRU: "Advanced MTR", titleEN: "Advanced MTR",
		subtitleRU: "Визуальная карта маршрута, ICMP и TCP SYN, проверка скорости света и экспорт",
		subtitleEN: "Visual route map, ICMP & TCP SYN tracing, speed-of-light check and export",
	},
	{
		id: 5, sectionRU: "ДИАГНОСТИКА", sectionEN: "DIAGNOSTICS",
		titleRU: "HTTP & TLS", titleEN: "HTTP & TLS",
		subtitleRU: "Цепочка редиректов, замеры этапов, заголовки и HTTP-ответ",
		subtitleEN: "Redirect chain, timing breakdown, headers and HTTP response inspector",
	},
	{
		id: 6, sectionRU: "ДИАГНОСТИКА", sectionEN: "DIAGNOSTICS",
		titleRU: "SSL Чекер", titleEN: "SSL Checker",
		subtitleRU: "Проверка SSL-сертификатов, цепочки доверия, SAN, OCSP и версий TLS",
		subtitleEN: "SSL certificate chain verification, SAN, OCSP and TLS protocol support",
	},
	{
		id: 7, sectionRU: "ДИАГНОСТИКА", sectionEN: "DIAGNOSTICS",
		titleRU: "Порты и MTU", titleEN: "Ports & MTU",
		subtitleRU: "Сканер TCP-портов и Path MTU Discovery (флаг DF)",
		subtitleEN: "TCP port scanner and Path MTU Discovery (DF flag)",
	},
	{
		id: 12, sectionRU: "ДИАГНОСТИКА", sectionEN: "DIAGNOSTICS",
		titleRU: "Проверка ТСПУ", titleEN: "DPI / Block Check",
		subtitleRU: "Диагностика блокировок ТСПУ / DPI для сайтов, IP-адресов и SSH (DNS/DoH, SNI, 16 КБ, внешний контроль)",
		subtitleEN: "DPI / censorship diagnostics for sites, IPs and SSH (DNS/DoH, SNI, 16 KB, external probes)",
	},
	{
		id: 8, sectionRU: "УТИЛИТЫ LAN", sectionEN: "LAN UTILITIES",
		titleRU: "IP-сканер и LAN", titleEN: "LAN & IP Scanner",
		subtitleRU: "Поиск устройств в подсети, таблица ARP и Wake-on-LAN",
		subtitleEN: "Subnet host discovery, ARP table and Wake-on-LAN",
	},
	{
		id: 9, sectionRU: "УТИЛИТЫ LAN", sectionEN: "LAN UTILITIES",
		titleRU: "DNS, WHOIS и Сеть", titleEN: "DNS, WHOIS & Net",
		subtitleRU: "DNS Lookup, WHOIS, калькулятор подсетей, адаптеры и маршруты",
		subtitleEN: "DNS lookup, WHOIS/RDAP, CIDR calculator, adapters and routing table",
	},
	{
		id: 11, sectionRU: "УТИЛИТЫ LAN", sectionEN: "LAN UTILITIES",
		titleRU: "Сетевой стек и DNS", titleEN: "TCP Stack & DNS",
		subtitleRU: "Безопасная оптимизация TCP/IP с откатом, DNS-бенчмарк, Flush DNS и hosts",
		subtitleEN: "Safe TCP/IP tuning with rollback, DNS benchmark, Flush DNS and hosts viewer",
	},
	{
		id: 10, sectionRU: "УДАЛЁННЫЙ ДОСТУП", sectionEN: "REMOTE ACCESS",
		titleRU: "SSH / VNC / RDP", titleEN: "SSH / VNC / RDP",
		subtitleRU: "Встроенные SSH, VNC и Telnet консоли + запуск RDP",
		subtitleEN: "Built-in SSH, VNC and Telnet consoles + RDP launcher",
	},
}

// App is the top-level HopGlass desktop application controller.
type App struct {
	win   *app.Window
	hwnd  uintptr
	theme *Theme
	build BuildInfo
	cfg   settings.Config

	mu            sync.Mutex
	activeTab     int
	activeTabAtom atomic.Int32
	navClicks     [13]widget.Clickable

	// Global Source Interface Selector
	ifaces          []netcore.InterfaceInfo
	selectedIfIndex int // -1 = Auto (Default Route)
	ifDropBtn       widget.Clickable
	ifRefreshBtn    widget.Clickable
	showIfMenu      bool
	ifMenuClicks    []widget.Clickable

	// Popover backdrop click-outside dismissal
	scrimClick widget.Clickable

	// Theme, Language & Settings/About
	themeBtn        widget.Clickable
	langClicks      [3]widget.Clickable
	langIdx         int // 0=Auto, 1=RU, 2=EN
	settingsSaveErr string
	aboutBtn        widget.Clickable
	aboutCloseBtn   widget.Clickable
	showAbout       bool
	autoUpdateBool  widget.Bool

	// Updater state
	checkUpdBtn     widget.Clickable
	sidebarUpdBtn   widget.Clickable
	updDownloadBtn  widget.Clickable
	updOpenURLBtn   widget.Clickable
	updDismissBtn   widget.Clickable
	updChecking     bool
	updDownloading  bool
	updStatus       string
	updBanner       *updater.Manifest
	updBannerHidden bool

	// All 13 feature pages
	monitor   *monitorTab
	speedtest *speedtestTab
	wifi      *wifiTab
	ping      *pingTab
	mtr       *mtrTab
	http      *httpTab
	ssl       *sslTab
	portMTU   *portMTUTab
	tspu      *tspuTab
	lan       *lanTab
	dnsNet    *dnsNetTab
	optimizer *optimizerTab
	remote    *remoteTab
}

// Run launches the HopGlass Gio application window and blocks until closed.
func Run(build BuildInfo) error {
	cfg := settings.Load()
	i18n.SetMode(cfg.Language)
	w := new(app.Window)
	w.Option(
		app.Title("HopGlass"),
		app.Size(unit.Dp(1320), unit.Dp(840)),
		app.MinSize(unit.Dp(1040), unit.Dp(680)),
	)

	a := &App{
		win:             w,
		theme:           NewTheme(cfg.DarkMode),
		build:           build,
		cfg:             cfg,
		langIdx:         langModeToIndex(cfg.Language),
		selectedIfIndex: -1,
		activeTab:       0, // Open directly on Live Network Monitor
	}
	a.autoUpdateBool.Value = cfg.AutoCheckUpdates

	initialHost := "1.1.1.1"
	if len(cfg.MTRHistory) > 0 {
		initialHost = cfg.MTRHistory[0]
	}
	a.monitor = newMonitorTab(func() { a.invalidateTab(0) })
	a.speedtest = newSpeedtestTab(cfg.SpeedHistory, a.saveSpeedHistoryItem, func() { a.invalidateTab(1) })
	a.wifi = newWifiTab()
	a.ping = newPingTab(cfg.PingTargets, func() { a.invalidateTab(3) })
	a.mtr = newMTRTab(func() { a.invalidateTab(4) }, initialHost)
	a.http = newHTTPTab()
	a.ssl = newSSLTab()
	a.portMTU = newPortMTUTab()
	a.tspu = newTSPUTab(func() { a.invalidateTab(8) })
	a.lan = newLANTab("192.168.1.0/24")
	a.dnsNet = newDNSNetTab()
	a.optimizer = newOptimizerTab()
	a.remote = newRemoteTab(func() { a.invalidateTab(12) })

	// Load network interfaces & suggested LAN CIDR asynchronously so startup never blocks UI!
	go func() {
		a.refreshInterfaces()
		suggested := netcore.SuggestSubnetCIDR(a.currentBinding())
		a.lan.cidrEd.SetText(suggested)
		a.invalidate()
	}()

	if cfg.AutoCheckUpdates {
		a.triggerUpdateCheck(false)
	}

	var ops op.Ops
	for {
		switch e := w.Event().(type) {
		case app.DestroyEvent:
			a.monitor.stop()
			a.speedtest.stop()
			a.wifi.stop()
			a.mtr.session.Stop()
			a.ping.session.Stop()
			a.tspu.stop()
			a.remote.stop()
			return e.Err

		case app.FrameEvent:
			gtx := app.NewContext(&ops, e)
			a.layout(gtx)
			e.Frame(gtx.Ops)

		default:
			a.handlePlatformEvent(e)
		}
	}
}

func (a *App) invalidate() {
	if a.win != nil {
		a.win.Invalidate()
	}
}

// invalidateTab triggers a redraw only when tabID is currently visible (prevents hidden background
// monitors like TrafficMonitor from waking the GPU every second while another tab is open).
func (a *App) invalidateTab(tabID int) {
	if a.win == nil {
		return
	}
	if int(a.activeTabAtom.Load()) == tabID {
		a.win.Invalidate()
	}
}

func (a *App) setMTRStatus(msg string) {
	a.mtr.setStatus(msg)
	a.invalidate()
}

func (a *App) addMTRHistory(host string) {
	a.mu.Lock()
	a.cfg.AddMTRHistory(host)
	cfgCopy := a.cfg
	a.mu.Unlock()
	_ = settings.Save(cfgCopy)
}

func (a *App) savePingTargets(hosts []string) {
	a.mu.Lock()
	a.cfg.PingTargets = hosts
	cfgCopy := a.cfg
	a.mu.Unlock()
	_ = settings.Save(cfgCopy)
}

func (a *App) upsertRemoteProfile(pr settings.RemoteProfile) settings.RemoteProfile {
	if pr.ID == "" {
		pr.ID = settings.NewProfileID()
	}
	a.mu.Lock()
	a.cfg.UpsertRemoteProfile(pr)
	cfgCopy := a.cfg
	a.mu.Unlock()
	_ = settings.Save(cfgCopy)
	return pr
}

func (a *App) deleteRemoteProfile(id string) {
	a.mu.Lock()
	a.cfg.DeleteRemoteProfile(id)
	cfgCopy := a.cfg
	a.mu.Unlock()
	_ = settings.Save(cfgCopy)
}

func (a *App) saveSpeedHistoryItem(item netcore.SpeedHistoryItem) {
	entry := settings.SpeedHistoryEntry{
		Timestamp:    item.Timestamp,
		ProviderName: item.ProviderName,
		ServerHost:   item.ServerHost,
		ClientIP:     item.ClientIP,
		DownloadMbps: item.DownloadMbps,
		UploadMbps:   item.UploadMbps,
		PingMs:       item.PingMs,
		JitterMs:     item.JitterMs,
		TotalBytes:   item.TotalBytes,
	}
	a.mu.Lock()
	a.cfg.SpeedHistory = append([]settings.SpeedHistoryEntry{entry}, a.cfg.SpeedHistory...)
	if len(a.cfg.SpeedHistory) > 500 {
		a.cfg.SpeedHistory = a.cfg.SpeedHistory[:500]
	}
	cfgCopy := a.cfg
	a.mu.Unlock()
	_ = settings.Save(cfgCopy)
}

func (a *App) clearSpeedHistory() {
	a.mu.Lock()
	a.cfg.SpeedHistory = nil
	cfgCopy := a.cfg
	a.mu.Unlock()
	_ = settings.Save(cfgCopy)
}

func (a *App) refreshInterfaces() {
	list, err := netcore.ActiveBindableInterfaces()
	if err != nil {
		return
	}
	a.mu.Lock()
	a.ifaces = list
	if a.cfg.LastInterface != "" {
		found := -1
		for i, inf := range list {
			if inf.DisplayLabel() == a.cfg.LastInterface || inf.Name == a.cfg.LastInterface {
				found = i
				break
			}
		}
		a.selectedIfIndex = found
	} else if a.selectedIfIndex >= len(list) {
		a.selectedIfIndex = -1
	}
	a.mu.Unlock()
}

func (a *App) currentBinding() netcore.SourceBinding {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.selectedIfIndex >= 0 && a.selectedIfIndex < len(a.ifaces) {
		return netcore.BindFromInterface(a.ifaces[a.selectedIfIndex])
	}
	return netcore.SourceBinding{InterfaceName: "Auto"}
}

func (a *App) currentInterfaceLabel() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.selectedIfIndex >= 0 && a.selectedIfIndex < len(a.ifaces) {
		return a.ifaces[a.selectedIfIndex].DisplayLabel()
	}
	return "Auto (Default Route)"
}

func langModeToIndex(mode string) int {
	switch i18n.NormalizeMode(mode) {
	case i18n.ModeRU:
		return 1
	case i18n.ModeEN:
		return 2
	default:
		return 0
	}
}

func langIndexToMode(idx int) string {
	switch idx {
	case 1:
		return i18n.ModeRU
	case 2:
		return i18n.ModeEN
	default:
		return i18n.ModeAuto
	}
}

func (a *App) applyLanguageMode(mode string) {
	i18n.SetMode(mode)
	norm := i18n.Mode()
	a.mu.Lock()
	a.cfg.Language = norm
	a.langIdx = langModeToIndex(norm)
	cfgCopy := a.cfg
	a.mu.Unlock()
	err := settings.Save(cfgCopy)
	a.mu.Lock()
	if err != nil {
		a.settingsSaveErr = i18n.Tf("Ошибка сохранения настроек: %v", "Failed to save settings: %v", err)
	} else {
		a.settingsSaveErr = ""
	}
	a.mu.Unlock()
	a.invalidate()
}

func (a *App) triggerUpdateCheck(manual bool) {
	a.mu.Lock()
	if a.updChecking {
		a.mu.Unlock()
		return
	}
	a.updChecking = true
	if manual {
		a.updStatus = i18n.T("Проверка...", "Checking...")
	}
	a.mu.Unlock()
	a.invalidate()

	go func() {
		res := updater.Check(context.Background(), a.build.Version, updater.Endpoint)
		a.mu.Lock()
		a.updChecking = false
		if res.Available && res.Manifest != nil {
			a.updBanner = res.Manifest
			a.updBannerHidden = false
			a.updStatus = res.Message
		} else if res.Unreachable {
			if manual {
				msg := res.Message
				if msg == "" {
					msg = i18n.T("Сервер обновлений недоступен", "Update server unreachable")
				}
				a.updStatus = msg
			}
		} else if manual {
			a.updStatus = res.Message
		}
		a.mu.Unlock()
		a.invalidate()
	}()
}

func (a *App) downloadUpdateWithSHA(m *updater.Manifest) {
	a.mu.Lock()
	if a.updDownloading {
		a.mu.Unlock()
		return
	}
	a.updDownloading = true
	a.updStatus = i18n.T("Выбор папки для сохранения...", "Choose save location...")
	a.mu.Unlock()
	a.invalidate()

	go func() {
		dlURL, expectedSHA, defName := m.AssetForCurrentOS()
		if dlURL == "" {
			a.mu.Lock()
			a.updDownloading = false
			a.updStatus = i18n.T("Ошибка: в манифесте обновления нет пакета для этой ОС", "Error: no package for this OS in update manifest")
			a.mu.Unlock()
			a.invalidate()
			return
		}
		defExt := "exe"
		filters := []string{"Executable (*.exe)", "*.exe", "All Files (*.*)", "*.*"}
		if platform.IsMacOS() {
			defExt = "dmg"
			filters = []string{"macOS Disk Image (*.dmg)", "*.dmg", "All Files (*.*)", "*.*"}
		}
		dest, ok := platform.SaveFileDialog(a.hwnd, i18n.T("Сохранить обновление HopGlass", "Save HopGlass Update"), defName, defExt, filters...)
		if !ok || dest == "" {
			a.mu.Lock()
			a.updDownloading = false
			a.updStatus = ""
			a.mu.Unlock()
			a.invalidate()
			return
		}
		a.mu.Lock()
		a.updStatus = i18n.T("Скачивание и проверка SHA-256...", "Downloading & verifying SHA-256...")
		a.mu.Unlock()
		a.invalidate()

		err := updater.DownloadAndVerify(context.Background(), dlURL, expectedSHA, dest)
		a.mu.Lock()
		a.updDownloading = false
		if err != nil {
			a.updStatus = i18n.T("Ошибка: ", "Error: ") + err.Error()
		} else {
			a.updStatus = i18n.T("Обновление проверено (SHA-256 OK): ", "Update verified (SHA-256 OK): ") + dest
		}
		a.mu.Unlock()
		a.invalidate()
	}()
}

func (a *App) layout(gtx C) D {
	p := a.theme.Palette

	// Global UI event handling
	for i := range navItems {
		if a.navClicks[i].Clicked(gtx) {
			a.activeTab = i
			a.activeTabAtom.Store(int32(i))
			a.showIfMenu = false
			a.showAbout = false
		}
	}
	if a.themeBtn.Clicked(gtx) {
		a.cfg.DarkMode = !a.cfg.DarkMode
		a.theme.SetDark(a.cfg.DarkMode)
		p = a.theme.Palette
		if a.hwnd != 0 {
			h, d := a.hwnd, a.cfg.DarkMode
			go platform.ApplyLiquidGlass(h, d)
		}
		_ = settings.Save(a.cfg)
	}
	if a.ifDropBtn.Clicked(gtx) {
		a.showIfMenu = !a.showIfMenu
		if a.showIfMenu {
			a.showAbout = false
			go func() { a.refreshInterfaces(); a.invalidate() }()
		}
	}
	if a.ifRefreshBtn.Clicked(gtx) {
		go func() { a.refreshInterfaces(); a.invalidate() }()
	}
	if a.aboutBtn.Clicked(gtx) {
		a.showAbout = !a.showAbout
		if a.showAbout {
			a.showIfMenu = false
		}
	}
	if a.aboutCloseBtn.Clicked(gtx) {
		a.showAbout = false
	}
	if a.scrimClick.Clicked(gtx) {
		a.showIfMenu = false
		a.showAbout = false
	}
	if a.autoUpdateBool.Update(gtx) {
		a.cfg.AutoCheckUpdates = a.autoUpdateBool.Value
		_ = settings.Save(a.cfg)
	}
	if a.checkUpdBtn.Clicked(gtx) || a.sidebarUpdBtn.Clicked(gtx) {
		a.triggerUpdateCheck(true)
	}
	if a.updDismissBtn.Clicked(gtx) {
		a.mu.Lock()
		a.updBannerHidden = true
		a.mu.Unlock()
	}
	if a.updOpenURLBtn.Clicked(gtx) {
		a.mu.Lock()
		m := a.updBanner
		a.mu.Unlock()
		if m != nil {
			if dlURL, _, _ := m.AssetForCurrentOS(); dlURL != "" {
				_ = platform.OpenURL(dlURL)
			}
		}
	}
	if a.updDownloadBtn.Clicked(gtx) {
		a.mu.Lock()
		m := a.updBanner
		a.mu.Unlock()
		if m != nil {
			a.downloadUpdateWithSHA(m)
		}
	}

	a.activeTabAtom.Store(int32(a.activeTab))
	// Fill full window canvas
	paint.FillShape(gtx.Ops, p.Bg, clip.Rect{Max: gtx.Constraints.Max}.Op())

	// IMPORTANT: Main content MUST be layout.Stacked (NOT layout.Expanded) so Gio gives it full window constraints!
	return layout.Stack{}.Layout(gtx,
		layout.Stacked(func(gtx C) D {
			gtx.Constraints.Min = gtx.Constraints.Max
			return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
				// Left Apple macOS Sequoia Vibrancy Sidebar (228dp fixed)
				layout.Rigid(func(gtx C) D {
					gtx.Constraints.Min.X = gtx.Dp(unit.Dp(228))
					gtx.Constraints.Max.X = gtx.Dp(unit.Dp(228))
					return a.layoutSidebar(gtx)
				}),
				// Crisp hairline vertical separator
				layout.Rigid(func(gtx C) D { return VDivider(gtx, p.Divider) }),
				// Right Main Workspace
				layout.Flexed(1, func(gtx C) D {
					return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
						// Clean Airy Workspace Header
						layout.Rigid(func(gtx C) D { return a.layoutWorkspaceHeader(gtx) }),
						layout.Rigid(func(gtx C) D { return HDivider(gtx, p.Divider) }),
						// Optional Update Banner
						layout.Rigid(func(gtx C) D { return a.layoutUpdateBanner(gtx) }),
						// Active Page Content
						layout.Flexed(1, func(gtx C) D {
							return layout.Inset{Top: unit.Dp(14), Bottom: unit.Dp(14), Left: unit.Dp(20), Right: unit.Dp(20)}.Layout(gtx, func(gtx C) D {
								switch a.activeTab {
								case 0:
									return a.monitor.layout(gtx, a)
								case 1:
									return a.speedtest.layout(gtx, a)
								case 2:
									return a.wifi.layout(gtx, a)
								case 3:
									return a.ping.layout(gtx, a)
								case 4:
									return a.mtr.layout(gtx, a)
								case 5:
									return a.http.layout(gtx, a)
								case 6:
									return a.ssl.layout(gtx, a)
								case 7:
									return a.portMTU.layout(gtx, a)
								case 8:
									return a.tspu.layout(gtx, a)
								case 9:
									return a.lan.layout(gtx, a)
								case 10:
									return a.dnsNet.layout(gtx, a)
								case 11:
									return a.optimizer.layout(gtx, a)
								case 12:
									return a.remote.layout(gtx, a)
								}
								return D{}
							})
						}),
					)
				}),
			)
		}),

		// Click-outside transparent scrim when any popover is open
		layout.Stacked(func(gtx C) D {
			if !a.showIfMenu && !a.showAbout {
				return D{}
			}
			gtx.Constraints.Min = gtx.Constraints.Max
			return a.scrimClick.Layout(gtx, func(gtx C) D {
				paint.FillShape(gtx.Ops, color.NRGBA{A: 0x38}, clip.Rect{Max: gtx.Constraints.Max}.Op())
				return D{Size: gtx.Constraints.Max}
			})
		}),

		// Floating Source Interface Popover
		layout.Stacked(func(gtx C) D {
			if !a.showIfMenu {
				return D{}
			}
			gtx.Constraints.Min = gtx.Constraints.Max
			return a.layoutInterfacePopover(gtx)
		}),

		// Floating Settings / About Popover
		layout.Stacked(func(gtx C) D {
			if !a.showAbout {
				return D{}
			}
			gtx.Constraints.Min = gtx.Constraints.Max
			return a.layoutAboutPopover(gtx)
		}),
	)
}

func (a *App) layoutSidebar(gtx C) D {
	th := a.theme
	p := th.Palette

	// Sidebar glass surface fill
	paint.FillShape(gtx.Ops, p.HeaderBg, clip.Rect{Max: gtx.Constraints.Max}.Op())

	a.mu.Lock()
	updStatus := a.updStatus
	updChecking := a.updChecking
	saveErr := a.settingsSaveErr
	a.mu.Unlock()

	adminLbl := "Standard"
	adminBg, adminFg := p.AmberSoft, p.Amber
	if platform.IsElevated() {
		adminLbl = "Admin"
		adminBg, adminFg = p.GreenSoft, p.Green
	}

	return layout.Inset{Top: unit.Dp(14), Bottom: unit.Dp(12), Left: unit.Dp(12), Right: unit.Dp(12)}.Layout(gtx, func(gtx C) D {
		var rows []layout.FlexChild

		// Brand Header with bespoke Liquid Glass Logo
		rows = append(rows,
			layout.Rigid(func(gtx C) D {
				return layout.Inset{Left: unit.Dp(4), Bottom: unit.Dp(16)}.Layout(gtx, func(gtx C) D {
					return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
						layout.Rigid(func(gtx C) D {
							return DrawAppLogo(gtx, unit.Dp(34))
						}),
						layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
						layout.Rigid(func(gtx C) D {
							return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
								layout.Rigid(func(gtx C) D { return SingleLineSans(gtx, th, unit.Sp(15.5), font.Bold, p.Text, "HopGlass") }),
								layout.Rigid(func(gtx C) D {
									return SingleLineMono(gtx, th, unit.Sp(10.5), font.Normal, p.TextDim, "v"+a.build.Version)
								}),
							)
						}),
					)
				})
			}),
		)

		// Grouped Navigation Items
		lastSection := ""
		for i, item := range navItems {
			idx := i
			it := item
			sec := it.section()
			if sec != lastSection {
				topGap := unit.Dp(8)
				if lastSection == "" {
					topGap = unit.Dp(2)
				}
				lastSection = sec
				secLabel := sec
				rows = append(rows, layout.Rigid(func(gtx C) D {
					return layout.Inset{Top: topGap, Bottom: unit.Dp(3), Left: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
						return SingleLineSans(gtx, th, unit.Sp(10), font.Bold, p.TextDim, secLabel)
					})
				}))
			}

			rows = append(rows, layout.Rigid(func(gtx C) D {
				active := a.activeTab == idx
				return layout.Inset{Bottom: unit.Dp(1)}.Layout(gtx, func(gtx C) D {
					return a.navClicks[idx].Layout(gtx, func(gtx C) D {
						m := op.Record(gtx.Ops)
						d := layout.Inset{Top: unit.Dp(5.5), Bottom: unit.Dp(5.5), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
							col := p.TextMuted
							iconCol := p.TextDim
							wt := font.Normal
							if active {
								col = p.Text
								iconCol = p.Accent
								wt = font.Medium
							} else if a.navClicks[idx].Hovered() {
								col = p.Text
								iconCol = p.TextMuted
							}
							return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
								layout.Rigid(func(gtx C) D {
									return DrawNavIcon(gtx, it.id, iconCol)
								}),
								layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
								layout.Flexed(1, func(gtx C) D {
									return SingleLineSans(gtx, th, unit.Sp(12.5), wt, col, it.title())
								}),
							)
						})
						call := m.Stop()
						fullW := gtx.Constraints.Max.X
						if d.Size.X < fullW {
							d.Size.X = fullW
						}
						if active {
							FillRoundedRect(gtx, d.Size, unit.Dp(8), p.AccentSoft, color.NRGBA{R: p.Accent.R, G: p.Accent.G, B: p.Accent.B, A: 0x30})
							// Subtle 3px Apple accent pill indicator on the left edge
							barW := gtx.Dp(unit.Dp(3))
							barPad := gtx.Dp(unit.Dp(6))
							if d.Size.Y > barPad*2+4 {
								off := op.Offset(image.Pt(1, barPad)).Push(gtx.Ops)
								FillRoundedRect(gtx, image.Pt(barW, d.Size.Y-barPad*2), unit.Dp(2), p.Accent, color.NRGBA{})
								off.Pop()
							}
						} else if a.navClicks[idx].Hovered() {
							FillRoundedRect(gtx, d.Size, unit.Dp(8), p.RowAltBg, color.NRGBA{})
						}
						defer pointer.CursorPointer.Add(gtx.Ops)
						call.Add(gtx.Ops)
						return d
					})
				})
			}))
		}

		// Spacer pushes footer status to bottom of sidebar
		rows = append(rows, layout.Flexed(1, func(gtx C) D { return D{} }))

		// Bottom compact language switcher, status & update check
		a.langIdx = langModeToIndex(i18n.Mode())
		rows = append(rows,
			layout.Rigid(func(gtx C) D { return HDivider(gtx, p.Divider) }),
			layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
			layout.Rigid(func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.TextMuted, i18n.T("Язык", "Lang"))
					}),
					layout.Flexed(1, func(gtx C) D { return D{} }),
					layout.Rigid(func(gtx C) D {
						d, changed := SmallSegmentedControl(gtx, th, []string{"Auto", "RU", "EN"}, a.langClicks[:], &a.langIdx)
						if changed {
							a.applyLanguageMode(langIndexToMode(a.langIdx))
						}
						return d
					}),
				)
			}),
			layout.Rigid(func(gtx C) D {
				if saveErr == "" {
					return D{}
				}
				return layout.Inset{Top: unit.Dp(4)}.Layout(gtx, func(gtx C) D {
					return Label(gtx, th, unit.Sp(10), font.Normal, p.Red, saveErr)
				})
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(7)}.Layout),
			layout.Rigid(func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D { return Badge(gtx, th, adminLbl, adminBg, adminFg) }),
					layout.Flexed(1, func(gtx C) D { return D{} }),
					layout.Rigid(func(gtx C) D {
						return SingleLineMono(gtx, th, unit.Sp(10.5), font.Normal, p.TextDim, a.build.GitCommit)
					}),
				)
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(6)}.Layout),
			layout.Rigid(func(gtx C) D {
				lbl := i18n.T("Проверить обновления", "Check for Updates")
				if updChecking {
					lbl = i18n.T("Проверка...", "Checking...")
				}
				return CompactButton(gtx, th, &a.sidebarUpdBtn, lbl, BtnSecondary)
			}),
			layout.Rigid(func(gtx C) D {
				if updStatus == "" {
					return D{}
				}
				return layout.Inset{Top: unit.Dp(5)}.Layout(gtx, func(gtx C) D {
					return Label(gtx, th, unit.Sp(10.5), font.Normal, p.TextMuted, updStatus)
				})
			}),
		)

		return layout.Flex{Axis: layout.Vertical}.Layout(gtx, rows...)
	})
}

func (a *App) layoutWorkspaceHeader(gtx C) D {
	th := a.theme
	p := th.Palette
	cur := navItems[a.activeTab]

	return layout.Inset{Top: unit.Dp(14), Bottom: unit.Dp(12), Left: unit.Dp(20), Right: unit.Dp(20)}.Layout(gtx, func(gtx C) D {
		return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
			// Left: Clean Apple Page Title & Subtitle
			layout.Flexed(1, func(gtx C) D {
				return ClippedFlex(gtx, func(gtx C) D {
					return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
						layout.Rigid(func(gtx C) D { return SingleLineSans(gtx, th, unit.Sp(18), font.Bold, p.Text, cur.title()) }),
						layout.Rigid(layout.Spacer{Height: unit.Dp(2)}.Layout),
						layout.Rigid(func(gtx C) D { return SingleLineSans(gtx, th, unit.Sp(11.5), font.Normal, p.TextMuted, cur.subtitle()) }),
					)
				})
			}),
			layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
			// Right: Compact Source Interface Selector + Theme + Settings
			layout.Rigid(func(gtx C) D {
				lbl := a.currentInterfaceLabel()
				if len(lbl) > 32 {
					lbl = lbl[:29] + "..."
				}
				return CompactButton(gtx, th, &a.ifDropBtn, i18n.T("Сеть: ", "Net: ")+lbl, BtnSecondary)
			}),
			layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
			layout.Rigid(func(gtx C) D {
				lbl := i18n.T("Светлая", "Light")
				if !a.cfg.DarkMode {
					lbl = i18n.T("Тёмная", "Dark")
				}
				return CompactButton(gtx, th, &a.themeBtn, lbl, BtnSecondary)
			}),
			layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
			layout.Rigid(func(gtx C) D {
				return CompactButton(gtx, th, &a.aboutBtn, i18n.T("Настройки", "Settings"), BtnSecondary)
			}),
		)
	})
}

func (a *App) layoutUpdateBanner(gtx C) D {
	a.mu.Lock()
	m := a.updBanner
	hidden := a.updBannerHidden
	downloading := a.updDownloading
	a.mu.Unlock()

	if m == nil || hidden {
		return D{}
	}

	th := a.theme
	p := th.Palette
	return layout.Inset{Top: unit.Dp(10), Left: unit.Dp(16), Right: unit.Dp(16)}.Layout(gtx, func(gtx C) D {
		return GlassCardColored(gtx, p.AccentSoft, p.Accent, p.TopSpecular, unit.Dp(12), unit.Dp(10), func(gtx C) D {
			changeText := ""
			changes := m.LocalizedChangelog()
			if len(changes) > 0 {
				changeText = " — " + strings.Join(changes, " · ")
			}
			dlLabel := i18n.T("Скачать (SHA-256)", "Download (SHA-256)")
			if downloading {
				dlLabel = i18n.T("Загрузка...", "Downloading...")
			}
			return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
				layout.Rigid(func(gtx C) D {
					return Badge(gtx, th, "v"+strings.TrimPrefix(m.Version, "v"), p.Accent, color.NRGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF})
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
				layout.Flexed(1, func(gtx C) D {
					return ClippedFlex(gtx, func(gtx C) D {
						return SingleLineSans(gtx, th, unit.Sp(12), font.Medium, p.Text, i18n.T("Доступно обновление HopGlass", "HopGlass update available")+changeText)
					})
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
				layout.Rigid(func(gtx C) D { return CompactButton(gtx, th, &a.updDownloadBtn, dlLabel, BtnPrimary) }),
				layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
				layout.Rigid(func(gtx C) D {
					return CompactButton(gtx, th, &a.updOpenURLBtn, i18n.T("Открыть URL", "Open URL"), BtnSecondary)
				}),
				layout.Rigid(layout.Spacer{Width: unit.Dp(4)}.Layout),
				layout.Rigid(func(gtx C) D { return CompactButton(gtx, th, &a.updDismissBtn, "×", BtnGhost) }),
			)
		})
	})
}

func (a *App) layoutInterfacePopover(gtx C) D {
	th := a.theme
	p := th.Palette

	a.mu.Lock()
	list := append([]netcore.InterfaceInfo(nil), a.ifaces...)
	sel := a.selectedIfIndex
	a.mu.Unlock()

	totalOptions := len(list) + 1
	if len(a.ifMenuClicks) < totalOptions {
		a.ifMenuClicks = make([]widget.Clickable, totalOptions)
	}

	for i := 0; i < totalOptions; i++ {
		if a.ifMenuClicks[i].Clicked(gtx) {
			a.mu.Lock()
			if i == 0 {
				a.selectedIfIndex = -1
				a.cfg.LastInterface = ""
			} else {
				a.selectedIfIndex = i - 1
				a.cfg.LastInterface = list[i-1].DisplayLabel()
			}
			cfgCopy := a.cfg
			a.showIfMenu = false
			a.mu.Unlock()
			_ = settings.Save(cfgCopy)
			// Immediately sync new source interface to live Multi-Ping & suggested LAN subnet
			newBind := a.currentBinding()
			a.ping.session.SetBinding(newBind)
			a.lan.mu.Lock()
			lanBusy := a.lan.scanning
			a.lan.mu.Unlock()
			if !lanBusy {
				a.lan.cidrEd.SetText(netcore.SuggestSubnetCIDR(newBind))
			}
			break
		}
	}

	return layout.Inset{Top: unit.Dp(58), Right: unit.Dp(160)}.Layout(gtx, func(gtx C) D {
		return layout.NE.Layout(gtx, func(gtx C) D {
			gtx.Constraints.Max.X = gtx.Dp(unit.Dp(370))
			gtx.Constraints.Min.X = gtx.Dp(unit.Dp(320))
			return GlassCardColored(gtx, p.PopoverBg, p.BorderStrong, p.TopSpecular, unit.Dp(12), unit.Dp(12), func(gtx C) D {
				rows := make([]layout.FlexChild, 0, totalOptions+2)
				rows = append(rows,
					layout.Rigid(func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D {
								return SingleLineSans(gtx, th, unit.Sp(12), font.Bold, p.TextMuted, i18n.T("Исходящий интерфейс (Source IP)", "Source Interface (Source IP)"))
							}),
							layout.Flexed(1, func(gtx C) D { return D{} }),
							layout.Rigid(func(gtx C) D {
								return a.ifRefreshBtn.Layout(gtx, func(gtx C) D {
									m := op.Record(gtx.Ops)
									d := layout.Inset{Top: unit.Dp(4), Bottom: unit.Dp(4), Left: unit.Dp(6), Right: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
										return DrawRefreshIcon(gtx, p.TextMuted)
									})
									call := m.Stop()
									if a.ifRefreshBtn.Hovered() {
										FillRoundedRect(gtx, d.Size, unit.Dp(6), p.CardHover, color.NRGBA{})
									}
									defer pointer.CursorPointer.Add(gtx.Ops)
									call.Add(gtx.Ops)
									return d
								})
							}),
						)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(6)}.Layout),
				)

				for i := 0; i < totalOptions; i++ {
					idx := i
					active := (idx == 0 && sel == -1) || (idx > 0 && sel == idx-1)
					var title, sub string
					if idx == 0 {
						title = "Auto (Default Route)"
						sub = i18n.Tf("Системная таблица маршрутизации %s", "%s system routing table", platform.OSDisplayName())
					} else {
						inf := list[idx-1]
						title = inf.DisplayLabel()
						sub = fmt.Sprintf("%s · MTU %d", inf.Type, inf.MTU)
					}

					rows = append(rows, layout.Rigid(func(gtx C) D {
						return a.ifMenuClicks[idx].Layout(gtx, func(gtx C) D {
							m := op.Record(gtx.Ops)
							d := layout.Inset{Top: unit.Dp(7), Bottom: unit.Dp(7), Left: unit.Dp(10), Right: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
								return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
									layout.Rigid(func(gtx C) D {
										wpx := gtx.Dp(unit.Dp(16))
										if active {
											return layout.Inset{Right: unit.Dp(4)}.Layout(gtx, func(gtx C) D {
												return DrawCheckIcon(gtx, p.Accent)
											})
										}
										return D{Size: image.Pt(wpx, 1)}
									}),
									layout.Flexed(1, func(gtx C) D {
										col := p.Text
										if active {
											col = p.Accent
										}
										return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
											layout.Rigid(func(gtx C) D {
												return SingleLineMono(gtx, th, unit.Sp(12), font.Medium, col, title)
											}),
											layout.Rigid(layout.Spacer{Height: unit.Dp(2)}.Layout),
											layout.Rigid(func(gtx C) D {
												return SingleLineSans(gtx, th, unit.Sp(10.5), font.Normal, p.TextDim, sub)
											}),
										)
									}),
								)
							})
							call := m.Stop()
							if d.Size.X < gtx.Constraints.Max.X {
								d.Size.X = gtx.Constraints.Max.X
							}
							if active {
								FillRoundedRect(gtx, d.Size, unit.Dp(8), p.AccentSoft, color.NRGBA{R: p.Accent.R, G: p.Accent.G, B: p.Accent.B, A: 0x30})
							} else if a.ifMenuClicks[idx].Hovered() {
								FillRoundedRect(gtx, d.Size, unit.Dp(8), p.CardHover, color.NRGBA{})
							}
							defer pointer.CursorPointer.Add(gtx.Ops)
							call.Add(gtx.Ops)
							return d
						})
					}))
				}

				return layout.Flex{Axis: layout.Vertical}.Layout(gtx, rows...)
			})
		})
	})
}

func (a *App) layoutAboutPopover(gtx C) D {
	th := a.theme
	p := th.Palette

	a.mu.Lock()
	updStatus := a.updStatus
	updChecking := a.updChecking
	saveErr := a.settingsSaveErr
	a.mu.Unlock()

	osName := platform.OSDisplayName()

	return layout.Inset{Top: unit.Dp(58), Right: unit.Dp(16)}.Layout(gtx, func(gtx C) D {
		return layout.NE.Layout(gtx, func(gtx C) D {
			gtx.Constraints.Max.X = gtx.Dp(unit.Dp(370))
			gtx.Constraints.Min.X = gtx.Dp(unit.Dp(340))
			return GlassCardColored(gtx, p.PopoverBg, p.BorderStrong, p.TopSpecular, unit.Dp(12), unit.Dp(16), func(gtx C) D {
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
							layout.Rigid(func(gtx C) D { return DrawAppLogo(gtx, unit.Dp(32)) }),
							layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
							layout.Rigid(func(gtx C) D {
								return SingleLineSans(gtx, th, unit.Sp(14.5), font.Bold, p.Text, i18n.T("Настройки и О программе", "Settings & About"))
							}),
							layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
							layout.Flexed(1, func(gtx C) D { return D{} }),
							layout.Rigid(func(gtx C) D { return CompactButton(gtx, th, &a.aboutCloseBtn, "×", BtnGhost) }),
						)
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(12)}.Layout),
					layout.Rigid(func(gtx C) D {
						return ToggleSwitch(gtx, th, &a.autoUpdateBool, i18n.T("Автопроверка обновлений при запуске", "Auto-check updates on startup"))
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(12)}.Layout),
					layout.Rigid(func(gtx C) D {
						lbl := i18n.T("Проверить обновления", "Check for Updates")
						if updChecking {
							lbl = i18n.T("Проверка...", "Checking...")
						}
						return PillButton(gtx, th, &a.checkUpdBtn, lbl, BtnPrimary)
					}),
					layout.Rigid(func(gtx C) D {
						if updStatus == "" {
							return D{}
						}
						return layout.Inset{Top: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
							return Label(gtx, th, unit.Sp(11.5), font.Normal, p.TextMuted, updStatus)
						})
					}),
					layout.Rigid(func(gtx C) D {
						if saveErr == "" {
							return D{}
						}
						return layout.Inset{Top: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
							return Label(gtx, th, unit.Sp(11), font.Normal, p.Red, saveErr)
						})
					}),
					layout.Rigid(layout.Spacer{Height: unit.Dp(12)}.Layout),
					layout.Rigid(func(gtx C) D { return HDivider(gtx, p.Divider) }),
					layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
					layout.Rigid(func(gtx C) D {
						info := i18n.Tf(
							"HopGlass v%s\nСборка: %s  |  Коммит: %s\nОС: %s  |  Язык: %s (ОС: %s)\nОбновления: %s",
							"HopGlass v%s\nBuild: %s  |  Commit: %s\nOS: %s  |  Lang: %s (OS: %s)\nUpdates: %s",
							a.build.Version, a.build.BuildDate, a.build.GitCommit, osName,
							strings.ToUpper(i18n.Mode()), strings.ToUpper(i18n.SystemLang()), updater.Endpoint,
						)
						return MonoLabel(gtx, th, unit.Sp(11), font.Normal, p.TextMuted, info)
					}),
				)
			})
		})
	})
}
