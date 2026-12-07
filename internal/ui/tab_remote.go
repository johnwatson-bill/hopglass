package ui

import (
	"fmt"
	"image"
	"image/color"
	"strconv"
	"strings"
	"sync"

	"gioui.org/f32"
	"gioui.org/font"
	"gioui.org/io/event"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/unit"
	"gioui.org/widget"
	"gioui.org/widget/material"

	"hopglass/internal/i18n"
	"hopglass/internal/netcore"
	"hopglass/internal/platform"
	"hopglass/internal/settings"
)

type sshTabEntry struct {
	id         string
	session    *netcore.SSHSession
	termWidget TerminalWidget
	tabClick   widget.Clickable
	closeClick widget.Clickable
}

var sshQuickSnippets = []string{"uptime", "df -h", "free -m", "ip a", "ss -tulpn", "uname -a"}

type rdpLaunchResult struct {
	errMsg    string
	host      string
	port      int
	autoLogin bool
}

type remoteTab struct {
	mu               sync.Mutex
	pendingKeyPath   string
	hasPendingKey    bool
	passLoadGen      uint64
	pendingPass      string
	hasPendingPass   bool
	pendingFeedback  string
	hasPendingFb     bool
	pendingSavedID   string
	pendingSavedName string
	hasPendingSaved  bool
	pendingRDPRes    *rdpLaunchResult
	hasPendingRDP    bool
	onUpdate         func()

	protoIdx    int // 0 SSH, 1 RDP, 2 VNC, 3 Telnet
	protoClicks [4]widget.Clickable

	// Collapsible server editor so active SSH terminal gets maximum screen space
	showEditor    bool
	toggleEditBtn widget.Clickable

	// Saved server manager (left panel)
	searchEd        widget.Editor
	filterIdx       int // 0 Все, 1 SSH, 2 RDP, 3 VNC
	filterClicks    [4]widget.Clickable
	newProfBtn      widget.Clickable
	saveProfBtn     widget.Clickable
	delProfBtn      widget.Clickable
	selectedProfID  string
	profSelectBtns  []widget.Clickable
	profLaunchBtns  []widget.Clickable
	profList        widget.List
	profileFeedback string

	// Server editor fields
	profNameEd  widget.Editor
	profGroupEd widget.Editor
	hostEd      widget.Editor
	portEd      widget.Editor
	userEd      widget.Editor
	domainEd    widget.Editor
	passEd      widget.Editor
	keyEd       widget.Editor

	// Multi-session interactive SSH tabs (no separate bottom input bar!)
	sshTabs         []*sshTabEntry
	activeSSHTab    int
	sshNewTabBtn    widget.Clickable
	sshBrowseKeyBtn widget.Clickable
	sshClearKeyBtn  widget.Clickable
	sshAgentRefBtn  widget.Clickable
	sshAgentSummary netcore.SSHAgentSummary
	sshAgentChecked bool
	sshConnBtn      widget.Clickable
	sshTermBtn      widget.Clickable
	sshPasteBtn     widget.Clickable
	sshCtrlCBtn     widget.Clickable
	sshClearBtn     widget.Clickable
	sshCopyBtn      widget.Clickable
	sshSnipClicks   [6]widget.Clickable
	sshCopied       bool

	// RDP settings
	rdpResIdx     int // 0: 1280x720, 1: 1600x900, 2: 1920x1080, 3: Fullscreen
	rdpResClicks  [4]widget.Clickable
	rdpAdminBool  widget.Bool
	rdpClipBool   widget.Bool
	rdpDrivesBool widget.Bool
	rdpLaunchBtn  widget.Clickable
	rdpRes        *rdpLaunchResult

	// VNC
	vnc          *netcore.VNCSession
	vncConnBtn   widget.Clickable
	vncTextEd    widget.Editor
	vncSendTxt   widget.Clickable
	vncCADBtn    widget.Clickable
	vncCanvasTag int

	// Telnet
	telnet     *netcore.TelnetSession
	telConnBtn widget.Clickable
	telCmdEd   widget.Editor
	telSendBtn widget.Clickable
	telOutList widget.List
}

func newRemoteTab(onUpdate func()) *remoteTab {
	t := &remoteTab{
		onUpdate:   onUpdate,
		showEditor: true,
		vnc:        netcore.NewVNCSession(onUpdate),
		telnet:     netcore.NewTelnetSession(onUpdate),
	}
	t.searchEd.SingleLine = true
	t.profNameEd.SingleLine = true
	t.profGroupEd.SingleLine = true
	t.hostEd.SingleLine = true
	t.hostEd.SetText("192.168.1.1")
	t.portEd.SingleLine = true
	t.portEd.SetText("22")
	t.userEd.SingleLine = true
	t.userEd.SetText("admin")
	t.domainEd.SingleLine = true
	t.passEd.SingleLine = true
	t.passEd.Mask = '•'
	t.keyEd.SingleLine = true

	t.rdpResIdx = 1
	t.rdpClipBool.Value = true

	t.vncTextEd.SingleLine = true
	t.vncTextEd.Submit = true
	t.telCmdEd.SingleLine = true
	t.telCmdEd.Submit = true

	t.profList.Axis = layout.Vertical
	t.telOutList.Axis = layout.Vertical

	t.addSSHTab("SSH #1")
	return t
}

func (t *remoteTab) addSSHTab(label string) *sshTabEntry {
	entry := &sshTabEntry{
		id:      settings.NewProfileID(),
		session: netcore.NewSSHSession(label, t.onUpdate),
	}
	t.sshTabs = append(t.sshTabs, entry)
	t.activeSSHTab = len(t.sshTabs) - 1
	return entry
}

func (t *remoteTab) currentSSHTab() *sshTabEntry {
	if len(t.sshTabs) == 0 {
		return t.addSSHTab("SSH #1")
	}
	if t.activeSSHTab < 0 || t.activeSSHTab >= len(t.sshTabs) {
		t.activeSSHTab = 0
	}
	return t.sshTabs[t.activeSSHTab]
}

func (t *remoteTab) stop() {
	for _, st := range t.sshTabs {
		st.session.Disconnect()
	}
	t.vnc.Disconnect()
	t.telnet.Disconnect()
}

func (t *remoteTab) applyDefaultPort(protoIdx int) {
	switch protoIdx {
	case 0:
		t.portEd.SetText("22")
	case 1:
		t.portEd.SetText("3389")
	case 2:
		t.portEd.SetText("5900")
	case 3:
		t.portEd.SetText("23")
	}
}

func (t *remoteTab) clearEditorForNew() {
	t.selectedProfID = ""
	t.showEditor = true
	t.profNameEd.SetText("")
	t.profGroupEd.SetText("")
	t.hostEd.SetText("")
	t.userEd.SetText("")
	t.domainEd.SetText("")
	t.passEd.SetText("")
	t.keyEd.SetText("")
	t.applyDefaultPort(t.protoIdx)
	t.profileFeedback = i18n.T("Новый сервер — заполните поля и нажмите «Сохранить»", "New server — fill in fields and click Save")
}

func (t *remoteTab) loadProfile(pr settings.RemoteProfile) {
	t.selectedProfID = pr.ID
	t.profNameEd.SetText(pr.Name)
	t.profGroupEd.SetText(pr.Group)
	t.hostEd.SetText(pr.Host)
	t.portEd.SetText(fmt.Sprintf("%d", pr.Port))
	t.userEd.SetText(pr.Username)
	t.domainEd.SetText(pr.Domain)
	t.keyEd.SetText(pr.KeyPath)
	t.rdpResIdx = pr.RDPResolution
	if t.rdpResIdx < 0 || t.rdpResIdx > 3 {
		t.rdpResIdx = 1
	}
	t.rdpAdminBool.Value = pr.RDPAdmin
	t.rdpClipBool.Value = pr.RDPClipboard
	t.rdpDrivesBool.Value = pr.RDPDrives

	t.passEd.SetText("")
	t.mu.Lock()
	t.passLoadGen++
	gen := t.passLoadGen
	t.hasPendingPass = false
	t.mu.Unlock()
	if pr.PasswordEnc != "" {
		encCopy := pr.PasswordEnc
		go func() {
			plain, err := platform.UnprotectString(encCopy)
			t.mu.Lock()
			if t.passLoadGen == gen {
				if err == nil {
					t.pendingPass = plain
					t.hasPendingPass = true
				} else {
					t.pendingFeedback = i18n.T("Пароль: ", "Password: ") + err.Error()
					t.hasPendingFb = true
				}
			}
			cb := t.onUpdate
			t.mu.Unlock()
			if cb != nil {
				cb()
			}
		}()
	}

	switch strings.ToUpper(pr.Protocol) {
	case "SSH":
		t.protoIdx = 0
	case "RDP":
		t.protoIdx = 1
	case "VNC":
		t.protoIdx = 2
	case "TELNET":
		t.protoIdx = 3
	}
	t.profileFeedback = ""
}

func (t *remoteTab) saveCurrentProfile(a *App) {
	protos := []string{"SSH", "RDP", "VNC", "Telnet"}
	defaultPorts := []int{22, 3389, 5900, 23}
	host := strings.TrimSpace(t.hostEd.Text())
	if host == "" {
		t.profileFeedback = i18n.T("Введите хост или IP перед сохранением", "Enter a host or IP before saving")
		return
	}
	name := strings.TrimSpace(t.profNameEd.Text())
	if name == "" {
		name = protos[t.protoIdx] + " " + host
	}
	rawPass := t.passEd.Text()
	pr := settings.RemoteProfile{
		ID:            t.selectedProfID,
		Name:          name,
		Group:         strings.TrimSpace(t.profGroupEd.Text()),
		Protocol:      protos[t.protoIdx],
		Host:          host,
		Port:          t.parsedPort(defaultPorts[t.protoIdx]),
		Username:      strings.TrimSpace(t.userEd.Text()),
		Domain:        strings.TrimSpace(t.domainEd.Text()),
		KeyPath:       strings.TrimSpace(t.keyEd.Text()),
		RDPResolution: t.rdpResIdx,
		RDPAdmin:      t.rdpAdminBool.Value,
		RDPClipboard:  t.rdpClipBool.Value,
		RDPDrives:     t.rdpDrivesBool.Value,
	}
	t.profileFeedback = i18n.T("Сохранение...", "Saving...")
	go func() {
		var fb string
		if rawPass != "" {
			enc, err := platform.ProtectString(rawPass)
			if err != nil {
				t.mu.Lock()
				t.pendingFeedback = i18n.T("Ошибка шифрования пароля: ", "Password encryption error: ") + err.Error()
				t.hasPendingFb = true
				t.mu.Unlock()
				a.invalidate()
				return
			}
			pr.PasswordEnc = enc
		}
		saved := a.upsertRemoteProfile(pr)
		if pr.PasswordEnc != "" {
			vault := "DPAPI"
			if platform.IsMacOS() {
				vault = "Keychain"
			}
			fb = i18n.Tf("Сохранено (пароль зашифрован %s): %s", "Saved (password encrypted via %s): %s", vault, saved.Name)
		} else {
			fb = i18n.T("Сохранено: ", "Saved: ") + saved.Name
		}
		t.mu.Lock()
		t.pendingSavedID = saved.ID
		t.pendingSavedName = saved.Name
		t.hasPendingSaved = true
		t.pendingFeedback = fb
		t.hasPendingFb = true
		t.mu.Unlock()
		a.invalidate()
	}()
}

func (t *remoteTab) quickLaunchProfile(a *App, pr settings.RemoteProfile) {
	t.loadProfile(pr)
	binding := a.currentBinding()

	switch strings.ToUpper(pr.Protocol) {
	case "SSH":
		t.protoIdx = 0
		tab := t.currentSSHTab()
		conn, _, _ := tab.session.Snapshot()
		if conn {
			tab = t.addSSHTab(pr.Name)
		} else {
			tab.session.SetLabel(pr.Name)
		}
		tab.termWidget.Focus()
		t.showEditor = false
		go func() {
			plainPass := ""
			if pr.PasswordEnc != "" {
				if p, err := platform.UnprotectString(pr.PasswordEnc); err == nil {
					plainPass = p
				}
			}
			tab.session.Connect(pr.Host, pr.Port, pr.Username, plainPass, pr.KeyPath, binding)
		}()
	case "RDP":
		t.protoIdx = 1
		t.showEditor = true
		var w, h int
		full := false
		switch pr.RDPResolution {
		case 0:
			w, h = 1280, 720
		case 1:
			w, h = 1600, 900
		case 2:
			w, h = 1920, 1080
		case 3:
			full = true
		default:
			w, h = 1600, 900
		}
		go func() {
			plainPass := ""
			if pr.PasswordEnc != "" {
				if p, err := platform.UnprotectString(pr.PasswordEnc); err == nil {
					plainPass = p
				}
			}
			cfg := netcore.RDPConfig{
				Host:              pr.Host,
				Port:              pr.Port,
				Username:          pr.Username,
				Domain:            pr.Domain,
				Password:          plainPass,
				Width:             w,
				Height:            h,
				Fullscreen:        full,
				AdminMode:         pr.RDPAdmin,
				RedirectClipboard: pr.RDPClipboard,
				RedirectDrives:    pr.RDPDrives,
			}
			var rdpRes *rdpLaunchResult
			if err := netcore.LaunchRDP(cfg); err != nil {
				rdpRes = &rdpLaunchResult{errMsg: err.Error()}
			} else {
				rdpRes = &rdpLaunchResult{
					host:      cfg.Host,
					port:      cfg.Port,
					autoLogin: cfg.Password != "" && !platform.IsMacOS(),
				}
			}
			t.mu.Lock()
			t.pendingRDPRes = rdpRes
			t.hasPendingRDP = true
			t.mu.Unlock()
			a.invalidate()
		}()
	case "VNC":
		t.protoIdx = 2
		t.showEditor = false
		go func() {
			plainPass := ""
			if pr.PasswordEnc != "" {
				if p, err := platform.UnprotectString(pr.PasswordEnc); err == nil {
					plainPass = p
				}
			}
			t.vnc.Connect(pr.Host, pr.Port, plainPass, binding)
		}()
	case "TELNET":
		t.protoIdx = 3
		t.showEditor = false
		t.telnet.Connect(pr.Host, pr.Port, binding)
	}
}

func (t *remoteTab) launchCurrentRDP() {
	var w, h int
	full := false
	switch t.rdpResIdx {
	case 0:
		w, h = 1280, 720
	case 1:
		w, h = 1600, 900
	case 2:
		w, h = 1920, 1080
	case 3:
		full = true
	}
	cfg := netcore.RDPConfig{
		Host:              t.hostEd.Text(),
		Port:              t.parsedPort(3389),
		Username:          t.userEd.Text(),
		Domain:            t.domainEd.Text(),
		Password:          t.passEd.Text(),
		Width:             w,
		Height:            h,
		Fullscreen:        full,
		AdminMode:         t.rdpAdminBool.Value,
		RedirectClipboard: t.rdpClipBool.Value,
		RedirectDrives:    t.rdpDrivesBool.Value,
	}
	if err := netcore.LaunchRDP(cfg); err != nil {
		t.rdpRes = &rdpLaunchResult{errMsg: err.Error()}
	} else {
		t.rdpRes = &rdpLaunchResult{
			host:      cfg.Host,
			port:      cfg.Port,
			autoLogin: cfg.Password != "" && !platform.IsMacOS(),
		}
	}
}

func (t *remoteTab) parsedPort(fallback int) int {
	p, err := strconv.Atoi(strings.TrimSpace(t.portEd.Text()))
	if err != nil || p < 1 || p > 65535 {
		return fallback
	}
	return p
}

func (t *remoteTab) layout(gtx C, a *App) D {
	th := a.theme
	p := th.Palette

	// Apply asynchronous dialog / Keychain / DPAPI results cleanly on the UI thread
	t.mu.Lock()
	if t.hasPendingKey {
		t.keyEd.SetText(t.pendingKeyPath)
		t.pendingKeyPath = ""
		t.hasPendingKey = false
	}
	if t.hasPendingPass {
		t.passEd.SetText(t.pendingPass)
		t.pendingPass = ""
		t.hasPendingPass = false
	}
	if t.hasPendingSaved {
		t.selectedProfID = t.pendingSavedID
		t.profNameEd.SetText(t.pendingSavedName)
		t.hasPendingSaved = false
	}
	if t.hasPendingFb {
		t.profileFeedback = t.pendingFeedback
		t.hasPendingFb = false
	}
	if t.hasPendingRDP {
		t.rdpRes = t.pendingRDPRes
		t.pendingRDPRes = nil
		t.hasPendingRDP = false
	}
	t.mu.Unlock()

	if t.newProfBtn.Clicked(gtx) {
		t.clearEditorForNew()
	}
	if t.saveProfBtn.Clicked(gtx) {
		t.saveCurrentProfile(a)
	}
	if t.delProfBtn.Clicked(gtx) && t.selectedProfID != "" {
		a.deleteRemoteProfile(t.selectedProfID)
		t.selectedProfID = ""
		t.profileFeedback = i18n.T("Сервер удалён", "Server deleted")
	}
	if t.toggleEditBtn.Clicked(gtx) {
		t.showEditor = !t.showEditor
	}
	if t.sshBrowseKeyBtn.Clicked(gtx) {
		dialogTitle := i18n.T("Выберите SSH-ключ (.ppk, .pem, .key, id_ed25519)", "Select SSH Key (.ppk, .pem, .key, id_ed25519)")
		go func() {
			path, ok := platform.OpenFileDialog(
				0,
				dialogTitle,
				"SSH Keys (*.ppk;*.pem;*.key;id_*)", "*.ppk;*.pem;*.key;id_*",
				"PuTTY Private Keys (*.ppk)", "*.ppk",
				"All Files (*.*)", "*.*",
			)
			if ok && path != "" {
				t.mu.Lock()
				t.pendingKeyPath = path
				t.hasPendingKey = true
				t.mu.Unlock()
				a.invalidate()
			}
		}()
	}
	if t.sshClearKeyBtn.Clicked(gtx) {
		t.keyEd.SetText("")
	}

	return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
		// Left Saved Servers Manager Column
		layout.Rigid(func(gtx C) D {
			gtx.Constraints.Min.X = gtx.Dp(unit.Dp(268))
			gtx.Constraints.Max.X = gtx.Dp(unit.Dp(268))
			return t.layoutServersColumn(gtx, a)
		}),
		layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
		// Right Main Remote Workspace
		layout.Flexed(1, func(gtx C) D {
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
				// Collapsible Server Configuration Card
				layout.Rigid(func(gtx C) D {
					if !t.showEditor && t.protoIdx == 0 {
						return D{}
					}
					return layout.Inset{Bottom: unit.Dp(12)}.Layout(gtx, func(gtx C) D {
						return GlassCard(gtx, p, unit.Dp(14), func(gtx C) D {
							return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
								// Row 1: Protocol + Name + Group + Save/Delete (generous 8dp gaps)
								layout.Rigid(func(gtx C) D {
									return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
										layout.Rigid(func(gtx C) D {
											d, changed := SmallSegmentedControl(gtx, th, []string{"SSH", "RDP", "VNC", "Telnet"}, t.protoClicks[:], &t.protoIdx)
											if changed {
												t.applyDefaultPort(t.protoIdx)
											}
											return d
										}),
										layout.Rigid(layout.Spacer{Width: unit.Dp(10)}.Layout),
										layout.Flexed(1, func(gtx C) D {
											return TextInput(gtx, th, &t.profNameEd, i18n.T("Название сервера (например: Prod VPS)", "Server name (e.g. Prod VPS)"), false)
										}),
										layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
										layout.Rigid(func(gtx C) D {
											gtx.Constraints.Min.X = gtx.Dp(unit.Dp(96))
											gtx.Constraints.Max.X = gtx.Dp(unit.Dp(96))
											return TextInput(gtx, th, &t.profGroupEd, i18n.T("Группа", "Group"), false)
										}),
										layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
										layout.Rigid(func(gtx C) D {
											lbl := i18n.T("Сохранить", "Save")
											if t.selectedProfID != "" {
												lbl = i18n.T("Обновить", "Update")
											}
											return PillButton(gtx, th, &t.saveProfBtn, lbl, BtnPrimary)
										}),
										layout.Rigid(func(gtx C) D {
											if t.selectedProfID == "" {
												return D{}
											}
											return layout.Inset{Left: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
												return PillButton(gtx, th, &t.delProfBtn, i18n.T("Удалить", "Delete"), BtnDanger)
											})
										}),
									)
								}),
								layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
								// Row 2: Host, Port, User, Domain(RDP), Password
								layout.Rigid(func(gtx C) D {
									return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
										layout.Flexed(1, func(gtx C) D { return TextInput(gtx, th, &t.hostEd, i18n.T("Хост или IP", "Host or IP"), true) }),
										layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
										layout.Rigid(func(gtx C) D {
											gtx.Constraints.Min.X = gtx.Dp(unit.Dp(68))
											gtx.Constraints.Max.X = gtx.Dp(unit.Dp(68))
											return TextInput(gtx, th, &t.portEd, i18n.T("Порт", "Port"), true)
										}),
										layout.Rigid(func(gtx C) D {
											if t.protoIdx == 2 || t.protoIdx == 3 {
												return D{}
											}
											return layout.Inset{Left: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
												gtx.Constraints.Min.X = gtx.Dp(unit.Dp(118))
												gtx.Constraints.Max.X = gtx.Dp(unit.Dp(118))
												return TextInput(gtx, th, &t.userEd, i18n.T("Логин", "Username"), true)
											})
										}),
										layout.Rigid(func(gtx C) D {
											if t.protoIdx != 1 {
												return D{}
											}
											return layout.Inset{Left: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
												gtx.Constraints.Min.X = gtx.Dp(unit.Dp(100))
												gtx.Constraints.Max.X = gtx.Dp(unit.Dp(100))
												return TextInput(gtx, th, &t.domainEd, i18n.T("Домен", "Domain"), true)
											})
										}),
										layout.Rigid(func(gtx C) D {
											if t.protoIdx == 3 {
												return D{}
											}
											return layout.Inset{Left: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
												gtx.Constraints.Min.X = gtx.Dp(unit.Dp(130))
												gtx.Constraints.Max.X = gtx.Dp(unit.Dp(130))
												return TextInput(gtx, th, &t.passEd, i18n.T("Пароль", "Password"), false)
											})
										}),
									)
								}),
								// Row 3 (SSH only): Key file path + Browse + Clear
								layout.Rigid(func(gtx C) D {
									if t.protoIdx != 0 {
										return D{}
									}
									keyHint := i18n.T(
										"SSH-ключ (.ppk / .pem / id_ed25519) — или автоподхват из Pageant / Agent",
										"SSH key (.ppk / .pem / id_ed25519) — or auto from Pageant / Agent",
									)
									if platform.IsMacOS() {
										keyHint = i18n.T(
											"SSH-ключ (.ppk / .pem / id_ed25519) — или автоподхват из SSH Agent",
											"SSH key (.ppk / .pem / id_ed25519) — or auto from SSH Agent",
										)
									}
									return layout.Inset{Top: unit.Dp(10)}.Layout(gtx, func(gtx C) D {
										return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
											layout.Flexed(1, func(gtx C) D {
												return TextInput(gtx, th, &t.keyEd, keyHint, true)
											}),
											layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
											layout.Rigid(func(gtx C) D {
												return PillButton(gtx, th, &t.sshBrowseKeyBtn, i18n.T("Обзор...", "Browse..."), BtnSecondary)
											}),
											layout.Rigid(func(gtx C) D {
												if strings.TrimSpace(t.keyEd.Text()) == "" {
													return D{}
												}
												return layout.Inset{Left: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
													return PillButton(gtx, th, &t.sshClearKeyBtn, "×", BtnGhost)
												})
											}),
										)
									})
								}),
								layout.Rigid(func(gtx C) D {
									if t.profileFeedback == "" {
										return D{}
									}
									return layout.Inset{Top: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
										return SingleLineSans(gtx, th, unit.Sp(11.5), font.Medium, p.Green, t.profileFeedback)
									})
								}),
							)
						})
					})
				}),
				// Active Protocol Workspace
				layout.Flexed(1, func(gtx C) D {
					switch t.protoIdx {
					case 0:
						return t.layoutSSH(gtx, a)
					case 1:
						return t.layoutRDP(gtx, a)
					case 2:
						return t.layoutVNC(gtx, a)
					default:
						return t.layoutTelnet(gtx, a)
					}
				}),
			)
		}),
	)
}

func (t *remoteTab) layoutServersColumn(gtx C, a *App) D {
	th := a.theme
	p := th.Palette

	a.mu.Lock()
	allProfs := append([]settings.RemoteProfile(nil), a.cfg.RemoteProfiles...)
	a.mu.Unlock()

	q := strings.ToLower(strings.TrimSpace(t.searchEd.Text()))
	var filtered []settings.RemoteProfile
	for _, pr := range allProfs {
		if t.filterIdx == 1 && !strings.EqualFold(pr.Protocol, "SSH") {
			continue
		}
		if t.filterIdx == 2 && !strings.EqualFold(pr.Protocol, "RDP") {
			continue
		}
		if t.filterIdx == 3 && !strings.EqualFold(pr.Protocol, "VNC") {
			continue
		}
		if q != "" {
			hay := strings.ToLower(pr.Name + " " + pr.Group + " " + pr.Host + " " + pr.Username + " " + pr.Protocol)
			if !strings.Contains(hay, q) {
				continue
			}
		}
		filtered = append(filtered, pr)
	}

	if len(t.profSelectBtns) < len(filtered) {
		t.profSelectBtns = make([]widget.Clickable, len(filtered)+8)
		t.profLaunchBtns = make([]widget.Clickable, len(filtered)+8)
	}

	for i := range filtered {
		if t.profLaunchBtns[i].Clicked(gtx) {
			t.quickLaunchProfile(a, filtered[i])
			break
		}
		if t.profSelectBtns[i].Clicked(gtx) {
			t.loadProfile(filtered[i])
			t.showEditor = true
		}
	}

	return GlassCard(gtx, p, unit.Dp(12), func(gtx C) D {
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			layout.Rigid(func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return SingleLineSans(gtx, th, unit.Sp(12), font.Bold, p.TextMuted, i18n.Tf("СЕРВЕРЫ (%d)", "SERVERS (%d)", len(filtered)))
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
					layout.Flexed(1, func(gtx C) D { return D{} }),
					layout.Rigid(func(gtx C) D {
						return CompactButton(gtx, th, &t.newProfBtn, i18n.T("+ Новый", "+ New"), BtnSecondary)
					}),
				)
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
			layout.Rigid(func(gtx C) D {
				return TextInput(gtx, th, &t.searchEd, i18n.T("Поиск по имени, IP, группе...", "Search name, IP, group..."), false)
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
			layout.Rigid(func(gtx C) D {
				d, _ := SmallSegmentedControl(gtx, th, []string{i18n.T("Все", "All"), "SSH", "RDP", "VNC"}, t.filterClicks[:], &t.filterIdx)
				return d
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
			layout.Flexed(1, func(gtx C) D {
				if len(filtered) == 0 {
					return layout.Center.Layout(gtx, func(gtx C) D {
						return Label(gtx, th, unit.Sp(11.5), font.Normal, p.TextDim, i18n.T("Нет сохранённых серверов", "No saved servers"))
					})
				}
				return material.List(th.Mat, &t.profList).Layout(gtx, len(filtered), func(gtx C, i int) D {
					pr := filtered[i]
					selected := pr.ID != "" && pr.ID == t.selectedProfID

					protoBg, protoFg := p.AccentSoft, p.Accent
					switch strings.ToUpper(pr.Protocol) {
					case "RDP":
						protoBg, protoFg = p.GreenSoft, p.Green
					case "VNC":
						protoBg, protoFg = p.AmberSoft, p.Amber
					case "TELNET":
						protoBg, protoFg = p.SegmentBg, p.TextMuted
					}

					return layout.Inset{Bottom: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
						return t.profSelectBtns[i].Layout(gtx, func(gtx C) D {
							m := op.Record(gtx.Ops)
							d := layout.UniformInset(unit.Dp(9)).Layout(gtx, func(gtx C) D {
								return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
									layout.Flexed(1, func(gtx C) D {
										return ClippedFlex(gtx, func(gtx C) D {
											return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
												layout.Rigid(func(gtx C) D {
													return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
														layout.Rigid(func(gtx C) D { return Badge(gtx, th, pr.Protocol, protoBg, protoFg) }),
														layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
														layout.Flexed(1, func(gtx C) D {
															title := pr.Name
															if pr.PasswordEnc != "" {
																title += " *"
															}
															return SingleLineSans(gtx, th, unit.Sp(12), font.Medium, p.Text, title)
														}),
													)
												}),
												layout.Rigid(layout.Spacer{Height: unit.Dp(4)}.Layout),
												layout.Rigid(func(gtx C) D {
													sub := fmt.Sprintf("%s:%d", pr.Host, pr.Port)
													if pr.Username != "" {
														sub = pr.Username + "@" + sub
													}
													if pr.Group != "" {
														sub = "[" + pr.Group + "] " + sub
													}
													return SingleLineMono(gtx, th, unit.Sp(10.5), font.Normal, p.TextDim, sub)
												}),
											)
										})
									}),
									layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
									layout.Rigid(func(gtx C) D {
										return CompactButton(gtx, th, &t.profLaunchBtns[i], i18n.T("Старт", "Start"), BtnPrimary)
									}),
								)
							})
							call := m.Stop()
							bg := p.CardElevated
							border := p.Border
							if selected {
								bg = p.AccentSoft
								border = p.Accent
							} else if t.profSelectBtns[i].Hovered() {
								bg = p.CardHover
							}
							FillRoundedRect(gtx, d.Size, unit.Dp(10), bg, border)
							call.Add(gtx.Ops)
							return d
						})
					})
				})
			}),
		)
	})
}

func (t *remoteTab) refreshSSHAgentsAsync(a *App) {
	go func() {
		sum := netcore.DetectSSHAgents()
		t.sshAgentSummary = sum
		t.sshAgentChecked = true
		a.invalidate()
	}()
}

func (t *remoteTab) layoutSSH(gtx C, a *App) D {
	th := a.theme
	p := th.Palette
	if !t.sshAgentChecked {
		t.sshAgentChecked = true
		t.refreshSSHAgentsAsync(a)
	}
	curTab := t.currentSSHTab()
	connected, status, _ := curTab.session.Snapshot()

	if t.sshAgentRefBtn.Clicked(gtx) {
		t.refreshSSHAgentsAsync(a)
	}

	// Multi-tab switching / closing
	for i := 0; i < len(t.sshTabs); i++ {
		if t.sshTabs[i].closeClick.Clicked(gtx) {
			t.sshTabs[i].session.Disconnect()
			t.sshTabs = append(t.sshTabs[:i], t.sshTabs[i+1:]...)
			if len(t.sshTabs) == 0 {
				t.addSSHTab("SSH #1")
			}
			if t.activeSSHTab >= len(t.sshTabs) {
				t.activeSSHTab = len(t.sshTabs) - 1
			}
			curTab = t.currentSSHTab()
			connected, status, _ = curTab.session.Snapshot()
			break
		}
		if t.sshTabs[i].tabClick.Clicked(gtx) {
			t.activeSSHTab = i
			curTab = t.currentSSHTab()
			curTab.termWidget.Focus()
			connected, status, _ = curTab.session.Snapshot()
		}
	}
	if t.sshNewTabBtn.Clicked(gtx) {
		t.addSSHTab(fmt.Sprintf("SSH #%d", len(t.sshTabs)+1))
		curTab = t.currentSSHTab()
		t.showEditor = true
		connected, status, _ = curTab.session.Snapshot()
	}

	if t.sshConnBtn.Clicked(gtx) {
		if connected {
			curTab.session.Disconnect()
		} else {
			lbl := strings.TrimSpace(t.profNameEd.Text())
			if lbl == "" {
				lbl = strings.TrimSpace(t.hostEd.Text())
			}
			if lbl != "" {
				curTab.session.SetLabel(lbl)
			}
			curTab.session.Connect(t.hostEd.Text(), t.parsedPort(22), t.userEd.Text(), t.passEd.Text(), t.keyEd.Text(), a.currentBinding())
			curTab.termWidget.Focus()
		}
	}
	if t.sshTermBtn.Clicked(gtx) {
		_ = netcore.LaunchExternalSSH(t.hostEd.Text(), t.parsedPort(22), t.userEd.Text(), t.keyEd.Text())
	}
	if t.sshPasteBtn.Clicked(gtx) && connected {
		if clipTxt, err := platform.ReadClipboard(); err == nil && clipTxt != "" {
			norm := strings.ReplaceAll(clipTxt, "\r\n", "\r")
			curTab.session.WriteInput([]byte(norm))
			curTab.termWidget.Focus()
		}
	}
	if t.sshCtrlCBtn.Clicked(gtx) && connected {
		curTab.session.SendCtrlC()
		curTab.termWidget.Focus()
	}
	if t.sshClearBtn.Clicked(gtx) {
		curTab.session.ClearOutput()
		curTab.termWidget.Focus()
	}
	if t.sshCopyBtn.Clicked(gtx) {
		if txt := curTab.session.PlainOutput(); txt != "" {
			if err := platform.CopyToClipboard(txt); err == nil {
				t.sshCopied = true
			}
		}
	}
	for i, snip := range sshQuickSnippets {
		if t.sshSnipClicks[i].Clicked(gtx) && connected {
			curTab.session.SendCommand(snip)
			curTab.termWidget.Focus()
		}
	}

	return GlassCard(gtx, p, unit.Dp(12), func(gtx C) D {
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			// Row 1: SSH Session Tabs Strip + Guaranteed 12dp gap before Status Badge (NO STICKING!)
			layout.Rigid(func(gtx C) D {
				var tabWidgets []layout.FlexChild
				for i, st := range t.sshTabs {
					idx := i
					entry := st
					isActive := idx == t.activeSSHTab
					isConn, _, _ := entry.session.Snapshot()
					tabWidgets = append(tabWidgets, layout.Rigid(func(gtx C) D {
						return layout.Inset{Right: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
							return entry.tabClick.Layout(gtx, func(gtx C) D {
								m := op.Record(gtx.Ops)
								d := layout.Inset{Top: unit.Dp(5), Bottom: unit.Dp(5), Left: unit.Dp(10), Right: unit.Dp(8)}.Layout(gtx, func(gtx C) D {
									dotCol := p.TextDim
									if isConn {
										dotCol = p.Green
									}
									lblCol := p.TextMuted
									if isActive {
										lblCol = p.Text
									}
									return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
										layout.Rigid(func(gtx C) D { return DrawDot(gtx, unit.Dp(7), dotCol) }),
										layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
										layout.Rigid(func(gtx C) D {
											return SingleLineSans(gtx, th, unit.Sp(11.5), font.Medium, lblCol, entry.session.Label())
										}),
										layout.Rigid(func(gtx C) D {
											if len(t.sshTabs) <= 1 {
												return D{}
											}
											return layout.Inset{Left: unit.Dp(6)}.Layout(gtx, func(gtx C) D {
												return entry.closeClick.Layout(gtx, func(gtx C) D {
													return SingleLineSans(gtx, th, unit.Sp(11.5), font.Bold, p.TextDim, "×")
												})
											})
										}),
									)
								})
								call := m.Stop()
								bg := p.SegmentBg
								border := p.Border
								if isActive {
									bg = p.SegmentActive
									border = p.Accent
								}
								FillRoundedRect(gtx, d.Size, unit.Dp(8), bg, border)
								call.Add(gtx.Ops)
								return d
							})
						})
					}))
				}
				tabWidgets = append(tabWidgets,
					layout.Rigid(func(gtx C) D {
						return CompactButton(gtx, th, &t.sshNewTabBtn, i18n.T("+ Вкладка", "+ Tab"), BtnSecondary)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(14)}.Layout), // Guaranteed minimum 14dp breathing room!
					layout.Flexed(1, func(gtx C) D { return D{} }),
					layout.Rigid(func(gtx C) D {
						bg, fg := p.SegmentBg, p.TextMuted
						if connected {
							bg, fg = p.GreenSoft, p.Green
						}
						return Badge(gtx, th, localizeRemoteStatus(status), bg, fg)
					}),
				)
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx, tabWidgets...)
			}),

			layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),

			// Row 2: Clean Action Toolbar (all uniform 26dp height, clean 8dp gaps)
			layout.Rigid(func(gtx C) D {
				agentBg, agentFg := p.SegmentBg, p.TextMuted
				if t.sshAgentSummary.TotalKeys() > 0 {
					agentBg, agentFg = p.GreenSoft, p.Green
				}
				editLbl := i18n.T("Параметры", "Config")
				if t.showEditor {
					editLbl = i18n.T("Скрыть", "Hide")
				}
				termLbl := i18n.T("PuTTY / Терм.", "PuTTY / Term")
				if platform.IsMacOS() {
					termLbl = i18n.T("Терминал", "Terminal")
				}
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						if connected {
							return CompactButton(gtx, th, &t.sshConnBtn, i18n.T("Отключить", "Disconnect"), BtnDanger)
						}
						return CompactButton(gtx, th, &t.sshConnBtn, i18n.T("Подключить SSH", "Connect SSH"), BtnPrimary)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
					layout.Rigid(func(gtx C) D { return CompactButton(gtx, th, &t.toggleEditBtn, editLbl, BtnSecondary) }),
					layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
					layout.Rigid(func(gtx C) D {
						return CompactButton(gtx, th, &t.sshPasteBtn, i18n.T("Вставить", "Paste"), BtnSecondary)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
					layout.Rigid(func(gtx C) D {
						return CompactButton(gtx, th, &t.sshCopyBtn, i18n.T("Копировать", "Copy"), BtnSecondary)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
					layout.Rigid(func(gtx C) D { return CompactButton(gtx, th, &t.sshCtrlCBtn, "Ctrl+C", BtnSecondary) }),
					layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
					layout.Rigid(func(gtx C) D {
						return CompactButton(gtx, th, &t.sshClearBtn, i18n.T("Очистить", "Clear"), BtnSecondary)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
					layout.Rigid(func(gtx C) D { return CompactButton(gtx, th, &t.sshTermBtn, termLbl, BtnSecondary) }),
					layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
					layout.Flexed(1, func(gtx C) D { return D{} }),
					layout.Rigid(func(gtx C) D { return Badge(gtx, th, formatSSHAgentSummary(t.sshAgentSummary), agentBg, agentFg) }),
					layout.Rigid(layout.Spacer{Width: unit.Dp(6)}.Layout),
					layout.Rigid(func(gtx C) D {
						return CompactButton(gtx, th, &t.sshAgentRefBtn, i18n.T("Обновить", "Refresh"), BtnGhost)
					}),
				)
			}),

			layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),

			// Row 3: Quick SSH Snippets (clean 8dp gaps)
			layout.Rigid(func(gtx C) D {
				children := []layout.FlexChild{
					layout.Rigid(func(gtx C) D {
						return SingleLineSans(gtx, th, unit.Sp(11), font.Normal, p.TextDim, i18n.T("Быстро:", "Quick:"))
					}),
				}
				for i, s := range sshQuickSnippets {
					idx := i
					cmd := s
					children = append(children,
						layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
						layout.Rigid(func(gtx C) D { return CompactButton(gtx, th, &t.sshSnipClicks[idx], cmd, BtnSecondary) }),
					)
				}
				if t.sshCopied {
					children = append(children,
						layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
						layout.Flexed(1, func(gtx C) D { return D{} }),
						layout.Rigid(func(gtx C) D {
							return SingleLineSans(gtx, th, unit.Sp(11), font.Medium, p.Green, i18n.T("Скопировано!", "Copied!"))
						}),
					)
				}
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx, children...)
			}),

			layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),

			// Row 4: Full-Height Directly Interactive VT100/ANSI SSH Terminal Canvas!
			layout.Flexed(1, func(gtx C) D {
				return curTab.termWidget.Layout(gtx, th, curTab.session, connected)
			}),
		)
	})
}

func (t *remoteTab) layoutRDP(gtx C, a *App) D {
	th := a.theme
	p := th.Palette

	t.rdpAdminBool.Update(gtx)
	t.rdpClipBool.Update(gtx)
	t.rdpDrivesBool.Update(gtx)

	if t.rdpLaunchBtn.Clicked(gtx) {
		t.launchCurrentRDP()
	}

	hasPass := strings.TrimSpace(t.passEd.Text()) != ""

	return GlassCard(gtx, p, unit.Dp(18), func(gtx C) D {
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			layout.Rigid(func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						rdpTitle := i18n.T("Параметры RDP-сессии (Windows mstsc.exe)", "RDP Session Settings (Windows mstsc.exe)")
						if platform.IsMacOS() {
							rdpTitle = i18n.T("Параметры RDP-сессии (Windows App / macOS)", "RDP Session Settings (Windows App / macOS)")
						}
						return SingleLineSans(gtx, th, unit.Sp(15), font.Bold, p.Text, rdpTitle)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
					layout.Rigid(func(gtx C) D {
						if hasPass && !platform.IsMacOS() {
							return Badge(gtx, th, i18n.T("Автологин DPAPI активен", "DPAPI Auto-login Active"), p.GreenSoft, p.Green)
						}
						if hasPass && platform.IsMacOS() {
							return Badge(gtx, th, i18n.T("Пароль в macOS Keychain", "Saved in macOS Keychain"), p.GreenSoft, p.Green)
						}
						return Badge(gtx, th, i18n.T("Запрос пароля при входе", "Prompt for password"), p.SegmentBg, p.TextMuted)
					}),
				)
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(8)}.Layout),
			layout.Rigid(func(gtx C) D {
				desc := i18n.T(
					"Сохраняйте RDP-серверы с логином, доменом, зашифрованным паролем (Windows DPAPI) и настройками экрана. Кнопка «Старт» в списке слева запускает сеанс в 1 клик.",
					"Save RDP servers with username, domain, encrypted password (Windows DPAPI), and display settings. Click Start in the left list for 1-click launch.",
				)
				if platform.IsMacOS() {
					desc = i18n.T(
						"Сохраняйте RDP-серверы с логином, доменом, зашифрованным паролем (macOS Keychain) и настройками экрана. Кнопка «Старт» открывает сеанс в Windows App.",
						"Save RDP servers with username, domain, encrypted password (macOS Keychain), and display settings. Click Start to launch in Windows App.",
					)
				}
				return Label(gtx, th, unit.Sp(12), font.Normal, p.TextMuted, desc)
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(16)}.Layout),
			layout.Rigid(func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return SingleLineSans(gtx, th, unit.Sp(12), font.Normal, p.TextMuted, i18n.T("Разрешение экрана:", "Resolution:"))
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
					layout.Rigid(func(gtx C) D {
						d, _ := SmallSegmentedControl(gtx, th, []string{"1280×720", "1600×900", "1920×1080", i18n.T("Полный экран", "Fullscreen")}, t.rdpResClicks[:], &t.rdpResIdx)
						return d
					}),
				)
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(16)}.Layout),
			layout.Rigid(func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return ToggleSwitch(gtx, th, &t.rdpClipBool, i18n.T("Общий буфер обмена", "Shared clipboard"))
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(20)}.Layout),
					layout.Rigid(func(gtx C) D {
						return ToggleSwitch(gtx, th, &t.rdpAdminBool, i18n.T("Консоль администратора (/admin)", "Admin console (/admin)"))
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(20)}.Layout),
					layout.Rigid(func(gtx C) D {
						return ToggleSwitch(gtx, th, &t.rdpDrivesBool, i18n.T("Проброс дисков", "Drive redirection"))
					}),
				)
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(20)}.Layout),
			layout.Rigid(func(gtx C) D {
				return PillButton(gtx, th, &t.rdpLaunchBtn, i18n.T("Подключиться по RDP", "Connect RDP"), BtnPrimary)
			}),
			layout.Rigid(func(gtx C) D {
				if t.rdpRes == nil {
					return D{}
				}
				col := p.Green
				var status string
				if t.rdpRes.errMsg != "" {
					col = p.Red
					status = i18n.T("Ошибка: ", "Error: ") + t.rdpRes.errMsg
				} else {
					auto := ""
					if t.rdpRes.autoLogin {
						auto = i18n.T(" (автологин DPAPI)", " (DPAPI auto-login)")
					}
					clientName := "Windows RDP"
					if platform.IsMacOS() {
						clientName = "RDP (Windows App)"
					}
					status = i18n.Tf("Запущен %s для %s:%d%s", "Launched %s for %s:%d%s", clientName, t.rdpRes.host, t.rdpRes.port, auto)
				}
				return layout.Inset{Top: unit.Dp(12)}.Layout(gtx, func(gtx C) D {
					return Label(gtx, th, unit.Sp(12), font.Medium, col, status)
				})
			}),
		)
	})
}

func (t *remoteTab) layoutVNC(gtx C, a *App) D {
	th := a.theme
	p := th.Palette
	connected, status, _, fbImg, _ := t.vnc.Snapshot()

	for {
		ev, ok := t.vncTextEd.Update(gtx)
		if !ok {
			break
		}
		if _, sub := ev.(widget.SubmitEvent); sub && connected {
			t.vnc.SendText(t.vncTextEd.Text())
			t.vnc.SendKey(0xFF0D, true)
			t.vnc.SendKey(0xFF0D, false)
			t.vncTextEd.SetText("")
		}
	}
	if t.vncConnBtn.Clicked(gtx) {
		if connected {
			t.vnc.Disconnect()
		} else {
			t.vnc.Connect(t.hostEd.Text(), t.parsedPort(5900), t.passEd.Text(), a.currentBinding())
		}
	}
	if t.vncSendTxt.Clicked(gtx) && connected {
		t.vnc.SendText(t.vncTextEd.Text())
		t.vncTextEd.SetText("")
	}
	if t.vncCADBtn.Clicked(gtx) && connected {
		t.vnc.SendKey(0xFFE3, true)
		t.vnc.SendKey(0xFFE9, true)
		t.vnc.SendKey(0xFFFF, true)
		t.vnc.SendKey(0xFFFF, false)
		t.vnc.SendKey(0xFFE9, false)
		t.vnc.SendKey(0xFFE3, false)
	}

	return GlassCard(gtx, p, unit.Dp(14), func(gtx C) D {
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			layout.Rigid(func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						if connected {
							return PillButton(gtx, th, &t.vncConnBtn, i18n.T("Отключить VNC", "Disconnect VNC"), BtnDanger)
						}
						return PillButton(gtx, th, &t.vncConnBtn, i18n.T("Подключить VNC", "Connect VNC"), BtnPrimary)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
					layout.Rigid(func(gtx C) D {
						bg, fg := p.SegmentBg, p.TextMuted
						if connected {
							bg, fg = p.GreenSoft, p.Green
						}
						return Badge(gtx, th, localizeRemoteStatus(status), bg, fg)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
					layout.Flexed(1, func(gtx C) D { return D{} }),
					layout.Rigid(func(gtx C) D {
						if !connected {
							return D{}
						}
						return CompactButton(gtx, th, &t.vncCADBtn, "Ctrl+Alt+Del", BtnSecondary)
					}),
				)
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(12)}.Layout),
			layout.Flexed(1, func(gtx C) D {
				return GlassCardColored(gtx, p.InputBg, p.Border, color.NRGBA{}, unit.Dp(10), unit.Dp(6), func(gtx C) D {
					if fbImg == nil {
						return layout.Center.Layout(gtx, func(gtx C) D {
							return Label(gtx, th, unit.Sp(12.5), font.Normal, p.TextDim,
								i18n.T(
									"Встроенный VNC-клиент (протокол RFB: None / VNC Password).\nУкажите хост, порт (5900), пароль и нажмите «Подключить VNC».",
									"Built-in VNC client (RFB protocol: None / VNC Password).\nEnter host, port (5900), password, and click Connect VNC.",
								))
						})
					}
					return t.layoutVNCCanvas(gtx, fbImg)
				})
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
			layout.Rigid(func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Flexed(1, func(gtx C) D {
						return TextInput(gtx, th, &t.vncTextEd, i18n.T("Отправить текст на удалённый экран (Enter = ввод)...", "Send text to remote screen (Enter = send)..."), false)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
					layout.Rigid(func(gtx C) D {
						return PillButton(gtx, th, &t.vncSendTxt, i18n.T("Отправить текст", "Send Text"), BtnSecondary)
					}),
				)
			}),
		)
	})
}

func (t *remoteTab) layoutVNCCanvas(gtx C, img *image.RGBA) D {
	avail := gtx.Constraints.Max
	iw, ih := img.Bounds().Dx(), img.Bounds().Dy()
	if iw <= 0 || ih <= 0 || avail.X <= 0 || avail.Y <= 0 {
		return D{Size: avail}
	}

	scaleX := float32(avail.X) / float32(iw)
	scaleY := float32(avail.Y) / float32(ih)
	scale := scaleX
	if scaleY < scale {
		scale = scaleY
	}
	drawW := int(float32(iw) * scale)
	drawH := int(float32(ih) * scale)

	area := clip.Rect{Max: image.Pt(drawW, drawH)}.Push(gtx.Ops)
	event.Op(gtx.Ops, &t.vncCanvasTag)
	for {
		ev, ok := gtx.Event(pointer.Filter{
			Target: &t.vncCanvasTag,
			Kinds:  pointer.Press | pointer.Release | pointer.Move,
		})
		if !ok {
			break
		}
		if pe, ok := ev.(pointer.Event); ok {
			rx := int(pe.Position.X / scale)
			ry := int(pe.Position.Y / scale)
			var mask uint8
			if pe.Buttons.Contain(pointer.ButtonPrimary) {
				mask |= 1
			}
			if pe.Buttons.Contain(pointer.ButtonSecondary) {
				mask |= 4
			}
			if pe.Kind == pointer.Release {
				mask = 0
			}
			t.vnc.SendPointer(rx, ry, mask)
		}
	}

	op.Affine(f32.Affine2D{}.Scale(f32.Pt(0, 0), f32.Pt(scale, scale))).Add(gtx.Ops)
	imgOp := paint.NewImageOp(img)
	imgOp.Add(gtx.Ops)
	paint.PaintOp{}.Add(gtx.Ops)
	area.Pop()

	return D{Size: image.Pt(drawW, drawH)}
}

func (t *remoteTab) layoutTelnet(gtx C, a *App) D {
	th := a.theme
	p := th.Palette
	connected, status, output := t.telnet.Snapshot()

	for {
		ev, ok := t.telCmdEd.Update(gtx)
		if !ok {
			break
		}
		if _, sub := ev.(widget.SubmitEvent); sub && connected {
			t.telnet.SendLine(t.telCmdEd.Text())
			t.telCmdEd.SetText("")
		}
	}
	if t.telConnBtn.Clicked(gtx) {
		if connected {
			t.telnet.Disconnect()
		} else {
			t.telnet.Connect(t.hostEd.Text(), t.parsedPort(23), a.currentBinding())
		}
	}
	if t.telSendBtn.Clicked(gtx) && connected {
		t.telnet.SendLine(t.telCmdEd.Text())
		t.telCmdEd.SetText("")
	}

	return GlassCard(gtx, p, unit.Dp(14), func(gtx C) D {
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			layout.Rigid(func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						if connected {
							return PillButton(gtx, th, &t.telConnBtn, i18n.T("Отключить", "Disconnect"), BtnDanger)
						}
						return PillButton(gtx, th, &t.telConnBtn, i18n.T("Подключить Telnet / TCP", "Connect Telnet / TCP"), BtnPrimary)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(12)}.Layout),
					layout.Rigid(func(gtx C) D {
						bg, fg := p.SegmentBg, p.TextMuted
						if connected {
							bg, fg = p.GreenSoft, p.Green
						}
						return Badge(gtx, th, localizeRemoteStatus(status), bg, fg)
					}),
				)
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(12)}.Layout),
			layout.Flexed(1, func(gtx C) D {
				return GlassCardColored(gtx, p.InputBg, p.Border, color.NRGBA{}, unit.Dp(10), unit.Dp(10), func(gtx C) D {
					txt := output
					if txt == "" {
						txt = i18n.T(
							"Telnet / Raw TCP консоль для диагностики сетевого оборудования, роутеров и текстовых протоколов.",
							"Telnet / Raw TCP console for troubleshooting network gear, routers, and text protocols.",
						)
					}
					lines := strings.Split(txt, "\n")
					return material.List(th.Mat, &t.telOutList).Layout(gtx, len(lines), func(gtx C, i int) D {
						return MonoLabel(gtx, th, unit.Sp(11.5), font.Normal, p.Text, lines[i])
					})
				})
			}),
			layout.Rigid(layout.Spacer{Height: unit.Dp(10)}.Layout),
			layout.Rigid(func(gtx C) D {
				return layout.Flex{Axis: layout.Horizontal, Alignment: layout.Middle}.Layout(gtx,
					layout.Flexed(1, func(gtx C) D {
						return TextInput(gtx, th, &t.telCmdEd, i18n.T("Отправить строку (Enter)...", "Send line (Enter)..."), true)
					}),
					layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
					layout.Rigid(func(gtx C) D {
						return PillButton(gtx, th, &t.telSendBtn, i18n.T("Отправить", "Send"), BtnSecondary)
					}),
				)
			}),
		)
	})
}

func localizeRemoteStatus(status string) string {
	if status == "Отключено" || status == "Disconnected" {
		return i18n.T("Отключено", "Disconnected")
	}
	return status
}

func formatSSHAgentSummary(s netcore.SSHAgentSummary) string {
	if !i18n.IsEnglish() {
		return s.SummaryText()
	}
	enKeysWord := func(n int) string {
		if n == 1 {
			return "key"
		}
		return "keys"
	}
	var parts []string
	if s.PageantRunning {
		parts = append(parts, fmt.Sprintf("Pageant: %d %s (auto)", s.PageantKeys, enKeysWord(s.PageantKeys)))
	}
	if s.OpenSSHRunning {
		parts = append(parts, fmt.Sprintf("OpenSSH: %d %s (auto)", s.OpenSSHKeys, enKeysWord(s.OpenSSHKeys)))
	}
	if len(parts) == 0 {
		return "No SSH agent"
	}
	return strings.Join(parts, " · ")
}
