package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mrgluek/passage/core/internal/about"
	"github.com/mrgluek/passage/core/internal/stale"
	"github.com/mrgluek/passage/core/internal/statustext"
	"github.com/mrgluek/passage/core/internal/sysdns"
	"github.com/mrgluek/passage/core/internal/vault"
	"github.com/mrgluek/passage/core/tunnel"
)

//go:embed licenses.txt
var licenses string

const (
	tickEvery = 5 * time.Second
	// quitRestoreLimit bounds how long quitting waits for the system proxy restore.
	quitRestoreLimit = 10 * time.Second
)

// platform is what the app needs from the desktop it runs on.
type platform interface {
	copyText(text string) error
	open(target string) error // a URL or a folder
	canOpen(scheme string) bool
	autostart() bool
	setAutostart(on bool) error
	device() map[string]any // for the report
	updateTarget() string
	applyUpdate(archive, version string) error
}

// pageClipboard marks a platform whose window can set the clipboard itself
// when the platform cannot.
type pageClipboard interface{ copiesInPage() }

// App runs the proxy from passage.ini and link.txt in dir, and
// answers the window's calls.
type App struct {
	dir   string
	vault *vault.Vault // sealed files; nil in tests that do not need it
	// storeLost: sealed files could not be opened, the link must be imported again.
	storeLost bool
	// storeBusy: the key store did not answer (locked Keychain); files untouched.
	storeBusy bool
	// started is set once newApp has finished: a link.txt that arrives later
	// is deleted after it is sealed, the one found at start is kept as .migrated.
	started    bool
	secretPass string // the password as last sealed
	version    string
	iroh       string
	t          tr
	lang       string
	// systemLang is the language the system asked for; lang may differ by choice.
	systemLang string
	os         platform
	changed    func() // the tray redraws

	channels               channelDisplay
	mu                     sync.Mutex
	whatsappStarted        time.Time
	whatsappError          string
	whatsappPortsTried     bool
	settings               Settings
	tun                    *tunnel.Tunnel
	lastErr                string
	lastTest               tunnel.Diagnosis    // the last network test, for the details
	extRun                 *tunnel.ExtendedRun // the extended test in progress
	browserPort            *tunnel.BrowserPort
	linkStamp              fileStamp
	linkCfg                tunnel.Config
	linkErr                string // in English, for the report
	linkCause              error  // the same, to show in the window's language
	results                []tunnel.ImportResult
	network                networkChange
	checking               time.Time
	log                    *appLog
	updater                desktopUpdate
	updateTransport        updateTransport
	runningSince           time.Time
	subscriptionEpoch      uint64
	subscriptionRefreshing bool
	subscriptionResults    map[string]string
	subscriptionNotice     string
	subscriptionFetcher    subscriptionFetcher
	sysProxy               systemProxy // nil: no system switch on this platform
	sysNotice, sysError    string
	sysMu                  sync.Mutex    // held while the system proxy settings change
	sysGen                 atomic.Uint64 // counts those changes
	pacMu                  sync.Mutex    // one check of our address at a time
	pacLost                bool          // another program replaced or removed our address
	pacError               string        // why the notice's restore failed
	portFree               func(int) bool
	wslFn                  func() bool // WSL detector; read once
	wslOnce                sync.Once
	wslSeen                bool
	stall                  *stallGuard
	clock                  func() time.Time // a test's clock for the reminders
	routeWatch             stale.Routes
	lastTick               time.Time
	updateFailed           bool // an update check since the start failed
	downloadAfterCheck     bool
	traffic                trafficWindow
	testing                int       // network tests and reports running
	autoChecked            bool      // checked in this run
	autoBusy               bool      // a silent install is being decided
	autoAfter              time.Time // no silent install before this
	downloads              func() string
	reveal                 func(name string, args ...string) error
}

func newApp(dir, version, iroh, lang string, os platform) *App {
	a := &App{dir: dir, version: version, iroh: iroh, lang: lang, systemLang: lang, t: table(lang), os: os, changed: func() {},
		sysProxy: newSystemProxy(), portFree: localPortBindable, wslFn: wslInstalled,
		downloads: downloadsDir, reveal: runReveal}
	vlt, keyNote := newVault(dir)
	a.vault = vlt
	a.log = openLog(a.path(logName), version)
	if keyNote != "" {
		a.log.add("%s", keyNote)
	}
	a.stall = &stallGuard{limit: stallLimit, path: a.path(stallName), note: a.log.add}
	a.event("app start")
	go tunnel.ReadHelper(iroh) // asks the helper for its version once
	s, existed, err := loadSettings(a.path(iniName))
	a.settings = s
	if s.Lang != "" {
		a.lang, a.t = s.Lang, table(s.Lang)
	}
	if err != nil {
		a.event("settings: %v", err)
	}
	if !existed {
		a.saveSettings()
	}
	a.openStore(s.legacyPass)
	if strings.Count(a.settings.RoutesNotice, ",") == 1 {
		// an old notice without a time can never expire
		a.settings.RoutesNotice = ""
		a.saveSettings()
	}
	a.loadLink()
	a.staleRestartLocked(a.now())
	if a.settings.Watch.Start(version, a.now()) {
		a.saveSettings()
	}
	a.started = true
	return a
}

// downloadURLs are the pages where the apps in the setup tabs can be got.
var downloadURLs = []string{"https://download.delta.chat", "https://velta.cc/#download"}

func (a *App) localization() (string, tr) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.lang, a.t
}

// setLanguage switches the window's language: "en", "ru", or "" for the system's.
func (a *App) setLanguage(lang string) error {
	if lang != "" && lang != "en" && lang != "ru" {
		return errors.New("unknown language")
	}
	a.mu.Lock()
	a.settings.Lang = lang
	if lang == "" {
		lang = a.systemLang
	}
	a.lang, a.t = lang, table(lang)
	a.saveSettings()
	a.mu.Unlock()
	a.changed()
	return nil
}

func (a *App) path(name string) string { return filepath.Join(a.dir, name) }

// event adds a line to passage.log, shown under the router's events.
func (a *App) event(format string, args ...any) { a.log.add(format, args...) }

func (a *App) saveSettings() {
	if err := a.writeSecrets(); err != nil && !errors.Is(err, vault.ErrKeyUnavailable) {
		a.event("proxy password not saved: %v", err)
	}
	// A password that could not be sealed stays in passage.ini rather than be lost.
	a.settings.plainPass = a.settings.legacyPass && a.vault != nil && !a.vault.Exists(secretsName)
	if err := a.settings.save(a.path(iniName)); err != nil {
		a.event("settings not saved: %v", err)
	}
}

// loadLink reads the sealed link text; a bad line leaves the proxy without
// a tunnel until it is fixed. A link.txt (written by an older version or put
// there by hand) is read first, and once it imports it is sealed and taken
// out of the folder. A bad link.txt stays where it is, to be fixed.
func (a *App) loadLink() {
	a.subscriptionEpoch++
	a.linkStamp = stampOf(linkFile(a.dir))
	a.linkCfg, a.results, a.linkErr, a.linkCause = tunnel.Config{}, nil, "", nil
	text, fromFile := a.readLinkTxt()
	if !fromFile {
		text = a.linkText()
	}
	var err error
	a.linkCfg, a.results, err = importLinks(text)
	if err == nil && fromFile {
		if e := a.consumeLinkTxt(text); e != nil {
			a.event("link.txt not moved into the private store: %v", e)
		} else {
			a.linkStamp = stampOf(linkFile(a.dir))
			a.event("link.txt moved into the private store")
			if a.hasLink() {
				a.clearStoreLost()
			}
		}
	}
	if err == nil {
		if e := a.restoreSubscriptions(); e != nil {
			a.event("subscription state not loaded")
		}
	}
	a.linkCfg.RouteEdits = tunnel.MinimalEdits(a.linkCfg.Routes, a.settings.Edits)
	if err != nil {
		a.linkErr, a.linkCause = err.Error(), err
		a.event("link file: %v", err)
	}
}

func (a *App) hasLink() bool {
	return len(a.linkCfg.Routes) > 0 || a.linkCfg.Zone != "" || len(a.linkCfg.Subscriptions) > 0
}

// routes is the installed routes that can be chosen.
func (a *App) routes() []routeChoice { return installedRoutes(a.linkCfg) }

// available reports whether mode can be chosen now.
func (a *App) available(mode string) bool {
	switch mode {
	case tunnel.ModeAuto, tunnel.ModeOff:
		return true
	case "my":
		return a.settings.My != ""
	}
	return slices.ContainsFunc(a.routes(), func(r routeChoice) bool { return r.Mode == mode })
}

// mode is the saved choice, Auto when the route is gone. An older choice of
// a route type reads as the first route of that type.
func (a *App) mode() string {
	m := a.settings.Mode
	if a.available(m) {
		return m
	}
	routes := a.routes()
	if m == tunnel.ModeAlways {
		if a.settings.My != "" && (len(routes) == 0 || myPriority <= routes[0].Priority) {
			return "my"
		}
		if len(routes) > 0 {
			return routes[0].Mode
		}
	}
	if i := slices.IndexFunc(routes, func(r routeChoice) bool { return r.Type == m }); i >= 0 {
		return routes[i].Mode
	}
	return tunnel.ModeAuto
}

// routerConfigLocked builds the router's configuration from the link and the settings.
func (a *App) routerConfigLocked() (tunnel.Config, networkState) {
	cfg := a.linkCfg
	s := a.settings
	cfg.Listen = s.listen()
	if s.WhatsApp {
		a.ensureWhatsAppPortsLocked()
		s = a.settings
	}
	cfg.Forwards = whatsappForwards(s)
	// linkCfg may carry the running router's credentials after a refresh.
	cfg.User, cfg.Pass = "", ""
	if s.Auth {
		cfg.User, cfg.Pass = s.User, s.Pass
	}
	cfg.Mode = a.mode()
	cfg.My = s.My
	cfg.SmartOff = s.SmartOff
	cfg.OwnSites = s.OwnSites
	a.browserConfigLocked(&cfg)
	state, _ := readNetwork()
	cfg.SystemResolvers = state.dns
	cfg.IrohBinary = a.iroh
	data := a.path(dataName)
	cfg.PrivateDir = filepath.Join(data, "iroh")
	cfg.StateFile = filepath.Join(data, "router-state.json")
	os.MkdirAll(data, 0700)
	return cfg, state
}

// startLocked (re)starts the router with the current network's resolvers.
func (a *App) startLocked(why string) {
	defer a.stall.watch("router start")()
	if a.tun != nil {
		a.tun.Close()
		a.log.copyStalls(a.tun.Status(500).Events)
		a.tun = nil
	}
	cfg, state := a.routerConfigLocked()
	a.network = newNetworkChange(state)
	a.event("router start: %s mode=%s", why, cfg.Mode)
	cfg, err := cfg.Normalize()
	if err == nil {
		a.tun, err = tunnel.Start(cfg)
	}
	if err != nil {
		a.lastErr = fmt.Sprintf("%s failed: %v", why, err)
		a.event("%s", a.lastErr)
		a.closeBrowserPortLocked() // no router to answer: browsers go direct
		return
	}
	a.lastErr = ""
	a.whatsappStarted = time.Now()
}

// networkChangedLocked acts on a settled network change: it logs the names
// of the parts that changed, then restarts the router or only nudges it.
// It reports whether it handled a change.
func (a *App) networkChangedLocked(now time.Time) bool {
	action := a.networkChanged(now)
	if a.network.returned {
		a.network.returned = false
		a.staleRestartLocked(a.now())
	}
	if action == netNone {
		return false
	}
	a.event("%s", networkChangeLine(action, a.network.parts))
	if action == netSoft {
		a.tun.NetworkChanged()
		return true
	}
	go func() {
		a.extendSystemPAC("network change")
		a.checkSystemPAC()
	}()
	a.startLocked("restart on network change")
	return true
}

// tick restarts a dead router, follows network and link file changes.
func (a *App) tick() {
	defer a.stall.watch("tick")()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.wokeLocked(a.now())
	if a.tun != nil {
		a.log.copyStalls(a.tun.Status(500).Events)
	}
	reload := stampOf(linkFile(a.dir)) != a.linkStamp
	if reload {
		a.loadLink()
		a.event("link file changed")
	}
	if !a.settings.Running {
		return
	}
	switch {
	case a.tun == nil:
		a.startLocked("retry")
	case reload:
		a.startLocked("restart on link change")
	case a.networkChangedLocked(time.Now()):
	default:
		if a.subscriptionRefreshing {
			return
		}
		select {
		case update := <-a.tun.SubscriptionUpdates():
			if err := a.applySubscriptionRefreshLocked(update.Config, update.Changed); err != nil {
				a.event("subscription state not saved")
				a.subscriptionNotice = err.Error()
				return
			}

		default:
			return
		}
	}
}

func (a *App) run(ctx context.Context) {
	a.sweepSystemPAC() // before anything is written again
	a.recoverSystemPAC()
	a.mu.Lock()
	if a.settings.Running {
		a.runningSince = time.Now()
		a.startLocked("app start")
	}
	a.mu.Unlock()
	a.applySystemPACAtStart() // the browser port is listening now
	a.changed()
	tk := time.NewTicker(tickEvery)
	defer tk.Stop()
	pac := time.NewTicker(pacCheckEvery)
	defer pac.Stop()
	for {
		select {
		case <-ctx.Done():
			a.cancelUpdate()
			a.event("app quit")
			a.restoreOnQuit(quitRestoreLimit)
			a.mu.Lock()
			if a.tun != nil {
				a.tun.Close()
				a.log.copyStalls(a.tun.Status(500).Events)
				a.tun = nil
			}
			a.closeBrowserPortLocked()
			a.mu.Unlock()
			return
		case <-tk.C:
			a.tick()
			a.updateTick(time.Now())
			go a.changed()
		case <-pac.C:
			go a.checkSystemPAC()
		}
	}
}

func (a *App) setRunning(on bool) {
	a.mu.Lock()
	if on && !a.settings.Running {
		a.runningSince = time.Now()
		a.staleRestartLocked(a.now())
	}
	if !on {
		a.runningSince = time.Time{}
		a.channels = channelDisplay{}
	}
	a.settings.Running = on
	a.saveSettings()
	if on {
		a.startLocked("user start")
	} else {
		a.event("user stop")
		if a.tun != nil {
			a.tun.Close()
			a.log.copyStalls(a.tun.Status(500).Events)
			a.tun = nil
		}
		a.closeBrowserPortLocked() // stopped: browsers go direct at once
		a.lastErr = ""
	}
	a.mu.Unlock()
	a.changed()
}

func (a *App) restartIfRunningLocked(why string) {
	if a.settings.Running {
		a.startLocked(why)
	}
}

func (a *App) setMode(mode string) error {
	a.mu.Lock()
	defer a.changedAfter()
	defer a.mu.Unlock()
	if !a.available(mode) {
		return fmt.Errorf("unknown route %q", mode)
	}
	a.settings.Mode = mode
	a.saveSettings()
	if a.tun != nil {
		return a.tun.SetMode(mode)
	}
	return nil
}

func (a *App) changedAfter() { go a.changed() }

// trayState is what the tray shows.
type trayState struct {
	Lang    string
	Text    tr
	Running bool
	Tooltip string
	Mode    string
	Routes  []routeChoice
	My      bool
	Update  string
}

func (a *App) trayState() trayState {
	a.mu.Lock()
	defer a.mu.Unlock()
	st := trayState{Lang: a.lang, Text: a.t, Running: a.settings.Running, Mode: a.mode(), Routes: a.routes(), My: a.settings.My != ""}
	st.Tooltip = captionTitle(a.t, a.trayTitleKey())
	if a.tun != nil {
		s := a.tun.Status(0)
		if detail := limitedLine(a.t, showLimited(s.NetworkLimited, a.settings.Running, a.lastErr, a.hasLink()), statusDetail(a.t, s.Health, a.channels.sample(a.t, s, time.Now()))); detail != "" {
			st.Tooltip += "\n" + detail
		}
	}
	st.Tooltip = fitTooltip(st.Tooltip, maxTooltip)
	if a.updater.offer != nil && a.updater.offer.Version != a.settings.DismissedUpdate {
		st.Update = a.updater.offer.Version
	}
	return st
}

// showLimited gates the limited-network prefix like the window does: only
// while the proxy runs with a link and no error.
func showLimited(limited, running bool, err string, hasLink bool) bool {
	return limited && running && err == "" && hasLink
}

// maxTooltip is the Windows tray tooltip limit, in characters.
const maxTooltip = 127

// fitTooltip shortens s to max runes at a word boundary, never inside the
// first line (the title), and marks the cut with an ellipsis.
func fitTooltip(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	title := len([]rune(strings.SplitN(s, "\n", 2)[0]))
	cut := max - 1 // room for the ellipsis
	for cut > title && !strings.ContainsRune(" ,;\n", r[cut]) {
		cut--
	}
	if cut <= title {
		return string(r[:min(title, max)])
	}
	return strings.TrimRight(string(r[:cut]), " ,;\n·") + "…"
}

func (a *App) trayTitleKey() string {
	switch {
	case a.lastErr != "":
		return "h_title_error"
	case !a.hasLink():
		return "h_title_nolink"
	case !a.settings.Running:
		return "h_title_off"
	case a.tun == nil:
		return "h_title_connecting"
	}
	return statustext.HealthTitleKey(a.tun.Status(0).Health)
}

func captionTitle(t tr, key string) string {
	title := strings.ToLower(t.F(key))
	switch key {
	case "h_title_working", "h_title_server_down", "h_title_checking":
		title = t.F(strings.Replace(key, "h_title_", "h_caption_", 1))
	}
	return "Passage: " + title
}

// view is the home screen's state.
type view struct {
	SubscriptionsEmpty string `json:"subscriptions_empty"`
	// SubscriptionHint shows on the home screen until a subscription exists.
	SubscriptionHint string            `json:"subscription_hint"`
	Subscriptions    []subscriptionRow `json:"subscriptions"`
	// Extended: a subscription gives test sources, so the window shows the
	// extended diagnostics switch, with what the test costs and what to ask
	// before it.
	Extended           bool             `json:"extended"`
	ExtendedInfo       string           `json:"extended_info"`
	ExtendedConfirm    string           `json:"extended_confirm"`
	SubscriptionNotice string           `json:"subscription_notice"`
	StaleRoutes        *staleRoutesView `json:"stale_routes"`
	StaleUpdate        *staleUpdateView `json:"stale_update"`
	PACNotice          *pacNoticeView   `json:"pac_notice"`
	Update             updateView       `json:"update"`
	AutostartOffer     bool             `json:"autostart_offer"`
	Running            bool             `json:"running"`
	Title              string           `json:"title"`
	Caption            string           `json:"caption"`
	Channels           string           `json:"channels"`
	Limited            bool             `json:"limited"`
	Head               string           `json:"head"`
	Line               string           `json:"line"`
	Full               string           `json:"full"`
	// LocalTest is the last network test with site names: shown in the
	// window, never copied or sent (Full is what "copy" takes).
	LocalTest string `json:"local_test,omitempty"`
	// LocalOther lists the "other" addresses in full, on this screen only.
	LocalOther string        `json:"local_other,omitempty"`
	StartHint  string        `json:"start_hint"`
	HasLink    bool          `json:"has_link"`
	Mode       string        `json:"mode"`
	Routes     []routeChoice `json:"routes"`
	My         bool          `json:"my"`
	Auth       bool          `json:"auth"`
	Host       string        `json:"host"`
	Port       int           `json:"port"`
	User       string        `json:"user"`
	Pass       string        `json:"pass"`
	ProxyLink  string        `json:"proxy_link"` // socks5://
	TgLink     string        `json:"tg_link"`    // tg://socks
	VeltaLink  string        `json:"velta_link"` // velta://proxy/2
	// Traffic grows while the proxy carries bytes; the window pulses on it.
	Traffic int64 `json:"traffic"`
	// AppSeen is true once a chat app has used the proxy.
	AppSeen bool   `json:"app_seen"`
	Lang    string `json:"lang"`
	// Error is why the proxy could not start, if it could not.
	Error string `json:"error"`
	// OwnSites are the user's own sites, for this window only; OwnSitesCount
	// says how much of the list is used.
	OwnSites      []ownSiteView `json:"own_sites"`
	OwnSitesCount string        `json:"own_sites_count"`
	// Health is the router's plain verdict, empty while the proxy is stopped.
	Health tunnel.Health `json:"health"`

	WhatsApp          bool                   `json:"whatsapp"`
	WhatsAppChatPort  int                    `json:"whatsapp_chat_port"`
	WhatsAppMediaPort int                    `json:"whatsapp_media_port"`
	WhatsAppError     string                 `json:"whatsapp_error"`
	Forwards          []tunnel.ForwardStatus `json:"forwards"`
	WhatsAppStatus    whatsappStatus         `json:"whatsapp_status"`
	Browser           browserView            `json:"browser"`
	Tabs              []string               `json:"tabs"`
	// ConnectDone: the home screen's connect step is done (app or browser).
	ConnectDone bool `json:"connect_done"`
}

// startHint asks to start the proxy when routes exist but it is not running.
func startHint(t tr, running bool, routes int) string {
	if !running && routes > 0 {
		return t.F("start_hint")
	}
	return ""
}

// view reads the platform's start-at-sign-in state outside a.mu: on macOS it
// runs on the main thread, which may be waiting for a.mu itself.
func (a *App) view() view {
	v, offer := a.viewLocked()
	v.AutostartOffer = offer && !a.os.autostart()
	return v
}

func (a *App) viewLocked() (view, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.settings
	v := view{Running: s.Running, HasLink: a.hasLink(), Mode: a.mode(), Routes: a.routes(),
		My: s.My != "", Auth: s.Auth, Host: host, Port: s.Port, ProxyLink: s.socksURL(), TgLink: s.proxyLink("tg://socks"), VeltaLink: s.veltaLink(),
		AppSeen: s.AppSeen, Lang: s.Lang, Error: a.lastErr}
	if v.Error == "" {
		// The home screen is the first thing seen: say why the link is gone,
		// or why nothing can be saved (a link.txt may be loaded meanwhile).
		switch {
		case a.storeBusy:
			v.Error = a.t.F("store_busy")
		case a.storeLost && !v.HasLink:
			v.Error = a.t.F("store_lost")
		}
	}
	v.WhatsApp, v.WhatsAppChatPort, v.WhatsAppMediaPort = s.WhatsApp, s.WhatsAppChatPort, s.WhatsAppMediaPort
	v.WhatsAppError = a.whatsappError
	if s.Auth {
		v.User, v.Pass = s.User, s.Pass
	}
	switch {
	case s.Running && time.Now().Before(a.checking):
		v.Head = a.t.F("checking")
	case s.Running:
		v.Head = a.t.F("proxy_running")
	default:
		v.Head = a.t.F("proxy_stopped")
	}
	v.PACNotice = a.pacNoticeLocked()
	v.Title = a.t.F(a.trayTitleKey())
	v.Caption = captionTitle(a.t, a.trayTitleKey())
	v.StartHint = startHint(a.t, v.Running, len(v.Routes))
	var full string
	var ownStatus []tunnel.OwnSiteStatus
	running := a.tun != nil
	if a.tun != nil {
		st := a.tun.Status(500)
		ownStatus = st.OwnSites
		a.log.copyStalls(st.Events)
		if len(st.Events) > 30 {
			st.Events = st.Events[len(st.Events)-30:]
		}
		v.Line = statustext.OneLine(a.t, st)
		v.Channels = channelLines(st.Health, a.channels.sample(a.t, st, time.Now()), v.HasLink, v.Error)
		v.Limited = st.NetworkLimited
		v.Health = st.Health
		v.Forwards = st.Forwards
		v.WhatsAppStatus = formatWhatsAppStatus(a.t, st.Forwards)
		v.WhatsAppStatus.Hint = s.WhatsApp && !v.WhatsAppStatus.Connected && time.Since(a.whatsappStarted) >= 30*time.Second
		full = fullStatus(a.t, st)
		if st.Helper != nil {
			full = strings.Join(about.StatusLines(a.lang, about.Info{Soar: st.Soar, Helper: *st.Helper}), "\n") + "\n" + full
		}
		v.LocalOther = otherLocal(a.t, a.tun.OtherAddresses())
		for _, r := range st.Stats {
			v.Traffic += r.Up + r.Down
		}
		if appUsed(st) && !a.settings.AppSeen {
			a.settings.AppSeen, v.AppSeen = true, true
			a.saveSettings()
		}
	} else {
		full = a.t.F("proxy_not_running") + "\n"
	}
	if a.lastErr != "" {
		full = "⚠ " + a.lastErr + "\n\n" + full
	}
	if a.linkErr != "" {
		full = "⚠ " + a.t.F("link_error", linkMessage(a.t, a.linkCause)) + "\n\n" + full
	}
	if !a.lastTest.Time.IsZero() {
		v.LocalTest = a.t.F("test_last") + "\n" + diagnosisLocal(a.t, a.lastTest)
	}
	if events := a.log.text(32); events != "" {
		full += "\n" + a.t.F("app_events") + "\n" + events
	}
	v.OwnSites = a.ownSiteViewsLocked(running, ownStatus)
	v.OwnSitesCount = a.t.F("own_sites_count", len(v.OwnSites), tunnel.MaxOwnSites)
	v.Subscriptions = a.subscriptionRowsLocked()
	if plan := a.ladderPlanLocked(); len(plan.Sources) > 0 {
		v.Extended = true
		v.ExtendedInfo = statustext.LadderInfo(a.t, plan)
		v.ExtendedConfirm = statustext.LadderConfirm(a.t, plan, false)
	}
	if len(v.Subscriptions) == 0 {
		v.SubscriptionsEmpty = a.t.F("subscriptions_empty")
		v.SubscriptionHint = a.t.F("sub_none_hint")
	}
	v.SubscriptionNotice = noticeText(a.t, a.settings.RoutesNotice, time.Now())
	if a.subscriptionNotice != "" {
		v.SubscriptionNotice = a.subscriptionNotice
	}
	if note := a.updateNoteLocked(); note != "" {
		v.SubscriptionNotice = strings.TrimSuffix(note+"\n"+v.SubscriptionNotice, "\n")
	}
	v.Browser = a.browserViewLocked()
	v.Tabs = homeTabs(v.Browser.Sites > 0)
	v.ConnectDone = connectDone(v.AppSeen, v.Browser.Sites > 0, v.Browser.On, v.Browser.Confirmed)
	v.Update = a.updateViewLocked()
	a.wokeLocked(a.now()) // the window may ask before the next tick
	v.StaleRoutes = a.staleRoutesLocked(a.now())
	v.StaleUpdate = a.staleUpdateLocked(a.now(), v.Update.HomeVisible)
	v.Full = full
	return v, s.Running && !s.AutostartDismissed
}

// linkView is the settings screen's link part. The text is sent only when
// asked, so the key isn't on screen by default.
type linkView struct {
	RoutesEmpty string `json:"routes_empty"`
	Has         bool   `json:"has"`
	Info        string `json:"info"`
	Error       string `json:"error"`
	Text        string `json:"text,omitempty"`
	// Routes are the link's routes with the local edits, for the editor.
	Routes []savedRoute `json:"routes"`
}

// savedRoute is one installed route as the editor shows it.
type savedRoute struct {
	Subscription string `json:"subscription,omitempty"`
	ID           string `json:"id"`
	Type         string `json:"type"`
	Priority     int    `json:"priority"`
	On           bool   `json:"on"`
}

func (a *App) linkView(withText bool) linkView {
	a.mu.Lock()
	defer a.mu.Unlock()
	v := linkView{Has: a.hasLink()}
	v.Routes = savedRoutes(a.linkCfg)
	if len(v.Routes) == 0 {
		v.RoutesEmpty = a.t.F("saved_routes_empty")
	}
	switch {
	case a.linkErr != "":
		v.Error = a.t.F("link_invalid", linkMessage(a.t, a.linkCause))
	case v.Has:
		v.Info = describeLink(a.t, a.linkCfg)
	default:
		v.Info = a.t.F("link_empty")
	}
	if a.storeLost && a.linkErr == "" && !v.Has {
		v.Error = a.t.F("store_lost")
	}
	if a.storeBusy && a.linkErr == "" {
		v.Error = a.t.F("store_busy")
	}
	if withText || a.linkErr != "" {
		v.Text = a.linkText()
	}
	return v
}

// combineLink is link.txt after adding the pasted links: a link in
// merge mode is appended, one in replace mode starts the file over. An
// unreadable file counts as empty, so pasting a link repairs it.
func (a *App) combineLink(incoming string) (text string, replaced bool, err error) {
	var lines []string
	if b := a.linkText(); b != "" {
		if _, _, perr := importLinks(b); perr == nil {
			for _, l := range strings.Split(b, "\n") {
				if l = strings.TrimSpace(strings.TrimPrefix(l, "\ufeff")); l != "" {
					lines = append(lines, l)
				}
			}
		} else {
			replaced = true
		}
	}
	for _, line := range strings.Split(incoming, "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		r, ierr := tunnel.ImportLink(tunnel.Config{}, line, true)
		if ierr != nil {
			return "", false, ierr
		}
		if r.Mode == "replace" {
			lines, replaced = nil, true
		}
		if !slices.Contains(lines, line) {
			lines = append(lines, line)
		}
	}
	text = strings.Join(lines, "\n")
	if _, _, err = importLinks(text); err != nil {
		return "", false, err
	}
	return text, replaced, nil
}

// importPreview says what adding the pasted links would do, for the
// confirmation.
func (a *App) importPreview(text string) (string, error) {
	if strings.TrimSpace(text) == "" {
		return a.t.F("import_clear"), nil
	}
	combined, replaced, err := a.combineLink(text)
	if err != nil {
		return "", err
	}
	_, results, _ := importLinks(combined)
	trusted := true
	var ids []string
	collision := false
	for _, r := range results {
		trusted = trusted && r.Signature == "trusted_author"
		ids = append(ids, r.IDs...)
		collision = collision || r.Collision
	}
	parts := []string{a.t.F("import_untrusted"), a.t.F("import_merge")}
	if replaced {
		parts[1] = a.t.F("import_replace")
	}
	if trusted {
		parts[0] = a.t.F("import_trusted")
	}
	if collision {
		parts[1] += "\n" + a.t.F("import_collision")
	}
	parts[1] += "\n" + strings.Join(ids, ", ")
	parts = append(parts, a.t.F("import_personal"))
	return strings.Join(parts, "\n\n"), nil
}

// saveLink adds the pasted links to link.txt; empty text removes the file.
func (a *App) saveLink(text string) error {
	incoming := text
	// One lock for the whole call: combineLink reads the sealed link and may
	// set aside unreadable files, which touches the app's state.
	a.mu.Lock()
	defer a.changedAfter()
	defer a.mu.Unlock()
	if err := a.checkRouteLinks(text); err != nil {
		return err
	}
	replaced := strings.TrimSpace(text) == ""
	if !replaced {
		combined, r, err := a.combineLink(text)
		if err != nil {
			return err
		}
		text, replaced = combined, r
	}
	text = strings.TrimSpace(text)
	pending := a.linkCfg
	for _, line := range strings.Split(incoming, "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		r, err := tunnel.ImportLink(pending, line, true)
		if err != nil {
			return err
		}
		pending = r.Config
	}
	if strings.TrimSpace(incoming) == "" {
		pending = tunnel.Config{}
	}
	persistSubscriptions := len(a.linkCfg.Subscriptions) > 0 || a.vault.Exists(subStateName)
	path := a.path(linkName)
	if text == "" {
		text = ""
	} else {
		text += "\n"
	}
	if err := a.writeLinkText(text); err != nil {
		return errors.New(a.t.F("sub_save_failed"))
	}
	// Sealed now: a link.txt or link.txt.txt must not shadow it.
	for _, p := range []string{path, path + ".txt"} {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if persistSubscriptions {
		if err := tunnel.SaveSubscriptionStateTo(a.stateFile(), pending); err != nil {
			return errors.New(a.t.F("sub_save_failed"))
		}
	}
	a.clearStoreLost()
	if replaced && a.settings.Edits != nil {
		a.settings.Edits = nil
		a.saveSettings()
	}
	a.loadLink()
	a.event("link saved")
	a.restartIfRunningLocked("settings changed")
	return nil
}

// saveRouteEdits stores the editor's routes: only what differs from the
// link is kept.
func (a *App) saveRouteEdits(routes []savedRoute) error {
	a.mu.Lock()
	defer a.changedAfter()
	defer a.mu.Unlock()
	edits := map[string]tunnel.RouteEdit{}
	for _, r := range routes {
		if r.Priority < 0 || r.Priority > 65535 {
			return errors.New("priority must be 0-65535")
		}
		p := uint16(r.Priority)
		edits[r.ID] = tunnel.RouteEdit{Priority: &p, Off: !r.On}
	}
	edits = tunnel.MinimalEdits(a.linkCfg.Routes, edits)
	if maps.EqualFunc(edits, a.linkCfg.RouteEdits, routeEditEqual) {
		return nil
	}
	a.settings.Edits = edits
	a.saveSettings()
	a.linkCfg.RouteEdits = edits
	a.subscriptionEpoch++
	if a.settings.Mode != tunnel.ModeAuto && !a.available(a.settings.Mode) {
		a.settings.Mode = tunnel.ModeAuto
		a.saveSettings()
	}
	a.event("routes edited")
	a.restartIfRunningLocked("settings changed")
	return nil
}

func routeEditEqual(a, b tunnel.RouteEdit) bool {
	return a.Off == b.Off && (a.Priority == nil) == (b.Priority == nil) && (a.Priority == nil || *a.Priority == *b.Priority)
}

// saveMy stores My route in its short form; empty removes it.
func (a *App) saveMy(text string) (string, error) {
	value := ""
	if text = strings.TrimSpace(text); text != "" {
		cfg, err := tunnel.Config{My: text}.Normalize()
		if err != nil {
			return "", errors.New(a.t.F("my_route_invalid"))
		}
		value = cfg.My
	}
	a.mu.Lock()
	defer a.changedAfter()
	defer a.mu.Unlock()
	if value == a.settings.My {
		return value, nil
	}
	a.settings.My = value
	a.saveSettings()
	a.restartIfRunningLocked("settings changed")
	return value, nil
}

func (a *App) setAuth(on bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.settings.Auth = on
	a.saveSettings()
	a.restartIfRunningLocked("settings changed")
}

func (a *App) setSmart(on bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.settings.SmartOff = !on
	a.saveSettings()
	a.restartIfRunningLocked("settings changed")
}

// resetStrategies forgets what the router learned about strategies on the
// current network. It needs the running router, which knows the network.
func (a *App) resetStrategies() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.tun == nil {
		return errors.New(a.t.F("reset_strategies_stopped"))
	}
	a.tun.ResetStrategies()
	return nil
}

func (a *App) newAccess() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.settings.newAccess()
	a.saveSettings()
	a.restartIfRunningLocked("settings changed")
}

func (a *App) recheck() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.tun != nil {
		a.tun.Recheck()
		a.checking = time.Now().Add(3 * time.Second)
	}
}

// aboutRows is the About block in the window's language.
func (a *App) aboutRows() []about.Row {
	a.mu.Lock()
	lang, version, iroh := a.lang, a.version, a.iroh
	a.mu.Unlock()
	return about.Rows(lang, about.FromHelper(version, 0, iroh))
}

// report is the status for a bug report, with a network test when the
// proxy runs. It leaves out the tunnel zone, like everything the link carries.
func (a *App) report() string {
	text, _ := a.reportWith(nil)
	return text
}

// reportWith is report with run, when set, as its network test. extended is
// what that test found, in the window's language.
func (a *App) reportWith(run *tunnel.ExtendedRun) (report string, extended []string) {
	a.mu.Lock()
	a.testing++
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		a.testing--
		a.mu.Unlock()
	}()
	a.mu.Lock()
	t := a.tun
	text := a.t
	irohPath := a.iroh
	a.mu.Unlock()
	var test []string
	if t == nil && run != nil {
		extended = []string{text.F("ext_proxy_off")}
	}
	if t != nil {
		var d tunnel.Diagnosis
		if run != nil {
			d = run.Run(t)
			extended = statustext.LadderLines(text, d)
		} else {
			// Listed sites are checked way by way: about (2 + strategies) * 6 s.
			ctx, cancel := context.WithTimeout(context.Background(), tunnel.DiagnoseTimeout)
			d = t.Diagnose(ctx)
			cancel()
		}
		a.mu.Lock()
		a.event("network test: %s", diagnosisSummary(d))
		a.mu.Unlock()
		test = strings.Split(strings.TrimRight(diagnosis(text, d), "\n"), "\n")
		if lines := otherNetworkLines(text, t.Status(0).OtherNetworks); len(lines) > 0 {
			test = append(append(test, ""), lines...)
		}
		a.mu.Lock()
		a.lastTest = d // shown by name in the details, never in the report
		a.mu.Unlock()
	}
	helper := tunnel.ReadHelper(irohPath) // runs a program: not under a.mu
	a.mu.Lock()
	defer a.mu.Unlock()
	r := map[string]any{"running": a.tun != nil}
	if a.tun != nil {
		var st map[string]any
		status := a.tun.Status(500)
		a.log.copyStalls(status.Events)
		if len(status.Events) > 100 {
			status.Events = status.Events[len(status.Events)-100:]
		}
		b, _ := json.Marshal(status)
		json.Unmarshal(b, &st)
		delete(st, "zone")
		for k, v := range st {
			r[k] = v
		}
	}
	r["app"] = map[string]any{
		"version":        a.version,
		"soar":           tunnel.SoarVersion(),
		"helper":         about.Label(helper),
		"helper_warning": about.Warning("en", helper),
		"platform":       runtime.GOOS + "/" + runtime.GOARCH,
		"listen":         a.settings.listen(),
		"auth":           a.settings.Auth,
		"mode_setting":   a.settings.Mode,
		"last_error":     redact(a.lastErr),
		"link_error":     redact(a.linkErr),
	}
	r["device"] = a.os.device()
	r["stale"] = a.staleReportLocked(a.now())
	history := a.log.last(logKeep)
	for i, line := range history {
		history[i] = redact(line)
	}
	r["diagnostics"] = map[string]any{"events": history}
	r["device_network"] = map[string]any{"dns": sysdns.Resolvers()}
	if test != nil {
		r["network_test"] = test
	}
	maskReportAddresses(r, reportPrefixes())
	b, _ := json.MarshalIndent(r, "", "  ")
	return string(b), extended
}

// ladderPlanLocked is what an extended test would download with the routes
// and subscriptions there are.
func (a *App) ladderPlanLocked() tunnel.LadderPlan {
	cfg := a.linkCfg
	cfg.My = a.settings.My
	return cfg.LadderPlan()
}

// extendedAvailable says whether a subscription gives test sources. The
// switch is only shown then; a request that comes after they went away runs
// the usual test.
func (a *App) extendedAvailable() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.ladderPlanLocked().Sources) > 0
}

// startExtended makes the one extended test there may be at a time.
func (a *App) startExtended() (*tunnel.ExtendedRun, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.extRun != nil {
		return nil, errors.New(a.t.F("ext_busy"))
	}
	a.extRun = tunnel.NewExtendedRun()
	return a.extRun, nil
}

func (a *App) endExtended() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.extRun = nil
}

// testProgress is what the running extended test is doing, "" when none runs.
func (a *App) testProgress() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.extRun == nil {
		return ""
	}
	return statustext.LadderProgressText(a.t, a.extRun.Progress())
}

func (a *App) stopTest() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.extRun != nil {
		a.extRun.Stop()
	}
}

// call is the window's API: one method name and its JSON argument.
func (a *App) call(method string, arg json.RawMessage) (any, error) {
	str := func() string {
		var s string
		json.Unmarshal(arg, &s)
		return s
	}
	flag := func() bool {
		var b bool
		json.Unmarshal(arg, &b)
		return b
	}
	switch method {
	case "init":
		lang, text := a.localization()
		if _, ok := a.os.(platformTexts); ok {
			text = linuxTexts(text)
		}
		return map[string]any{"lang": lang, "strings": text, "version": a.version, "dir": a.dir}, nil
	case "view":
		return a.view(), nil
	case "start":
		a.setRunning(true)
	case "stop":
		a.setRunning(false)
	case "setMode":
		return nil, a.setMode(str())
	case "recheck":
		a.recheck()
	case "link":
		return a.linkView(flag()), nil
	case "importPreview":
		preview, err := a.previewImport(str())
		return preview, a.localLinkError(err)
	case "importLink":
		var in struct {
			Link      string `json:"link"`
			Replace   bool   `json:"replace"`
			Subscribe bool   `json:"subscribe"`
		}
		if err := json.Unmarshal(arg, &in); err != nil {
			return nil, err
		}
		if in.Subscribe {
			return nil, a.localLinkError(a.subscribe(in.Link, in.Replace))
		}
		return nil, a.localLinkError(a.saveLink(in.Link))
	case "dismissSubscriptionNotice":
		a.mu.Lock()
		a.settings.RoutesNotice = ""
		a.settings.UpdateNote = ""
		a.subscriptionNotice = ""
		a.saveSettings()
		a.mu.Unlock()
		a.changed()
		return nil, nil
	case "refreshSubscriptions":
		return nil, a.refreshSubscriptions(str())
	case "shareSubscription":
		return a.shareSubscription(str())
	case "removeSubscription":
		return nil, a.removeSubscription(str())
	case "saveRoutes":
		var routes []savedRoute
		if err := json.Unmarshal(arg, &routes); err != nil {
			return nil, err
		}
		return nil, a.saveRouteEdits(routes)
	case "saveLink":
		return nil, a.localLinkError(a.saveLink(str()))
	case "updateCheck":
		return nil, a.checkUpdate()
	case "updateDownload":
		return nil, a.downloadUpdate()
	case "updateCancel":
		a.cancelUpdate()
	case "updateInstall":
		return nil, a.installUpdate()
	case "dismissUpdate":
		return nil, a.dismissUpdate(str())
	case "staleUpdate":
		return nil, a.updateFromReminder()
	case "remindLater":
		a.remindLater()
	case "setAutoUpdate":
		a.mu.Lock()
		a.settings.AutoUpdate = flag()
		a.saveSettings()
		a.mu.Unlock()
	case "setAutoInstall":
		a.mu.Lock()
		a.settings.AutoInstall = flag()
		a.saveSettings()
		a.mu.Unlock()
	case "settings":
		a.mu.Lock()
		auth, my, autoUpdate, smartOff := a.settings.Auth, a.settings.My, a.settings.AutoUpdate, a.settings.SmartOff
		autoInstall := a.settings.AutoInstall
		a.mu.Unlock()
		return map[string]any{"auth": auth, "my": my, "autostart": a.os.autostart(),
			"auto_update": autoUpdate, "auto_install": autoInstall, "auto_install_state": a.autoInstallState(),
			"smart": !smartOff, "about": a.aboutRows()}, nil
	case "setSmart":
		a.setSmart(flag())
	case "addOwnSite":
		return a.addOwnSite(str())
	case "removeOwnSite":
		a.removeOwnSite(str())
	case "resetStrategies":
		return nil, a.resetStrategies()
	case "saveMy":
		return a.saveMy(str())
	case "whatsappPorts":
		a.mu.Lock()
		if a.whatsappError != "" {
			a.whatsappPortsTried = false
		}
		a.ensureWhatsAppPortsLocked()
		a.mu.Unlock()
	case "setWhatsApp":
		return nil, a.setWhatsApp(flag())
	case "confirmBrowser":
		a.confirmBrowser(flag())
	case "setSystemPAC":
		return nil, a.setSystemPAC(flag())
	case "restorePAC":
		return nil, a.restorePAC()
	case "setAuth":
		a.setAuth(flag())
	case "newAccess":
		a.newAccess()
	case "setAutostart":
		return nil, a.os.setAutostart(flag())
	case "dismissAutostart":
		a.mu.Lock()
		a.settings.AutostartDismissed = true
		a.saveSettings()
		a.mu.Unlock()
		a.changed()
	case "copy":
		return nil, a.os.copyText(str())
	case "open":
		target := str()
		if !slices.Contains(about.Links, target) && !slices.Contains(downloadURLs, target) {
			return nil, errors.New("not an allowed link")
		}
		return nil, a.os.open(target)
	case "openFolder":
		return nil, a.os.open(a.dir)
	case "openVelta":
		if !a.os.canOpen("velta") {
			return false, nil
		}
		a.mu.Lock()
		link := a.settings.veltaLink()
		a.mu.Unlock()
		return true, a.os.open(link)
	case "setLanguage":
		return nil, a.setLanguage(str())
	case "openTg":
		if !a.os.canOpen("tg") {
			return false, nil
		}
		a.mu.Lock()
		link := a.settings.proxyLink("tg://socks")
		a.mu.Unlock()
		return true, a.os.open(link)
	// The argument of report and saveReport is the extended diagnostics switch.
	case "report":
		if !flag() || !a.extendedAvailable() {
			return a.copyReport(a.report(), nil)
		}
		run, err := a.startExtended()
		if err != nil {
			return nil, err
		}
		defer a.endExtended()
		text, lines := a.reportWith(run)
		out, err := a.copyReport(text, map[string]any{"lines": lines})
		if err != nil { // the result is still worth showing
			return map[string]any{"lines": lines, "copy_error": err.Error()}, nil
		}
		return out, nil
	case "saveReport":
		var run *tunnel.ExtendedRun
		if flag() && a.extendedAvailable() {
			var err error
			if run, err = a.startExtended(); err != nil {
				return nil, err
			}
			defer a.endExtended()
		}
		path, revealed, lines, err := a.saveReportWith(run)
		if err != nil {
			return nil, err
		}
		return map[string]any{"path": path, "revealed": revealed, "lines": lines}, nil
	case "testProgress":
		return map[string]any{"text": a.testProgress()}, nil
	case "stopTest":
		a.stopTest()
	case "licenses":
		return licenses, nil
	default:
		return nil, fmt.Errorf("unknown call %q", method)
	}
	return nil, nil
}

// copyReport puts a report on the clipboard. out, which may be nil, is the
// answer to the window; where only the page can copy, the report goes back
// to it instead.
func (a *App) copyReport(text string, out map[string]any) (any, error) {
	err := a.os.copyText(text)
	if _, ok := a.os.(pageClipboard); ok && err != nil {
		if out == nil {
			out = map[string]any{}
		}
		out["copy_text"] = text
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	if out == nil {
		return nil, nil
	}
	return out, nil
}

// noteUpdateRolledBack says at the start that an update was undone.
func (a *App) noteUpdateRolledBack() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.event("update: the new version did not start, the previous one is back")
	a.subscriptionNotice = a.t.F("update_rolled_back")
	a.updater.state, a.updater.err = "error", a.subscriptionNotice
}

// appUsed: an app has sent traffic through the proxy, or a browser site
// answered through the browser port.
func appUsed(st tunnel.Status) bool {
	for _, r := range st.Stats {
		if r.Conns > 0 {
			return true
		}
	}
	return st.Browser != nil && !st.Browser.LastOK.IsZero()
}
