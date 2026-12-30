package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mrgluek/passage/core/update"
)

func idleMachine() machineState {
	return machineState{InputIdle: autoInputIdle, SinceInstall: autoNoInstall}
}

func openGate() installGate {
	return installGate{machine: idleMachine(), quiet: true, seenFor: autoInstallDelay}
}

func TestInstallConditions(t *testing.T) {
	// A laptop on battery often sleeps after 10 minutes: leave time to install.
	if autoInputIdle != 8*time.Minute || autoInputIdle > 10*time.Minute-time.Minute {
		t.Fatal(autoInputIdle)
	}
	if got := installBlocker(openGate()); got != "" {
		t.Fatalf("blocked: %s", got)
	}
	locked := openGate()
	locked.machine.InputIdle, locked.machine.Locked = 0, true
	if got := installBlocker(locked); got != "" {
		t.Fatalf("locked session blocked: %s", got)
	}
	for want, change := range map[string]func(*installGate){
		"new version":        func(g *installGate) { g.seenFor = autoInstallDelay - time.Second },
		"computer in use":    func(g *installGate) { g.machine.InputIdle = autoInputIdle - time.Second },
		"full screen":        func(g *installGate) { g.machine.FullScreen = true },
		"window open":        func(g *installGate) { g.machine.WindowOpen = true },
		"test running":       func(g *installGate) { g.testing = true },
		"traffic":            func(g *installGate) { g.quiet = false },
		"installed recently": func(g *installGate) { g.machine.SinceInstall = autoInstallGap - time.Second },
	} {
		g := openGate()
		change(&g)
		if got := installBlocker(g); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	for state, full := range map[int32]bool{0: true, 1: false, 2: true, 3: true, 4: true, 5: false, 6: false, 7: true, 8: true} {
		if fullScreenState(state) != full {
			t.Errorf("notification state %d", state)
		}
	}
}

func TestTrafficWindow(t *testing.T) {
	start := time.Now().Round(0)
	feed := func(w *trafficWindow, from, d time.Duration, total, step int64) int64 {
		for at := from; at <= from+d; at += tickEvery {
			w.add(start.Add(at), total)
			total += step
		}
		return total
	}
	var w trafficWindow
	feed(&w, 0, autoQuietWindow-tickEvery, 0, 0)
	if w.quiet() {
		t.Fatal("quiet before the window was seen")
	}
	w.add(start.Add(autoQuietWindow), 0)
	if !w.quiet() {
		t.Fatal("not quiet")
	}
	// A download in the window, then five quiet minutes again.
	total := feed(&w, autoQuietWindow+tickEvery, time.Minute, 0, autoQuietBytes/8)
	if w.quiet() {
		t.Fatal("quiet while downloading")
	}
	feed(&w, autoQuietWindow+time.Minute+2*tickEvery, autoQuietWindow+tickEvery, total, 0)
	if !w.quiet() || len(w.samples) > int(autoQuietWindow/tickEvery)+2 {
		t.Fatal("not quiet again", len(w.samples))
	}
	// Sleep and a router restart start the window again.
	w.add(start.Add(time.Hour), total)
	if w.quiet() {
		t.Fatal("quiet after a sleep")
	}
	feed(&w, time.Hour, autoQuietWindow, total, 0)
	w.add(start.Add(time.Hour+autoQuietWindow+tickEvery), 0)
	if w.quiet() {
		t.Fatal("quiet after a restart")
	}
}

type silentTestPlatform struct {
	updatePlatform
	state      string
	seen       machineState
	machineErr error
	silent     chan string
}

func (p *silentTestPlatform) autoInstallState() string       { return p.state }
func (p *silentTestPlatform) machine() (machineState, error) { return p.seen, p.machineErr }
func (p *silentTestPlatform) applyUpdateSilently(_, version string) error {
	p.silent <- version
	return p.failure
}

// readyApp has 2.0.0 downloaded, seen long ago, and a quiet proxy.
func readyApp(t *testing.T) (*App, *silentTestPlatform) {
	t.Helper()
	testUpdateApp(t) // sets the key
	p := &silentTestPlatform{state: autoStateOK, seen: idleMachine(), silent: make(chan string, 4)}
	a := newApp(t.TempDir(), "1.0.0", "", "en", p)
	sum := sha256.Sum256([]byte("zip"))
	offer := &update.Offer{Version: "2.0.0", File: update.File{Name: "p.zip", Size: 3, SHA256: hex.EncodeToString(sum[:])}}
	archive := filepath.Join(a.dir, "p.zip")
	if err := os.WriteFile(archive, []byte("zip"), 0600); err != nil {
		t.Fatal(err)
	}
	a.updateTransport = fakeUpdateTransport{offer: offer}
	now := time.Now()
	a.clock = func() time.Time { return now }
	a.settings.AutoUpdate, a.settings.AutoInstall = true, true
	a.settings.SeenUpdate, a.settings.SeenAt = "2.0.0", now.Add(-autoInstallDelay)
	a.updater.offer, a.updater.archive, a.updater.state = offer, archive, "ready"
	a.traffic.samples = []trafficSample{{now.Add(-autoQuietWindow).Round(0), 0}}
	for at := now.Add(-autoQuietWindow); at.Before(now); at = at.Add(tickEvery) {
		a.traffic.add(at, 0)
	}
	return a, p
}

// installed is the version a.autoTick installed, or "" once no install is under
// way. The install runs in the background and a slow disk can delay it a lot.
func installed(t *testing.T, a *App, p *silentTestPlatform) string {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		a.mu.Lock()
		busy := a.autoBusy || a.updater.state == "installing"
		a.mu.Unlock()
		select {
		case v := <-p.silent:
			return v
		default:
		}
		if !busy {
			return ""
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("install still under way", a.log.text(10))
	return ""
}

func TestSilentInstall(t *testing.T) {
	a, p := readyApp(t)
	a.autoTick()
	if installed(t, a, p) != "2.0.0" {
		t.Fatal("not installed", a.view().Update, a.log.text(10))
	}
	s, _, err := loadSettings(a.path(iniName))
	if err != nil || s.PendingUpdate != "2.0.0" || !s.PendingSilent || !s.AutoInstall {
		t.Fatalf("not remembered: %+v %v", s, err)
	}
}

func TestSilentInstallIsHeldBack(t *testing.T) {
	for name, change := range map[string]func(*App, *silentTestPlatform){
		"first switch off":   func(a *App, _ *silentTestPlatform) { a.settings.AutoUpdate = false },
		"second switch off":  func(a *App, _ *silentTestPlatform) { a.settings.AutoInstall = false },
		"skipped":            func(a *App, _ *silentTestPlatform) { a.settings.DismissedUpdate = "2.0.0" },
		"failed before":      func(a *App, _ *silentTestPlatform) { a.settings.FailedUpdates = "1.5.0,2.0.0" },
		"seen just now":      func(a *App, _ *silentTestPlatform) { a.settings.SeenAt = a.now() },
		"first seen":         func(a *App, _ *silentTestPlatform) { a.settings.SeenUpdate = "1.9.0" },
		"in use":             func(_ *App, p *silentTestPlatform) { p.seen.InputIdle = time.Minute },
		"full screen":        func(_ *App, p *silentTestPlatform) { p.seen.FullScreen = true },
		"window open":        func(_ *App, p *silentTestPlatform) { p.seen.WindowOpen = true },
		"installed recently": func(_ *App, p *silentTestPlatform) { p.seen.SinceInstall = time.Hour },
		"unknown state":      func(_ *App, p *silentTestPlatform) { p.machineErr = errors.New("x") },
		"read-only folder":   func(_ *App, p *silentTestPlatform) { p.state = autoStateReadOnly },
		"test":               func(a *App, _ *silentTestPlatform) { a.testing = 1 },
		"traffic":            func(a *App, _ *silentTestPlatform) { a.traffic = trafficWindow{} },
		"withdrawn":          func(a *App, _ *silentTestPlatform) { a.updateTransport = fakeUpdateTransport{} },
		"offline": func(a *App, _ *silentTestPlatform) {
			a.updateTransport = fakeUpdateTransport{failure: errors.New("offline")}
		},
		"damaged": func(a *App, _ *silentTestPlatform) { os.WriteFile(a.updater.archive, []byte("bad"), 0600) },
	} {
		t.Run(name, func(t *testing.T) {
			a, p := readyApp(t)
			change(a, p)
			a.autoTick()
			if v := installed(t, a, p); v != "" {
				t.Fatal("installed", v)
			}
		})
	}
}

func TestSilentInstallFailureWaits(t *testing.T) {
	a, p := readyApp(t)
	p.failure = errors.New("locked file")
	a.autoTick()
	if installed(t, a, p) != "2.0.0" {
		t.Fatal("not tried")
	}
	waitUpdate(t, a, "error")
	a.mu.Lock()
	a.updater.state = "ready" // as after the next check
	pending := a.settings.PendingUpdate
	a.mu.Unlock()
	a.autoTick()
	if v := installed(t, a, p); v != "" || pending != "" {
		t.Fatal("tried again at once", v, pending)
	}
}

func TestAutoDownloadOnlyWhenAway(t *testing.T) {
	a, p := readyApp(t)
	a.updater.archive, a.updater.state = "", "available"
	p.seen.InputIdle = time.Minute
	a.autoTick()
	if a.view().Update.State != "available" {
		t.Fatal("downloaded while in use")
	}
	p.seen.InputIdle = autoInputIdle
	a.autoTick()
	waitUpdate(t, a, "ready")
}

func TestRolledBackVersionIsNotRetried(t *testing.T) {
	a, p := readyApp(t)
	a.autoTick()
	if installed(t, a, p) != "2.0.0" {
		t.Fatal("not installed")
	}
	// The old version starts again.
	old := newApp(a.dir, "1.0.0", "", "en", p)
	old.settleUpdate(false, "")
	if !old.failedUpdate("2.0.0") || old.settings.PendingUpdate != "" {
		t.Fatalf("%+v", old.settings)
	}
	if got := old.view().SubscriptionNotice; !strings.Contains(got, "did not start") {
		t.Fatal(got)
	}
	// It stays so after another restart, with everything else in order.
	again := newApp(a.dir, "1.0.0", "", "en", p)
	again.settleUpdate(false, "")
	again.updateTransport, again.clock = a.updateTransport, a.clock
	again.updater.offer, again.updater.archive, again.updater.state = a.updater.offer, a.updater.archive, "ready"
	again.traffic = a.traffic
	again.autoTick()
	if v := installed(t, again, p); v != "" || again.autoCheckLocked() {
		t.Fatal("retried", v)
	}
	if _, err := again.call("dismissSubscriptionNotice", nil); err != nil {
		t.Fatal(err)
	}
	if s, _, _ := loadSettings(a.path(iniName)); s.UpdateNote != "" || s.FailedUpdates != "2.0.0" {
		t.Fatalf("%+v", s)
	}
}

// The new version confirmed just as the old process gave up on it.
func TestLateConfirmationStillCountsAsRolledBack(t *testing.T) {
	a, _ := readyApp(t)
	a.settings.UpdateNote = "updated:2.0.0"
	a.saveSettings()
	old := newApp(a.dir, "1.0.0", "", "en", &fakePlatform{})
	old.settleUpdate(false, rolledBack("2.0.0", true))
	if s, _, _ := loadSettings(a.path(iniName)); s.FailedUpdates != "2.0.0" || s.UpdateNote != "failed:2.0.0" || s.PendingUpdate != "" {
		t.Fatalf("%+v", s)
	}
}

func TestInstalledUpdateNote(t *testing.T) {
	a, p := readyApp(t)
	a.settings.PendingUpdate, a.settings.PendingSilent = "2.0.0", true
	a.saveSettings()
	// The new version on trial says nothing until it is confirmed.
	b := newApp(a.dir, "2.0.0", "", "en", p)
	b.settleUpdate(true, "")
	if b.settings.PendingUpdate != "2.0.0" || b.settings.UpdateNote != "" {
		t.Fatalf("%+v", b.settings)
	}
	b.confirmInstalled()
	if got := b.view().SubscriptionNotice; got != "Passage was updated to 2.0.0." {
		t.Fatal(got)
	}
	// An install by hand leaves no note; a later version settles it quietly.
	for _, version := range []string{"2.0.0", "3.0.0"} {
		a.settings.PendingUpdate, a.settings.PendingSilent, a.settings.UpdateNote = "2.0.0", false, ""
		a.saveSettings()
		c := newApp(a.dir, version, "", "en", p)
		c.settleUpdate(false, "")
		if c.settings.PendingUpdate != "" || c.settings.UpdateNote != "" || c.settings.FailedUpdates != "" {
			t.Fatalf("%s: %+v", version, c.settings)
		}
	}
}

func TestSeenVersionIsCheckedAgainAfterRestart(t *testing.T) {
	a, _ := readyApp(t)
	a.updater = desktopUpdate{}
	if !a.autoCheckLocked() {
		t.Fatal("not due")
	}
	a.autoChecked = true
	if a.autoCheckLocked() {
		t.Fatal("due twice")
	}
}

func TestAutoInstallSetting(t *testing.T) {
	a, p := readyApp(t)
	get := func() map[string]any {
		out, err := a.call("settings", nil)
		if err != nil {
			t.Fatal(err)
		}
		return out.(map[string]any)
	}
	if defaultSettings().AutoInstall {
		t.Fatal("on by default")
	}
	// Turning the first switch off keeps the second one's value.
	a.call("setAutoInstall", json.RawMessage("true"))
	a.call("setAutoUpdate", json.RawMessage("false"))
	if s := get(); s["auto_install"] != true || s["auto_install_state"] != autoStateOK || a.autoWantedLocked() {
		t.Fatal(s)
	}
	p.state = autoStateReadOnly
	if get()["auto_install_state"] != autoStateReadOnly {
		t.Fatal("read-only not said")
	}
	old := managedBy
	managedBy = func() string { return "scoop" }
	defer func() { managedBy = old }()
	if get()["auto_install_state"] != "" {
		t.Fatal("shown for Scoop")
	}
	// macOS and Linux have no silent platform.
	other, _ := testUpdateApp(t)
	managedBy = old
	if other.autoInstallState() != "" {
		t.Fatal("shown without support")
	}
}

func TestBackupsAreKeptADay(t *testing.T) {
	dir := t.TempDir()
	old := filepath.Join(dir, "passage.exe.old")
	write := func() {
		if err := os.WriteFile(old, []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write()
	keepBackups(dir, time.Now().Add(-autoInstallGap+time.Hour))
	cleanLeftovers(dir)
	if _, err := os.Stat(old); err != nil {
		t.Fatal("removed too early")
	}
	keepBackups(dir, time.Now().Add(-autoInstallGap-time.Hour))
	cleanLeftovers(dir)
	if _, err := os.Stat(old); !os.IsNotExist(err) || sinceInstall(dir, time.Now()) != autoNoInstall {
		t.Fatal("kept too long")
	}
}
