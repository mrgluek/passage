package main

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/mrgluek/passage/core/update"
)

// Silent install: the update is downloaded and installed while nobody uses the
// computer. Every doubt postpones it; the reminders go on as without it.
const (
	autoInputIdle    = 8 * time.Minute // below the usual 10 minutes to sleep
	autoQuietWindow  = 5 * time.Minute
	autoQuietBytes   = 1 << 20                  // through the proxy in that window
	autoSampleGap    = time.Minute              // a longer pause (sleep) starts the window again
	autoInstallDelay = 48 * time.Hour           // since the version was first seen
	autoInstallGap   = 24 * time.Hour           // the previous version's files are kept this long
	autoCheckRetry   = time.Hour                // after the check before an install
	autoFailedRetry  = 24 * time.Hour           // after an install that could not be made
	failedKeep       = 8                        // versions that did not start
	autoNoInstall    = time.Duration(1<<62 - 1) // no earlier install is known
)

const (
	autoStateOK       = "ok"
	autoStateReadOnly = "readonly" // the program folder is not writable
)

// machineState is what the computer is doing.
type machineState struct {
	InputIdle    time.Duration // since the last key or mouse input
	Locked       bool
	FullScreen   bool // a full-screen app or a presentation
	WindowOpen   bool // the Passage window
	SinceInstall time.Duration
}

// silentPlatform is a platform that can install an update unattended.
type silentPlatform interface {
	// autoInstallState is autoStateOK, autoStateReadOnly, or "" where the
	// switch is not offered.
	autoInstallState() string
	// machine fails when the computer's state is unknown.
	machine() (machineState, error)
	// applyUpdateSilently is applyUpdate that opens no window or folder, and
	// restarts in the background.
	applyUpdateSilently(archive, version string) error
}

// away: nobody is at the computer.
func (m machineState) away() bool { return m.Locked || m.InputIdle >= autoInputIdle }

type installGate struct {
	machine machineState
	quiet   bool // little traffic through the proxy
	testing bool // a network test or a report runs
	seenFor time.Duration
}

// installBlocker says why the update must not be installed now, or "".
func installBlocker(g installGate) string {
	switch {
	case g.seenFor < autoInstallDelay:
		return "new version"
	case !g.machine.away():
		return "computer in use"
	case g.machine.FullScreen:
		return "full screen"
	case g.machine.WindowOpen:
		return "window open"
	case g.testing:
		return "test running"
	case !g.quiet:
		return "traffic"
	case g.machine.SinceInstall < autoInstallGap:
		return "installed recently"
	}
	return ""
}

type trafficSample struct {
	at    time.Time
	total int64
}

// trafficWindow follows the bytes through the proxy.
type trafficWindow struct{ samples []trafficSample }

func (w *trafficWindow) add(now time.Time, total int64) {
	now = now.Round(0) // wall clock: the monotonic one may stop during sleep
	if n := len(w.samples); n > 0 {
		last := w.samples[n-1]
		// total falls when the router restarts.
		if now.Sub(last.at) > autoSampleGap || now.Before(last.at) || total < last.total {
			w.samples = w.samples[:0]
		}
	}
	w.samples = append(w.samples, trafficSample{now, total})
	for len(w.samples) > 1 && now.Sub(w.samples[1].at) >= autoQuietWindow {
		w.samples = w.samples[1:]
	}
}

// quiet: the whole window was observed and little went through.
func (w *trafficWindow) quiet() bool {
	n := len(w.samples)
	if n == 0 {
		return false
	}
	first, last := w.samples[0], w.samples[n-1]
	return last.at.Sub(first.at) >= autoQuietWindow && last.total-first.total < autoQuietBytes
}

func (a *App) silent() (silentPlatform, bool) {
	p, ok := a.os.(silentPlatform)
	return p, ok
}

// autoInstallState is what Settings shows: "" hides the switch.
func (a *App) autoInstallState() string {
	p, ok := a.silent()
	if !ok || !a.updatesEnabled() || managedBy() != "" {
		return ""
	}
	return p.autoInstallState()
}

// autoWantedLocked: both switches are on. The second depends on the first.
func (a *App) autoWantedLocked() bool {
	return a.settings.AutoUpdate && a.settings.AutoInstall
}

func (a *App) failedUpdate(version string) bool {
	return slices.Contains(strings.Split(a.settings.FailedUpdates, ","), version)
}

// seenUpdateLocked remembers when a version was first offered.
func (a *App) seenUpdateLocked(version string) {
	if version == a.settings.SeenUpdate && !a.settings.SeenAt.IsZero() {
		return
	}
	a.settings.SeenUpdate, a.settings.SeenAt = version, a.now()
	a.saveSettings()
}

// autoCheckLocked: a version seen before a restart is looked up again, else it
// could stay unknown until the next daily check in every session.
func (a *App) autoCheckLocked() bool {
	v := a.settings.SeenUpdate
	return a.autoWantedLocked() && !a.autoChecked && a.updater.offer == nil &&
		update.Newer(v, a.version) && v != a.settings.DismissedUpdate && !a.failedUpdate(v)
}

// autoTick downloads or installs the offered update when the time is right.
func (a *App) autoTick() {
	p, ok := a.silent()
	if !ok {
		return
	}
	a.mu.Lock()
	offer := a.updater.offer
	if !a.autoWantedLocked() || offer == nil || offer.Version == a.settings.DismissedUpdate || a.failedUpdate(offer.Version) {
		a.traffic = trafficWindow{}
		a.mu.Unlock()
		return
	}
	a.seenUpdateLocked(offer.Version)
	var total int64
	if a.tun != nil {
		for _, r := range a.tun.Status(0).Stats {
			total += r.Up + r.Down
		}
	}
	a.traffic.add(a.now(), total)
	state := a.updater.state
	busy := a.autoBusy || a.updater.cancel != nil || a.now().Before(a.autoAfter)
	a.mu.Unlock()
	if busy || state != "available" && state != "ready" {
		return
	}
	m, err := p.machine()
	if err != nil || !m.away() || state == "ready" && a.autoBlocker(m) != "" {
		return
	}
	// Last: it writes a file into the program folder.
	if a.autoInstallState() != autoStateOK {
		a.mu.Lock()
		a.autoAfter = a.now().Add(autoCheckRetry)
		a.mu.Unlock()
		return
	}
	if state == "available" {
		if err := a.downloadUpdate(); err != nil {
			a.event("update download not started: %v", err)
		}
		return
	}
	a.mu.Lock()
	a.autoBusy, a.autoAfter = true, a.now().Add(autoCheckRetry)
	client, target := a.updateClientLocked(), a.os.updateTarget()
	a.mu.Unlock()
	go a.autoInstall(client, target, offer)
}

func (a *App) autoBlocker(m machineState) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return installBlocker(installGate{machine: m, quiet: a.traffic.quiet(),
		testing: a.testing > 0 || a.extRun != nil, seenFor: a.now().Sub(a.settings.SeenAt)})
}

// autoInstall asks the sources once more, so that a withdrawn release is not
// installed, and looks at the computer again after that.
func (a *App) autoInstall(client updateTransport, target string, offer *update.Offer) {
	defer func() {
		a.mu.Lock()
		a.autoBusy = false
		a.mu.Unlock()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	fresh, err := client.Check(ctx, a.version, target)
	cancel()
	if err != nil {
		a.event("update: not installed, the check before it failed: %v", err)
		return
	}
	if fresh == nil || fresh.Version != offer.Version || fresh.File != offer.File {
		a.event("update: the offer changed, not installed")
		a.mu.Lock()
		if a.updater.cancel == nil && a.updater.state == "ready" {
			a.beginCheckLocked(a.now())
		}
		a.mu.Unlock()
		return
	}
	p, ok := a.silent()
	if !ok {
		return
	}
	m, err := p.machine()
	if err != nil || a.autoBlocker(m) != "" {
		return
	}
	a.mu.Lock()
	wanted := a.autoWantedLocked() && a.updater.offer != nil && a.updater.offer.Version == offer.Version &&
		a.updater.state == "ready" && a.settings.DismissedUpdate != offer.Version
	a.mu.Unlock()
	if wanted {
		if err := a.install(true); err != nil {
			a.event("update not installed: %v", err)
		}
	}
}

// rolledBack is what the old process tells the previous version it starts
// again: "silent:<version>" or "manual:<version>".
func rolledBack(version string, silent bool) string {
	if silent {
		return "silent:" + version
	}
	return "manual:" + version
}

// settleUpdate reads what an update left behind at this start. trial: the old
// process still watches this one, see confirmInstalled. rollback is from
// rolledBack, or "": the new version may have confirmed too late, after the
// old process gave up on it.
func (a *App) settleUpdate(trial bool, rollback string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if kind, version, ok := strings.Cut(rollback, ":"); ok {
		a.settings.PendingUpdate, a.settings.PendingSilent, a.settings.UpdateNote = version, kind == "silent", ""
	}
	pending := a.settings.PendingUpdate
	switch {
	case pending == "":
		return
	case pending == a.version:
		if !trial {
			a.installedLocked()
		}
		return
	case update.Newer(pending, a.version):
		// The older version runs again: that one is not tried by itself again.
		a.event("update: %s did not start, not installing it automatically again", pending)
		if !a.failedUpdate(pending) {
			list := strings.FieldsFunc(a.settings.FailedUpdates+","+pending, func(r rune) bool { return r == ',' })
			a.settings.FailedUpdates = strings.Join(list[max(0, len(list)-failedKeep):], ",")
		}
		if a.settings.PendingSilent { // an install by hand was told by a dialog
			a.settings.UpdateNote = "failed:" + pending
		}
	}
	a.settings.PendingUpdate, a.settings.PendingSilent = "", false
	a.saveSettings()
}

// confirmInstalled is the new version telling that it works.
func (a *App) confirmInstalled() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.settings.PendingUpdate == a.version {
		a.installedLocked()
	}
}

func (a *App) installedLocked() {
	if a.settings.PendingSilent {
		a.event("update: now %s", a.version)
		a.settings.UpdateNote = "updated:" + a.version
	}
	a.settings.PendingUpdate, a.settings.PendingSilent = "", false
	a.saveSettings()
}

func (a *App) updateNoteLocked() string {
	switch kind, version, _ := strings.Cut(a.settings.UpdateNote, ":"); kind {
	case "updated":
		return a.t.F("update_done", version)
	case "failed":
		return a.t.F("update_rolled_back")
	}
	return ""
}

// proxyUp: the router runs.
func (a *App) proxyUp() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.tun != nil
}

// fullScreenState reads SHQueryUserNotificationState: only "not present" (1),
// "accepts notifications" (5) and "quiet time" (6) are free. 2, 3, 4 and 7 are
// full-screen apps and presentations; an unknown value counts as one too.
func fullScreenState(state int32) bool { return state != 1 && state != 5 && state != 6 }
