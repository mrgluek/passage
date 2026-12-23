package main

import (
	"slices"
	"time"
)

// pacCheckEvery is how often the system is asked whether our address is
// still set, while the switch is on.
const pacCheckEvery = 20 * time.Second

// pacNoticeView is the home screen notice that another program replaced or
// removed our address.
type pacNoticeView struct {
	Text  string `json:"text"`
	Error string `json:"error,omitempty"` // why the last restore failed
}

func (a *App) pacNoticeLocked() *pacNoticeView {
	if !a.pacLost || !a.settings.SystemPAC || !a.settings.SysBackup.Active {
		return nil
	}
	v := &pacNoticeView{Text: a.t.F("pac_lost_text")}
	if a.pacError != "" {
		v.Error = a.t.F("pac_lost_error", a.pacError)
	}
	return v
}

// lockSystem takes sysMu for a change of the system settings, which puts a
// check that is still reading out of date.
func (a *App) lockSystem() {
	a.sysMu.Lock()
	a.sysGen.Add(1)
}

// checkSystemPAC only reads, and holds no lock while it does: a hung read must
// not keep quit or the switch waiting. A failed read says nothing, so the
// notice stays as it was.
func (a *App) checkSystemPAC() {
	if !a.pacMu.TryLock() {
		return // the last pass is still reading
	}
	defer a.pacMu.Unlock()
	if !a.sysMu.TryLock() {
		return // our own change is in progress
	}
	gen := a.sysGen.Load()
	a.mu.Lock()
	sp, b := a.sysProxy, a.settings.SysBackup
	on := a.settings.SystemPAC && b.Active
	names := make([]string, len(b.Services))
	for i, s := range b.Services {
		names[i] = s.Name
	}
	a.mu.Unlock()
	a.sysMu.Unlock()
	if sp == nil || !on {
		return
	}
	ours, err := sp.HasPAC(b.Ours, names)
	if err != nil {
		return
	}
	a.mu.Lock()
	// An answer that a change of ours overtook is dropped.
	changed := a.sysGen.Load() == gen && a.pacLost == ours
	if changed {
		a.pacLost, a.pacError = !ours, ""
		if ours {
			a.event("system proxy: address is back")
		} else {
			a.event("system proxy: address replaced or removed by another program")
		}
	}
	a.mu.Unlock()
	if changed {
		a.changed()
	}
}

// restorePAC is the notice's button: the one place where our address is
// written over another one while the app runs.
func (a *App) restorePAC() error {
	a.lockSystem()
	defer a.sysMu.Unlock()
	a.mu.Lock()
	sp, b := a.sysProxy, a.settings.SysBackup
	if sp == nil || !a.settings.SystemPAC || !b.Active {
		a.mu.Unlock()
		return nil
	}
	a.markPendingLocked(true)
	a.mu.Unlock()

	b.Services = slices.Clone(b.Services)
	err := reclaimSystemPAC(sp, &b)

	a.mu.Lock()
	defer a.changedAfter()
	defer a.mu.Unlock()
	a.settings.SysPending = err != nil // a write that failed may have been applied
	a.settings.SysBackup = b
	if err != nil {
		a.pacError = noticeArg(err)
		a.event("system proxy: restore of the address failed: %v", err)
	} else {
		a.pacLost, a.pacError = false, ""
		a.event("system proxy: address set again by the user")
	}
	a.saveSettings()
	return nil
}
