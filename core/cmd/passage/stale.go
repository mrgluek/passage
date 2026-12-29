package main

import (
	"strings"
	"time"

	"github.com/mrgluek/passage/core/internal/stale"
	"github.com/mrgluek/passage/core/update"
)

// staleRoutesView is the home screen's line about routes not refreshed.
type staleRoutesView struct {
	Text string `json:"text"`
	ID   string `json:"id"` // a subscription "Refresh now" reports on
	Busy bool   `json:"busy"`
}

// staleUpdateView is the reminder shown when the update card is not.
type staleUpdateView struct {
	Text   string `json:"text"`
	Status string `json:"status"` // of a check started from the reminder
	Update bool   `json:"update"` // "Update"; else "Check for updates" or neither
	Check  bool   `json:"check"`
	Busy   bool   `json:"busy"`
}

func (a *App) staleSubsLocked() []stale.Sub {
	var subs []stale.Sub
	for _, s := range a.linkCfg.Subscriptions {
		subs = append(subs, stale.Sub{ID: s.ID, Name: s.DisplayName(), Closed: s.Closed, LastOK: s.LastOK, LastTry: s.LastTry, LastError: s.LastError})
	}
	return subs
}

// staleRestartLocked is the app's start, the network's return or a wake up:
// only checks made from now on count.
func (a *App) staleRestartLocked(now time.Time) {
	a.routeWatch.Start(now, a.staleSubsLocked())
	a.updateFailed = false
}

// wokeLocked follows the ticks to notice that the device slept.
func (a *App) wokeLocked(now time.Time) {
	if stale.Slept(a.lastTick, now) {
		a.staleRestartLocked(now)
	}
	a.lastTick = now
}

func (a *App) staleRoutesLocked(now time.Time) *staleRoutesView {
	due := a.routeWatch.Overdue(now, a.staleSubsLocked())
	if len(due) == 0 {
		return nil
	}
	open := 0
	for _, s := range a.linkCfg.Subscriptions {
		if !s.Closed {
			open++
		}
	}
	v := &staleRoutesView{ID: due[0].ID, Busy: a.subscriptionRefreshing}
	if open == 1 {
		days := int64(due[0].Days)
		v.Text = a.t.Quantity("stale_routes", days, days)
		return v
	}
	var names []string
	for _, d := range due {
		names = append(names, a.t.Quantity("stale_sub", int64(d.Days), d.Name, d.Days))
	}
	v.Text = a.t.F("stale_routes_named", strings.Join(names, ", "))
	return v
}

// updateDueLocked is the update reminder due at now, snoozed or not.
func (a *App) updateDueLocked(now time.Time) (stale.Kind, int) {
	if !a.updatesEnabled() {
		return stale.None, 0
	}
	w := a.settings.Watch
	if w.Newer != "" && !update.Newer(w.Newer, a.version) {
		w.Newer = ""
	}
	// With daily checks turned off, not checking is the user's choice.
	return w.Due(now, a.updateFailed && a.settings.AutoUpdate)
}

// staleUpdateLocked is the reminder to show; ordinary says the update card
// already shows.
func (a *App) staleUpdateLocked(now time.Time, ordinary bool) *staleUpdateView {
	kind, days := a.updateDueLocked(now)
	if kind == stale.None || ordinary || a.settings.Watch.Snoozed(now) {
		return nil
	}
	v := &staleUpdateView{Busy: a.updater.cancel != nil}
	switch a.updater.state {
	case "checking":
		v.Status = a.t.F("update_checking")
	case "error":
		v.Status = a.updater.err
	}
	n := int64(days)
	if kind == stale.NoCheck {
		v.Text, v.Check = a.t.Quantity("stale_nocheck", n, n), true
		return v
	}
	v.Text = a.t.Quantity("stale_behind", n, n, a.settings.Watch.Newer)
	if managed := managedBy(); managed != "" {
		v.Text += "\n" + a.t.F("update_managed_"+managed, a.settings.Watch.Newer)
	} else {
		v.Update = true
	}
	return v
}

// checkedLocked records the outcome of an update check.
func (a *App) checkedLocked(offer *update.Offer, err error) {
	a.updateFailed = err != nil
	if err != nil {
		return
	}
	newer := ""
	if offer != nil {
		newer = offer.Version
	}
	a.settings.Watch.Checked(a.now(), newer)
	if newer != "" {
		a.seenUpdateLocked(newer)
	}
	a.saveSettings()
}

// updateFromReminder shows the update card again and moves the update on.
func (a *App) updateFromReminder() error {
	a.mu.Lock()
	if !a.updatesEnabled() || a.updater.state == "installing" {
		a.mu.Unlock()
		return nil
	}
	a.settings.DismissedUpdate = ""
	a.saveSettings()
	offered, fetched := a.updater.offer != nil, a.updater.archive != ""
	if !offered && a.updater.cancel == nil {
		// After a restart only the version is known: look the release up first.
		a.downloadAfterCheck = true
		a.beginCheckLocked(a.now())
	}
	a.mu.Unlock()
	if offered && !fetched && managedBy() == "" {
		return a.downloadUpdate()
	}
	a.changed()
	return nil
}

func (a *App) remindLater() {
	a.mu.Lock()
	a.settings.Watch.SnoozedAt = a.now().Unix()
	a.saveSettings()
	a.mu.Unlock()
	a.changed()
}

// staleReportLocked is the reminders for a report: ages in days only.
func (a *App) staleReportLocked(now time.Time) map[string]any {
	ages := []int{}
	for _, s := range a.linkCfg.Subscriptions {
		if !s.Closed {
			ages = append(ages, stale.Days(now, s.LastOK))
		}
	}
	routes := "none"
	if a.staleRoutesLocked(now) != nil {
		routes = "shown"
	}
	out := map[string]any{"routes_refresh_age_days": ages, "routes_notice": routes}
	if !a.updatesEnabled() {
		return out
	}
	w := a.settings.Watch
	if w.Newer != "" {
		out["update_version_age_days"] = stale.Days(now, w.NewerSince)
	}
	out["update_check_age_days"] = stale.Days(now, w.CheckedAt)
	notice := "none"
	if kind, _ := a.updateDueLocked(now); kind != stale.None {
		notice = "hidden"
		if a.staleUpdateLocked(now, a.updateViewLocked().HomeVisible) != nil {
			notice = "shown"
		}
	}
	out["update_notice"] = notice
	return out
}

func (a *App) now() time.Time {
	if a.clock == nil {
		return time.Now()
	}
	return a.clock()
}
