// Package stale holds the rules of the two quiet reminders: routes that were
// not refreshed, and an app that was not updated.
package stale

import "time"

const (
	// RoutesAfter: a subscription whose last successful check is older gets a notice.
	RoutesAfter = 5 * 24 * time.Hour
	// VersionAfter: how long a newer version is known before the reminder.
	VersionAfter = 14 * 24 * time.Hour
	// CheckAfter: how long without a successful update check before saying so.
	CheckAfter = 14 * 24 * time.Hour
	// RemindAfter: how long "remind me later" and the system notification wait.
	RemindAfter = 14 * 24 * time.Hour
	// SleptAfter: a longer gap between two ticks means the device slept.
	SleptAfter = 5 * time.Minute
)

// Days is the whole days from the unix time then to now, or -1 when then is
// unset or later than now (a wrong clock).
func Days(now time.Time, then int64) int {
	age := now.Unix() - then
	if then <= 0 || age < 0 {
		return -1
	}
	return int(age / (24 * 3600))
}

// Slept reports a wall-clock gap since the previous tick that only sleep or a
// clock change explains. A zero last is the first tick.
func Slept(last, now time.Time) bool {
	return !last.IsZero() && now.Round(0).Sub(last.Round(0)) > SleptAfter
}

// Sub is what the rules read of a subscription.
type Sub struct {
	ID, Name  string
	Closed    bool
	LastOK    int64
	LastTry   int64
	LastError string
}

func (s Sub) failed() bool {
	switch s.LastError {
	case "", "unchanged", "collision":
		return false
	}
	return true
}

// Overdue is a subscription to tell the user about.
type Overdue struct {
	ID, Name string
	Days     int
}

// Routes remembers where this run started, so that only a check made since
// then counts. The zero value counts every stored check: call Start first.
type Routes struct {
	since int64
	tries map[string]int64
}

// Start is the start of the app, the return of the network or a wake up.
func (r *Routes) Start(now time.Time, subs []Sub) {
	r.since = now.Unix()
	r.tries = make(map[string]int64, len(subs))
	for _, s := range subs {
		r.tries[s.ID] = s.LastTry
	}
}

// Overdue lists the subscriptions whose last successful check is older than
// RoutesAfter and whose check since Start failed.
func (r Routes) Overdue(now time.Time, subs []Sub) []Overdue {
	var out []Overdue
	for _, s := range subs {
		tried := s.LastTry >= r.since && s.LastTry != r.tries[s.ID]
		if s.Closed || !tried || !s.failed() || s.LastOK <= 0 || now.Unix()-s.LastOK <= int64(RoutesAfter/time.Second) {
			continue
		}
		out = append(out, Overdue{s.ID, s.Name, Days(now, s.LastOK)})
	}
	return out
}

// Update is the persisted state of the update reminder.
type Update struct {
	// App is the installed version the state belongs to.
	App string `json:"app,omitempty"`
	// Newer is the newest version seen, NewerSince when any newer one was
	// first seen: a further release does not restart the count.
	Newer      string `json:"newer,omitempty"`
	NewerSince int64  `json:"newer_since,omitempty"`
	// CheckedAt is the last successful check; WatchSince stands in for it
	// until there is one.
	CheckedAt  int64 `json:"checked,omitempty"`
	WatchSince int64 `json:"watch_since,omitempty"`
	SnoozedAt  int64 `json:"snoozed,omitempty"`
}

// Start binds the state to the installed version; updating clears the count.
// It reports whether the state changed.
func (u *Update) Start(app string, now time.Time) bool {
	if u.App == app && u.WatchSince != 0 {
		return false
	}
	*u = Update{App: app, CheckedAt: u.CheckedAt, WatchSince: now.Unix()}
	return true
}

// Checked records a successful check; newer is empty when this is the latest.
func (u *Update) Checked(now time.Time, newer string) {
	u.CheckedAt, u.Newer = now.Unix(), newer
	switch {
	case newer == "":
		u.NewerSince, u.SnoozedAt = 0, 0
	case u.NewerSince == 0:
		u.NewerSince = now.Unix()
	}
}

// Kind is which update reminder is due.
type Kind int

const (
	None    Kind = iota
	Behind       // a newer version has been known for VersionAfter
	NoCheck      // no successful check for CheckAfter
)

// Due is the reminder due now and its age in days, snoozed or not. failed
// says that a check made since the start has failed.
func (u Update) Due(now time.Time, failed bool) (Kind, int) {
	if u.Newer != "" {
		if d := Days(now, u.NewerSince); d >= int(VersionAfter/(24*time.Hour)) {
			return Behind, d
		}
	}
	if d := Days(now, max(u.CheckedAt, u.WatchSince)); failed && d >= int(CheckAfter/(24*time.Hour)) {
		return NoCheck, d
	}
	return None, 0
}

// Snoozed reports that the user asked to be reminded later.
func (u Update) Snoozed(now time.Time) bool {
	return u.SnoozedAt != 0 && now.Unix()-u.SnoozedAt < int64(RemindAfter/time.Second)
}
