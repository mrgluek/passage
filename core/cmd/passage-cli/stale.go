package main

import (
	"encoding/json"
	"os"
	"strings"
	"time"

	"github.com/mrgluek/passage/core/internal/stale"
	"github.com/mrgluek/passage/core/internal/statustext"
	"github.com/mrgluek/passage/core/tunnel"
)

const (
	noticeFileName = "notices.json"
	noticeEvery    = 30 * time.Second
	noticeLogEvery = 24 * time.Hour
)

type noticeState struct {
	RoutesLogged int64 `json:"routes_logged"`
}

// routesNotice follows routes that were not refreshed: printed once a run,
// written to the log file at most once a day.
type routesNotice struct {
	watch   stale.Routes
	last    time.Time
	due     []stale.Overdue
	named   bool // several subscriptions: say which
	printed bool
	path    string // keeps the day of the last log line; "" = this run only
	state   noticeState
}

func newRoutesNotice(path string, now time.Time, cfg tunnel.Config) *routesNotice {
	n := &routesNotice{path: path}
	if b, err := os.ReadFile(path); err == nil {
		json.Unmarshal(b, &n.state)
	}
	var subs []stale.Sub
	for _, s := range cfg.Subscriptions {
		subs = append(subs, stale.Sub{ID: s.ID[:min(8, len(s.ID))], LastTry: s.LastTry})
	}
	n.watch.Start(now, subs)
	return n
}

// observe reports whether the notice is now due on the terminal and in the
// log file.
func (n *routesNotice) observe(now time.Time, status []tunnel.SubscriptionStatus) (terminal, file bool) {
	var subs []stale.Sub
	open := 0
	for _, s := range status {
		subs = append(subs, stale.Sub{ID: s.ID, Name: s.Name, Closed: s.Closed, LastOK: s.LastOK, LastTry: s.LastTry, LastError: s.LastError})
		if !s.Closed {
			open++
		}
	}
	if stale.Slept(n.last, now) {
		n.watch.Start(now, subs)
	}
	n.last = now
	n.due, n.named = n.watch.Overdue(now, subs), open > 1
	if len(n.due) == 0 {
		return false, false
	}
	terminal, n.printed = !n.printed, true
	// A day kept in the future by a wrong clock does not hold the line back.
	if since := now.Unix() - n.state.RoutesLogged; since < 0 || since >= int64(noticeLogEvery/time.Second) {
		file, n.state.RoutesLogged = true, now.Unix()
		if b, err := json.Marshal(n.state); err == nil && n.path != "" {
			replaceFile(n.path, b)
		}
	}
	return terminal, file
}

// days is the oldest refresh age of the subscriptions due, 0 if none is.
func (n *routesNotice) days() int {
	days := 0
	for _, d := range n.due {
		days = max(days, d.Days)
	}
	return days
}

// short is the status row's text, empty when nothing is due.
func (n *routesNotice) short(t statustext.Tr) string {
	if len(n.due) == 0 {
		return ""
	}
	if !n.named {
		days := int64(n.days())
		return t.Quantity("cli_stale_days", days, days)
	}
	var names []string
	for _, d := range n.due {
		names = append(names, t.Quantity("cli_stale_sub", int64(d.Days), d.Name, d.Days))
	}
	return t.F("cli_stale_list", strings.Join(names, ", "))
}

// line is the printed notice.
func (n *routesNotice) line(t statustext.Tr) string {
	return "passage-cli: " + t.F("cli_stale_line", n.short(t))
}

// logLine is the log file's: days only, no names.
func (n *routesNotice) logLine() string {
	return "passage-cli: " + n.daysText(statustext.CLITable("en"))
}

// daysText is the age without names, for anything that goes to the log file.
func (n *routesNotice) daysText(t statustext.Tr) string {
	days := int64(n.days())
	return t.Quantity("cli_stale_days", days, days)
}

// logStatus is the log file's one-line status.
func (n *routesNotice) logStatus(s tunnel.Status, t statustext.Tr, in viewInfo) string {
	in.Stale = ""
	if len(n.due) > 0 {
		in.Stale = n.daysText(t)
	}
	lines := render(s, t, in, viewMode{})
	return "status " + strings.Join(strings.Fields(strings.Join(lines[1:], " | ")), " ")
}
