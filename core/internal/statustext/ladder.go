package statustext

import (
	"strconv"
	"strings"

	"github.com/mrgluek/passage/core/tunnel"
)

// The extended diagnostics in plain words, shared by the desktop, Android and
// passage-cli. Nothing here names a server.

// Sources appear by their labels only.

// LadderLines is the extended part of d: a title, then per path and source
// what passed and, on a second line, how long each step took; nil when d is a
// usual test.
func LadderLines(t Tr, d tunnel.Diagnosis) []string {
	var paths []string
	for _, r := range d.Rows {
		if r.Ladder != nil {
			entry := ladderName(t, r.Ladder.Way, r.Ladder.Source) + ": " + ladderOutcome(t, *r.Ladder)
			if steps := ladderTimes(t, *r.Ladder); steps != "" {
				entry += "\n" + steps
			}
			paths = append(paths, entry)
		}
	}
	if d.Stopped {
		paths = append(paths, t.F("ladder_stopped"))
	}
	if len(paths) == 0 {
		return nil
	}
	return append([]string{t.F("ladder_title")}, paths...)
}

// LadderProgressText is what a running extended test is doing.
func LadderProgressText(t Tr, p tunnel.LadderProgress) string {
	if p.Size == 0 {
		return t.F("ladder_usual")
	}
	return t.F("ladder_progress", ladderName(t, p.Way, p.Source), ladderSize(t, p.Size), p.Path, p.Paths)
}

// LadderInfo is what the extended test does and costs, from the sources and
// routes there are.
func LadderInfo(t Tr, p tunnel.LadderPlan) string {
	if len(p.Sources) == 0 {
		return ""
	}
	var sizes []string
	for _, n := range tunnel.LadderSizes() {
		sizes = append(sizes, ladderSize(t, n))
	}
	last := len(sizes) - 1
	lines := []string{
		t.F("ladder_info", strings.Join(sizes[:last], ", ")+t.F("channel_and")+sizes[last]),
		t.F("ladder_info_direct", strings.Join(p.Sources, ", ")),
	}
	if p.Routes > 0 {
		lines = append(lines, t.F("ladder_info_routes", p.Routes, p.Sources[0]))
	}
	lines = append(lines, t.F("ladder_info_traffic", ladderTraffic(p.Bytes)))
	if p.Capped {
		lines = append(lines, t.F("ladder_info_capped", ladderTraffic(tunnel.LadderLimit())))
	}
	return strings.Join(lines, "\n")
}

// LadderConfirm is asked before a run: metered says the system calls the
// network metered.
func LadderConfirm(t Tr, p tunnel.LadderPlan, metered bool) string {
	key := "ladder_confirm"
	if metered {
		key = "ladder_confirm_metered"
	}
	return t.F(key, ladderTraffic(p.Bytes))
}

// ladderTraffic is bytes in whole megabytes of a data plan, rounded up.
func ladderTraffic(bytes int) int { return (bytes + 999_999) / 1_000_000 }

func ladderName(t Tr, way, source string) string {
	name := t.F("ladder_direct")
	if way != "direct" {
		name = RouteLabel(t, way)
	}
	return t.F("ladder_source", name, source)
}

func ladderOutcome(t Tr, l tunnel.LadderResult) string {
	passed := ladderSize(t, l.Passed)
	// partly is "passed this much, then that", or just "that".
	partly := func(some, none string) string {
		if l.Passed > 0 {
			return t.F(some, passed)
		}
		return t.F(none)
	}
	var left []string
	for _, n := range l.Left {
		left = append(left, ladderSize(t, n))
	}
	switch {
	case l.Stop == tunnel.LadderStopDNS:
		return t.F("ladder_dns")
	case l.Stop == tunnel.LadderStopDenied:
		return t.F("ladder_denied")
	case l.Failed > 0 && len(l.Steps) > 0:
		reason := ladderReason(t, l.Steps[len(l.Steps)-1])
		if l.Passed > 0 {
			return t.F("ladder_failed_after", passed, ladderSize(t, l.Failed), reason)
		}
		return t.F("ladder_failed", ladderSize(t, l.Failed), reason)
	case l.Stop == tunnel.LadderStopCancelled:
		return partly("ladder_passed_cancelled", "ladder_cancelled")
	case l.Stop == tunnel.LadderStopUnavailable:
		return partly("ladder_passed_unavailable", "ladder_unavailable")
	case l.Stop == tunnel.LadderStopBudget:
		limit := ladderTraffic(tunnel.LadderLimit())
		if l.Passed > 0 {
			return t.F("ladder_passed_budget", passed, strings.Join(left, ", "), limit)
		}
		return t.F("ladder_budget", strings.Join(left, ", "), limit)
	case l.Passed == 0 || len(l.Steps) == 0:
		return t.F("ladder_cancelled")
	}
	return t.F("ladder_all", passed)
}

// ladderTimes is how long each passed step took, with the speed of the large
// ones.
func ladderTimes(t Tr, l tunnel.LadderResult) string {
	var steps []string
	for _, s := range l.Steps {
		if !s.OK {
			continue
		}
		seconds := strings.Replace(strconv.FormatFloat(float64(s.MS)/1000, 'f', 1, 64), ".", t.F("ladder_decimal"), 1)
		if s.KBps > 0 {
			steps = append(steps, t.F("ladder_step_rate", ladderSize(t, s.Size), seconds, s.KBps))
		} else {
			steps = append(steps, t.F("ladder_step", ladderSize(t, s.Size), seconds))
		}
	}
	return strings.Join(steps, "; ")
}

// ladderReason is a step's failure class in words.
func ladderReason(t Tr, s tunnel.LadderStep) string {
	key := map[string]string{
		"timeout":         "ladder_timeout",
		"refused":         "ladder_refused",
		"reset":           "ladder_reset",
		"bad certificate": "ladder_certificate",
		"no such host":    "ladder_no_host",
		"stall":           "ladder_stall",
		"cut":             "ladder_cut",
		"slow":            "ladder_slow",
		"size":            "ladder_size_wrong",
	}[s.Error]
	var reason string
	switch status, http := strings.CutPrefix(s.Error, "http "); {
	case key != "":
		reason = t.F(key)
	case http:
		reason = t.F("ladder_http", status)
	case s.Stage != "":
		reason = t.F("ladder_no_connection", s.Error)
	default:
		reason = s.Error
	}
	if s.Bytes > 0 { // what arrived before it stopped
		return t.F("ladder_received", reason, ladderSize(t, s.Bytes))
	}
	return reason
}

func ladderSize(t Tr, n int) string {
	switch {
	case n >= 1<<20 && n%(1<<20) == 0:
		return t.F("ladder_mb", n>>20)
	case n >= 1<<10:
		return t.F("ladder_kb", n>>10)
	}
	return t.F("ladder_bytes", n)
}
