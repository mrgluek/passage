package statustext

import (
	"strconv"
	"strings"

	"github.com/mrgluek/passage/core/tunnel"
)

// The extended diagnostics in plain words, shared by the desktop, Android and
// passage-cli. Nothing here names a server.

// LadderLines is the extended part of d, a title and a line per path; nil
// when d is a usual test.
func LadderLines(t Tr, d tunnel.Diagnosis) []string {
	var paths []string
	for _, r := range d.Rows {
		if r.Ladder != nil {
			paths = append(paths, ladderPath(t, r.Ladder.Way)+": "+ladderOutcome(t, *r.Ladder))
		}
	}
	switch d.LadderNote {
	case "":
	case tunnel.LadderNotConfigured:
		paths = append(paths, t.F("ladder_not_configured"))
	case tunnel.LadderBadURL:
		paths = append(paths, t.F("ladder_bad_url"))
	default:
		paths = append(paths, d.LadderNote)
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
	return t.F("ladder_progress", ladderPath(t, p.Way), ladderSize(t, p.Size), p.Path, p.Paths)
}

func ladderPath(t Tr, way string) string {
	if way == "direct" {
		return t.F("ladder_direct")
	}
	return RouteLabel(t, way)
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
	switch {
	case l.Stop == tunnel.LadderStopDNS:
		return t.F("ladder_dns")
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
		return partly("ladder_passed_budget", "ladder_budget")
	case l.Passed == 0 || len(l.Steps) == 0:
		return t.F("ladder_cancelled")
	}
	seconds := strconv.FormatFloat(float64(l.Steps[len(l.Steps)-1].MS)/1000, 'f', 1, 64)
	return t.F("ladder_all", passed, strings.Replace(seconds, ".", t.F("ladder_decimal"), 1))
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
	if s.Bytes > 0 && (s.Error == "stall" || s.Error == "cut" || s.Error == "slow") {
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
