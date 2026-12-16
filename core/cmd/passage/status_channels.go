package main

import (
	"time"

	"github.com/mrgluek/passage/core/internal/statustext"
	"github.com/mrgluek/passage/core/tunnel"
)

type channelDisplay struct {
	shown          map[string]time.Time
	value, pending string
	since          time.Time
}

func (d *channelDisplay) sample(t tr, s tunnel.Status, now time.Time) string {
	next, shown := statustext.ChannelLines(t, s, now, d.shown)
	d.shown = shown
	if d.value == "" {
		d.value = next
	}
	if next != d.pending {
		d.pending, d.since = next, now
	}
	if now.Sub(d.since) >= 10*time.Second {
		d.value = next
	}
	return d.value
}

// limitedLine starts the second line with the network-limited prefix; the
// prefix stands alone when the line is empty. Titles never use it.
func limitedLine(t tr, limited bool, line string) string {
	if !limited {
		return line
	}
	if line == "" {
		return t.F("net_limited")
	}
	return t.F("net_limited") + " · " + line
}

// channelLines is the per-app route lines under the verdict: shown only
// while Passage works with a link and shows no error, as on Android.
func channelLines(h tunnel.Health, lines string, hasLink bool, errText string) string {
	if hasLink && errText == "" && (h.State == "working" || h.State == "limited") {
		return lines
	}
	return ""
}

// statusDetail is the line under the status title: the channels while
// Passage works, nothing otherwise, so the state's own reason shows.
func statusDetail(t tr, h tunnel.Health, lines string) string {
	if lines == "" {
		return ""
	}
	switch h.State {
	case "working":
		return lines
	case "limited":
		return t.F("h_reason_limited") + " " + lines
	}
	return ""
}
