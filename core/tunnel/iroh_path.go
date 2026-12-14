package tunnel

import (
	"bytes"
	"fmt"
	"strings"
	"sync"
	"time"
)

// irohPathPrefix starts the line the helper prints on stderr each time the
// path to its exit changes (scripts/prepare-iroh.py).
const irohPathPrefix = "passage-iroh path "

// irohPathLine is the longest stderr line kept; longer ones are skipped.
const irohPathLine = 512

// irohPathWriter reads the helper's stderr and passes each path line to on.
// Other lines are ignored.
type irohPathWriter struct {
	on   func(string)
	line []byte
	long bool // inside a line that grew past irohPathLine
}

func (w *irohPathWriter) Write(b []byte) (int, error) {
	n := len(b)
	for len(b) > 0 {
		i := bytes.IndexByte(b, '\n')
		part := b
		if i >= 0 {
			part = b[:i]
		}
		if !w.long && len(w.line)+len(part) <= irohPathLine {
			w.line = append(w.line, part...)
		} else {
			w.long, w.line = true, w.line[:0]
		}
		if i < 0 {
			break
		}
		if !w.long {
			if kind, ok := parseIrohPath(string(w.line)); ok {
				w.on(kind)
			}
		}
		w.line, w.long = w.line[:0], false
		b = b[i+1:]
	}
	return n, nil
}

func parseIrohPath(line string) (string, bool) {
	kind, ok := strings.CutPrefix(strings.TrimSuffix(line, "\r"), irohPathPrefix)
	switch {
	case !ok:
		return "", false
	case kind == "direct", kind == "relay", kind == "mixed", kind == "none":
		return kind, true
	}
	return "", false
}

// IrohPathStats is how a direct iroh route's helper reached its exit since
// the router started: seconds on a direct UDP path and through the relay.
// "mixed" (data on both paths) is kept apart; the current helper sends data
// on the relay until a direct path is confirmed, so it does not report it.
// Time relay-only after a failed direct trial counts as relay. It names the
// route only, never an address.
type IrohPathStats struct {
	Path      string `json:"path,omitempty"` // now: direct, relay, mixed, none; empty while the helper is stopped
	DirectS   int64  `json:"direct_s"`
	RelayS    int64  `json:"relay_s"`
	MixedS    int64  `json:"mixed_s,omitempty"`
	DirectPct int    `json:"direct_pct"`
	RelayPct  int    `json:"relay_pct"`
	MixedPct  int    `json:"mixed_pct,omitempty"`
	Changes   int    `json:"changes"` // path changes, including the switch to a relay-only helper
	// RetiredS is the time a replaced helper still carried open streams,
	// next to the current one; the other counters follow the current helper.
	RetiredS int64 `json:"retired_s,omitempty"`
	// RelayOnly is set while the route is in its relay-only phase after a
	// direct trial found no direct path; Fallbacks counts those trials.
	RelayOnly bool   `json:"relay_only,omitempty"`
	Fallbacks int    `json:"fallbacks,omitempty"`
	Line      string `json:"line"` // "iroh route <id>: direct N% / relay M%[ / mixed K%]"
	// LastPath is the last path reported, set only while Path is empty.
	LastPath string `json:"last_path,omitempty"`
}

// irohPaths keeps one route's path times across helper restarts. It has its
// own lock: the helper's output arrives while the client may hold its own.
type irohPaths struct {
	mu             sync.Mutex
	now            func() time.Time
	kind           string
	last           string // last non-empty kind
	since          time.Time
	total          map[string]time.Duration // direct, relay, mixed
	lastDirect     time.Time                // when a direct path last ended
	changes        int
	seen           bool
	fallbacks      int
	relayOnlyUntil time.Time
	relayOnlyNow   bool // a relay-only helper of the direct route runs
	retired        time.Duration
	retiredSince   time.Time // a replaced helper runs since then
}

func (p *irohPaths) clock() time.Time {
	if p.now != nil {
		return p.now()
	}
	return time.Now()
}

// set records a path reported by the helper; "" means the helper stopped.
func (p *irohPaths) set(kind string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.clock()
	p.closeLocked(now)
	if kind != "" && kind != p.kind {
		p.changes++
		p.seen = true
	}
	p.kind, p.since = kind, now
	if kind != "" {
		p.last = kind
	}
}

func (p *irohPaths) closeLocked(now time.Time) {
	if p.since.IsZero() || now.Before(p.since) {
		return
	}
	switch p.kind {
	case "direct", "relay", "mixed":
		if p.total == nil {
			p.total = map[string]time.Duration{}
		}
		p.total[p.kind] += now.Sub(p.since)
		if p.kind == "direct" {
			p.lastDirect = now
		}
	}
}

// directAt is when the route last had a direct path: now while it has one.
func (p *irohPaths) directAt(now time.Time) time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.kind == "direct" {
		return now
	}
	return p.lastDirect
}

// fallback notes the end of a relay-only phase (zero: none); count is set
// for a failed direct trial.
func (p *irohPaths) fallback(until time.Time, count bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if count {
		p.fallbacks++
	}
	p.relayOnlyUntil = until
}

// retiredHelper notes whether a replaced helper still runs.
func (p *irohPaths) retiredHelper(on bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.clock()
	switch {
	case on && p.retiredSince.IsZero():
		p.retiredSince = now
	case !on && !p.retiredSince.IsZero():
		p.retired += now.Sub(p.retiredSince)
		p.retiredSince = time.Time{}
	}
}

func (p *irohPaths) relayOnlyHelper(on bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.relayOnlyNow = on
}

// snapshot is nil until the helper reported a path.
func (p *irohPaths) snapshot(id string) *IrohPathStats {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.seen && p.fallbacks == 0 && p.relayOnlyUntil.IsZero() {
		return nil
	}
	now := p.clock()
	direct, relay, mixed := p.total["direct"], p.total["relay"], p.total["mixed"]
	if !p.since.IsZero() && !now.Before(p.since) {
		switch p.kind {
		case "direct":
			direct += now.Sub(p.since)
		case "relay":
			relay += now.Sub(p.since)
		case "mixed":
			mixed += now.Sub(p.since)
		}
	}
	retired := p.retired
	if !p.retiredSince.IsZero() && now.After(p.retiredSince) {
		retired += now.Sub(p.retiredSince)
	}
	s := &IrohPathStats{RetiredS: int64(retired / time.Second), Path: p.kind, DirectS: int64(direct / time.Second), RelayS: int64(relay / time.Second), MixedS: int64(mixed / time.Second),
		Changes: p.changes, RelayOnly: p.relayOnlyNow || now.Before(p.relayOnlyUntil), Fallbacks: p.fallbacks}
	if total := direct + relay + mixed; total > 0 {
		pct := func(d time.Duration) int { return int((d*100 + total/2) / total) }
		s.DirectPct, s.MixedPct = pct(direct), pct(mixed)
		if over := s.DirectPct + s.MixedPct - 100; over > 0 {
			if s.DirectPct >= s.MixedPct {
				s.DirectPct -= over
			} else {
				s.MixedPct -= over
			}
		}
		s.RelayPct = 100 - s.DirectPct - s.MixedPct
	}
	if p.kind == "" {
		s.LastPath = p.last
	}
	s.Line = fmt.Sprintf("iroh route %s: direct %d%% / relay %d%%", id, s.DirectPct, s.RelayPct)
	if s.MixedPct > 0 {
		s.Line += fmt.Sprintf(" / mixed %d%%", s.MixedPct)
	}
	return s
}
