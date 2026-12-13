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

// IrohPathStats is how an iroh route's helper reached its exit since the
// router started: time on a direct UDP path and time through the relay
// ("mixed", a direct address not yet confirmed, counts as relay). It names
// the route only, never an address.
type IrohPathStats struct {
	Path      string `json:"path,omitempty"` // now: direct, relay, mixed, none; empty while the helper is stopped
	DirectS   int64  `json:"direct_s"`
	RelayS    int64  `json:"relay_s"`
	DirectPct int    `json:"direct_pct"`
	RelayPct  int    `json:"relay_pct"`
	Changes   int    `json:"changes"` // path changes reported by the helper
	Line      string `json:"line"`    // "iroh route <id>: direct N% / relay M%"
}

// irohPaths keeps one route's path times across helper restarts. It has its
// own lock: the helper's output arrives while the client may hold its own.
type irohPaths struct {
	mu      sync.Mutex
	now     func() time.Time
	kind    string
	since   time.Time
	direct  time.Duration
	relay   time.Duration
	changes int
	seen    bool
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
}

func (p *irohPaths) closeLocked(now time.Time) {
	if p.since.IsZero() || now.Before(p.since) {
		return
	}
	switch p.kind {
	case "direct":
		p.direct += now.Sub(p.since)
	case "relay", "mixed":
		p.relay += now.Sub(p.since)
	}
}

// snapshot is nil until the helper reported a path.
func (p *irohPaths) snapshot(id string) *IrohPathStats {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.seen {
		return nil
	}
	now := p.clock()
	direct, relay := p.direct, p.relay
	if !p.since.IsZero() && !now.Before(p.since) {
		switch p.kind {
		case "direct":
			direct += now.Sub(p.since)
		case "relay", "mixed":
			relay += now.Sub(p.since)
		}
	}
	s := &IrohPathStats{Path: p.kind, DirectS: int64(direct / time.Second), RelayS: int64(relay / time.Second), Changes: p.changes}
	if total := direct + relay; total > 0 {
		s.DirectPct = int((direct*100 + total/2) / total)
		s.RelayPct = 100 - s.DirectPct
	}
	s.Line = fmt.Sprintf("iroh route %s: direct %d%% / relay %d%%", id, s.DirectPct, s.RelayPct)
	return s
}
