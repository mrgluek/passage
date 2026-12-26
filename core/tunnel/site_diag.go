package tunnel

import (
	"cmp"
	"errors"
	"net"
	"slices"
	"time"
)

// Site failure stages for an exit that refused a destination.
const (
	stageNotAllowed  = "not allowed" // the exit's rules (SOCKS 2)
	stageUnreachable = "unreachable" // the exit could not connect (SOCKS 4-6)
	stageNetwork     = "network"     // the exit has no path to that network (SOCKS 3)
)

func refusalStage(err error) string {
	var r *stagedRefusal
	switch {
	case errors.As(err, &r):
		return r.stage
	case errors.Is(err, errNetworkUnreachable):
		return stageNetwork
	case errors.Is(err, errDestinationUnreachable):
		return stageUnreachable
	}
	return stageNotAllowed
}

// stagedRefusal keeps what an exit answered on a pool refusal that no longer
// says it. It is for diagnostics only: errors.Is sees the wrapped error.
type stagedRefusal struct {
	error
	stage string
}

func (r *stagedRefusal) Unwrap() error { return r.error }

const refusalStagesMax = 256

// noteRefusalStage remembers the last answer of an exit about address.
func (p *routePool) noteRefusalStage(address string, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.refusedStage == nil || len(p.refusedStage) >= refusalStagesMax {
		p.refusedStage = map[string]string{}
	}
	p.refusedStage[address] = refusalStage(err)
}

// stageRefusal adds the remembered answer to a refusal of address.
func (p *routePool) stageRefusal(address string, err error) error {
	if !errors.Is(err, errDestinationRefused) {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if stage := p.refusedStage[address]; stage != "" {
		return &stagedRefusal{err, stage}
	}
	return err
}

// wayName is the way of a site connection in log lines: smart with its
// strategy, the tunnel with the route that carries c.
func wayName(w siteWay, c net.Conn) string {
	if w.route == RouteTunnel {
		if id := routeIDOf(c); id != "" {
			return "tunnel:" + id
		}
	}
	return w.String()
}

// statWay is wayName for the site group statistics, which count routes and
// not strategies.
func statWay(w siteWay, c net.Conn) string {
	w.strategy = ""
	return wayName(w, c)
}

// siteStatsMax bounds the rows of the site group statistics.
const siteStatsMax = 128

type siteStatKey struct {
	group int
	via   string
	route string
}

// SiteRouteStats counts, since the app started, the connections to the sites
// of one group of the site list on one route. Groups are numbers only.
type SiteRouteStats struct {
	Group    int    `json:"group"` // 1-based place of the group in the stored list
	Via      string `json:"via"`   // smart, tunnel, tunnel-only or own (group 0)
	Route    string `json:"route"` // direct, smart, tunnel or tunnel:<route id>
	Attempts int64  `json:"attempts,omitempty"`
	Wins     int64  `json:"wins,omitempty"` // the site replied
}

func (t *Tunnel) countSite(entry *siteEntry, route string, attempts, wins int64) {
	l := t.siteDiag()
	l.mu.Lock()
	defer l.mu.Unlock()
	key := siteStatKey{entry.group + 1, entry.via(), route}
	if entry.own {
		key = siteStatKey{0, SiteViaOwn, route}
	}
	s := l.stats[key]
	if s == nil {
		if len(l.stats) >= siteStatsMax {
			return
		}
		s = &SiteRouteStats{Group: key.group, Via: key.via, Route: key.route}
		l.stats[key] = s
	}
	s.Attempts += attempts
	s.Wins += wins
}

// siteExitRuns bounds the runs kept for status. Their times are whole slots
// of siteExitSlot and nothing finer is kept or implied by their order; a
// connection in a run's last slot or the next one extends the run.
const (
	siteExitRuns = 64
	siteExitSlot = 10 * time.Minute
)

// SiteExitRun is a stretch of time in which connections to one listed site
// got their first reply through one tunnel route, so that a complaint's time
// can be matched to an exit. Sites are numbers only, as in the log lines.
type SiteExitRun struct {
	Site        int       `json:"site"`  // "site #N" of the log lines
	Via         string    `json:"via"`   // smart, tunnel or tunnel-only
	Route       string    `json:"route"` // tunnel or tunnel:<route id>
	From        time.Time `json:"from"`  // start of the first slot, UTC
	To          time.Time `json:"to"`    // start of the last slot
	Connections int64     `json:"connections"`
}

// noteSiteExit records that route carried a site's reply at now. The user's
// own sites never use the tunnel and are left out.
func (t *Tunnel) noteSiteExit(entry *siteEntry, route string, now time.Time) {
	if entry.own {
		return
	}
	at := now.UTC().Truncate(siteExitSlot)
	l := t.siteDiag()
	l.mu.Lock()
	defer l.mu.Unlock()
	oldest := 0
	for i := range l.exits {
		r := &l.exits[i]
		if r.Site == entry.num && r.Route == route && at.Sub(r.To) <= siteExitSlot {
			r.To = at
			r.Connections++
			return
		}
		if compareExitRuns(*r, l.exits[oldest]) < 0 {
			oldest = i
		}
	}
	run := SiteExitRun{Site: entry.num, Via: entry.via(), Route: route, From: at, To: at, Connections: 1}
	if len(l.exits) >= siteExitRuns {
		l.exits = slices.Delete(l.exits, oldest, oldest+1)
	}
	l.exits = append(l.exits, run)
}

// siteExits are the runs for status. They are sorted by what they show, not
// by when they started: that order would tell more than the slots do.
func (t *Tunnel) siteExits() []SiteExitRun {
	if t.sites == nil || len(t.sites.entries) == 0 {
		return nil
	}
	l := t.siteDiag()
	l.mu.Lock()
	defer l.mu.Unlock()
	out := slices.Clone(l.exits)
	slices.SortFunc(out, func(a, b SiteExitRun) int {
		return cmp.Or(a.From.Compare(b.From), compareExitRuns(a, b))
	})
	return out
}

// compareExitRuns orders by what a run shows, the one that ended first first.
func compareExitRuns(a, b SiteExitRun) int {
	return cmp.Or(a.To.Compare(b.To), a.From.Compare(b.From), cmp.Compare(a.Site, b.Site), cmp.Compare(a.Route, b.Route))
}

// siteStats are the rows for status, in a fixed order.
func (t *Tunnel) siteStats() []SiteRouteStats {
	if t.sites == nil || len(t.sites.entries) == 0 {
		return nil
	}
	l := t.siteDiag()
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []SiteRouteStats
	for _, s := range l.stats {
		out = append(out, *s)
	}
	slices.SortFunc(out, func(a, b SiteRouteStats) int {
		return cmp.Or(cmp.Compare(a.Group, b.Group), cmp.Compare(a.Via, b.Via), cmp.Compare(a.Route, b.Route))
	})
	return out
}
