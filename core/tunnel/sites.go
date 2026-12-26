package tunnel

import (
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	links "github.com/mrgluek/passage-link/link"
)

// SiteGroup lists hosts for browsers and the kind of route that may carry them.
type SiteGroup = links.SiteGroup

// siteBadFor is how long a route that failed or stalled for a site is tried last.
const siteBadFor = 10 * time.Minute

// siteKinds are the group kinds this release understands, weakest first: a
// host listed in several kinds keeps the last one, so tunnel-only beats tunnel
// beats smart, and groups sort in this order.
var siteKinds = []string{links.SiteViaSmart, links.SiteViaTunnel, links.SiteViaTunnelOnly}

// cleanSites keeps the groups this release understands, drops invalid hosts
// and gives every host one kind (see siteKinds). The result has at most one
// group per kind, hosts sorted.
func cleanSites(groups []SiteGroup) []SiteGroup {
	kinds := map[string]string{}
	for _, g := range groups {
		if !slices.Contains(siteKinds, g.Via) {
			continue
		}
		for _, h := range g.Hosts {
			h = strings.ToLower(strings.TrimSuffix(h, "."))
			if links.ValidateSiteHost(h) != nil {
				continue
			}
			if slices.Index(siteKinds, g.Via) > slices.Index(siteKinds, kinds[h]) {
				kinds[h] = g.Via
			}
		}
	}
	var out []SiteGroup
	for _, via := range siteKinds {
		var hosts []string
		for h, v := range kinds {
			if v == via {
				hosts = append(hosts, h)
			}
		}
		if len(hosts) > 0 {
			sort.Strings(hosts)
			out = append(out, SiteGroup{Via: via, Hosts: hosts})
		}
	}
	return out
}

func sameSites(a, b []SiteGroup) bool {
	return slices.EqualFunc(a, b, func(x, y SiteGroup) bool { return x.Via == y.Via && slices.Equal(x.Hosts, y.Hosts) })
}

// SiteGroups merges the groups of Config.Sites and every subscription.
func (c Config) SiteGroups() []SiteGroup {
	return cleanSites(c.siteGroupsInOrder())
}

// SiteCount is the number of listed hosts, each counted once.
func (c Config) SiteCount() int {
	n := 0
	for _, g := range c.SiteGroups() {
		n += len(g.Hosts)
	}
	return n + len(c.activeOwnSites())
}

// NumberedSite is a listed host with its number in reports ("site #N").
type NumberedSite struct {
	Num  int    `json:"num"`
	Host string `json:"host"`
}

// NumberedSiteGroup is one kind of the numbered list.
type NumberedSiteGroup struct {
	Via   string         `json:"via"`
	Sites []NumberedSite `json:"sites"`
}

// NumberedSites lists the hosts by kind (smart, tunnel, tunnel-only), then
// the own sites, each with the number reports use. For the local window only.
func (c Config) NumberedSites() []NumberedSiteGroup {
	s := newSiteSet(c.siteGroupsInOrder())
	var out []NumberedSiteGroup
	for _, via := range siteKinds {
		g := NumberedSiteGroup{Via: via}
		for _, h := range s.hosts {
			if e := s.entries[h]; e.via() == via {
				g.Sites = append(g.Sites, NumberedSite{Num: e.num, Host: h})
			}
		}
		if len(g.Sites) > 0 {
			sort.Slice(g.Sites, func(i, j int) bool { return g.Sites[i].Num < g.Sites[j].Num })
			out = append(out, g)
		}
	}
	own := NumberedSiteGroup{Via: SiteViaOwn}
	for _, r := range c.OwnSiteRows() {
		if !r.Listed {
			own.Sites = append(own.Sites, NumberedSite{Num: r.Num, Host: r.Name})
		}
	}
	if len(own.Sites) > 0 {
		out = append(out, own)
	}
	return out
}

// siteGroupsInOrder is the groups as stored, before the merge across
// subscriptions; the site numbers follow this order.
func (c Config) siteGroupsInOrder() []SiteGroup {
	all := slices.Clone(c.Sites)
	for _, s := range c.Subscriptions {
		all = append(all, s.Sites...)
	}
	return all
}

// numberSites gives each entry its place in the merged list, in the order
// of the stored groups (a subscription's are smart, tunnel, then tunnel-only, hosts
// sorted), counting each host once. Reports and logs name a
// site by this number, which the subscription's author can map back and
// nobody else can.
func (s *siteSet) numberSites(ordered []SiteGroup) {
	for _, e := range s.entries {
		e.num = 0
	}
	n := 0
	for gi, g := range ordered {
		for _, h := range g.Hosts {
			h = strings.ToLower(strings.TrimSuffix(h, "."))
			if e := s.entries[h]; e != nil && e.num == 0 {
				n++
				e.num, e.group = n, gi
			}
		}
	}
}

// via names the entry's kind.
func (e *siteEntry) via() string {
	switch {
	case e.only:
		return links.SiteViaTunnelOnly
	case e.tunnel:
		return links.SiteViaTunnel
	}
	return links.SiteViaSmart
}

// label names the entry in reports and logs: "site #3 (smart)", or
// "own site #3 (smart)" for one of the user's.
func (e *siteEntry) label() string {
	if e.own {
		return "own site #" + strconv.Itoa(e.num) + " (" + e.via() + ")"
	}
	return "site #" + strconv.Itoa(e.num) + " (" + e.via() + ")"
}

// siteEntry is one listed host. The routes that failed for it are remembered
// here only: site connections never touch the groups' route state.
type siteEntry struct {
	name   string // the listed host
	num    int    // 1-based place in the merged list, in stored order
	group  int    // the subscription group the host is first listed in
	tunnel bool
	only   bool // tunnel-only: the tunnel is the only way, never direct or smart
	own    bool // one of the user's own sites: never the tunnel
	mu     sync.Mutex
	last   string // the last result of an own site, for the user's screen
	bad    [numRoutes]time.Time
	// badStrategy: smart strategies that got no reply for this site lately.
	badStrategy map[string]time.Time
	rated       map[string]time.Time // strategy+outcome -> when counted in the rating
	win         siteWin              // the route that carried the last connection
	// tunnelOnly: a tunnel site whose direct or smart way stalled goes
	// straight to the tunnel until then.
	tunnelOnly time.Time
	lastStall  time.Time // the last early stall on direct or smart

	// Subdomains covered by this entry keep their own memory in child
	// entries, so what failed for one host does not decide for the others.
	hosts map[string]*siteEntry
	used  time.Time // the last connection of a child, for eviction

	parent *siteEntry // a child's listed entry
	// kin is the route that last carried this entry or one of its children;
	// a new child starts from it while it is fresh. RAM only.
	kin siteWin
}

const (
	// siteHostsMax bounds the hosts remembered per entry; the least recently
	// used one goes first.
	siteHostsMax = 256
	// siteHostIdle drops a host's memory after this long without a connection;
	// it outlasts the longest mark (siteTunnelOnlyFor).
	siteHostIdle = siteTunnelOnlyFor + time.Hour
)

// forHost returns the entry whose memory belongs to host: the entry itself
// for the listed host, else a child with the same kind and group.
func (e *siteEntry) forHost(host string, now time.Time) *siteEntry {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == e.name || host == "" {
		return e
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if k := e.hosts[host]; k != nil && now.Sub(k.used) < siteHostIdle {
		k.used = now
		return k
	}
	if e.hosts == nil {
		e.hosts = map[string]*siteEntry{}
	}
	if len(e.hosts) >= siteHostsMax {
		oldest, at := "", time.Time{}
		for h, k := range e.hosts {
			if now.Sub(k.used) >= siteHostIdle {
				delete(e.hosts, h)
			} else if oldest == "" || k.used.Before(at) {
				oldest, at = h, k.used
			}
		}
		if len(e.hosts) >= siteHostsMax {
			delete(e.hosts, oldest)
		}
	}
	k := &siteEntry{name: e.name, num: e.num, group: e.group, tunnel: e.tunnel, only: e.only, own: e.own, used: now, parent: e}
	if now.Before(e.kin.until) {
		k.win = e.kin // a new host of a listed domain tries what worked for its kin first
	}
	e.hosts[host] = k
	return k
}

// noteEarlyStall records an early stall and reports whether another one
// came less than siteBadFor before it.
func (e *siteEntry) noteEarlyStall(now time.Time) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	again := !e.lastStall.IsZero() && now.Sub(e.lastStall) < siteBadFor
	e.lastStall = now
	return again
}

// siteTunnelOnlyFor is how long a tunnel site skips direct and smart after
// an early stall on one of them: the stall repeats on every new connection.
const siteTunnelOnlyFor = 24 * time.Hour

// useTunnelOnly starts the tunnel-only period; it reports whether it was new.
func (e *siteEntry) useTunnelOnly(now time.Time) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	fresh := !now.Before(e.tunnelOnly)
	e.tunnelOnly = now.Add(siteTunnelOnlyFor)
	return fresh
}

func (e *siteEntry) tunnelOnlyNow(now time.Time) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return now.Before(e.tunnelOnly)
}

// siteWinFor is how long the route (and exit) that last carried a site is
// tried first, before the others. RAM only; a failure of that route for the
// host drops it at once, and a network change drops all of it.
const siteWinFor = 60 * time.Minute

type siteWin struct {
	route    Route
	exit     string // the tunnel route's ID, for the tunnel
	strategy string // the smart strategy, for smart
	until    time.Time
}

// winner returns the remembered route while it is fresh.
func (e *siteEntry) winner(now time.Time) (siteWin, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.win, now.Before(e.win.until)
}

func (e *siteEntry) remember(r Route, exit string, now time.Time, strategy ...string) {
	e.mu.Lock()
	e.win = siteWin{route: r, exit: exit, until: now.Add(siteWinFor)}
	if len(strategy) > 0 {
		e.win.strategy = strategy[0]
	}
	win, parent := e.win, e.parent
	if parent == nil {
		e.kin = win
	}
	e.mu.Unlock()
	if parent != nil {
		parent.mu.Lock()
		parent.kin = win
		parent.mu.Unlock()
	}
}

func (e *siteEntry) strategyBadUntil(name string) time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.badStrategy[name]
}

func (e *siteEntry) markStrategyBad(name string, until time.Time) {
	e.mu.Lock()
	if e.badStrategy == nil {
		e.badStrategy = map[string]time.Time{}
	}
	e.badStrategy[name] = until
	e.mu.Unlock()
	e.dropMemory(func(w siteWin) bool { return !w.until.IsZero() && w.route == RouteSmart && w.strategy == name })
}

// dropMemory clears the remembered winner and the kin of this entry and of
// its listed entry when same says they are the failed one: a route that
// failed for a host must not stay preferred for its sibling hosts.
func (e *siteEntry) dropMemory(same func(siteWin) bool) {
	apply := func(k *siteEntry) {
		k.mu.Lock()
		if same(k.win) {
			k.win = siteWin{}
		}
		if same(k.kin) {
			k.kin = siteWin{}
		}
		k.mu.Unlock()
	}
	apply(e)
	if e.parent != nil {
		apply(e.parent)
	}
}

// forgetExit drops what is remembered about the tunnel route exit.
func (e *siteEntry) forgetExit(exit string) {
	if exit == "" {
		return
	}
	e.dropMemory(func(w siteWin) bool { return !w.until.IsZero() && w.route == RouteTunnel && w.exit == exit })
}

// forget drops the remembered winner, and the kin that is the same.
func (e *siteEntry) forget() {
	e.mu.Lock()
	old := e.win
	e.win = siteWin{}
	e.mu.Unlock()
	if !old.until.IsZero() {
		e.dropMemory(func(w siteWin) bool {
			return !w.until.IsZero() && w.route == old.route && w.exit == old.exit && w.strategy == old.strategy
		})
	}
}

func (e *siteEntry) badUntil(r Route) time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.bad[r]
}

func (e *siteEntry) markBad(r Route, until time.Time) {
	e.mu.Lock()
	e.bad[r] = until
	if r == RouteTunnel {
		e.tunnelOnly = time.Time{} // the tunnel fails too: back to every way
	}
	e.mu.Unlock()
	e.dropMemory(func(w siteWin) bool { return !w.until.IsZero() && w.route == r })
}

func (e *siteEntry) clear(r Route) {
	e.mu.Lock()
	e.bad[r] = time.Time{}
	e.mu.Unlock()
}

type siteSet struct {
	entries map[string]*siteEntry
	hosts   []string // sorted, for the PAC
}

func newSiteSet(groups []SiteGroup) *siteSet {
	s := &siteSet{entries: map[string]*siteEntry{}}
	for _, g := range cleanSites(groups) {
		for _, h := range g.Hosts {
			s.entries[h] = &siteEntry{name: h, tunnel: g.Via != links.SiteViaSmart, only: g.Via == links.SiteViaTunnelOnly}
			s.hosts = append(s.hosts, h)
		}
	}
	sort.Strings(s.hosts)
	s.numberSites(groups)
	return s
}

// onlyHosts lists the tunnel-only hosts, sorted.
func (s *siteSet) onlyHosts() []string {
	var out []string
	for _, h := range s.hosts {
		if s.entries[h].only {
			out = append(out, h)
		}
	}
	return out
}

// resetMemory drops every remembered winner and bad route, after a network
// change: what failed on the old network may work on the new one.
func (s *siteSet) resetMemory() {
	if s == nil {
		return
	}
	for _, e := range s.entries {
		e.mu.Lock()
		e.win, e.kin, e.bad, e.badStrategy, e.tunnelOnly, e.lastStall = siteWin{}, siteWin{}, [numRoutes]time.Time{}, nil, time.Time{}, time.Time{}
		e.hosts, e.rated, e.last = nil, nil, ""
		e.mu.Unlock()
	}
}

// match finds the entry covering host: the host itself or a parent domain,
// never a bare top-level name. One map lookup per label.
func (s *siteSet) match(host string) *siteEntry {
	if s == nil || len(s.entries) == 0 {
		return nil
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if len(host) > 253 {
		return nil
	}
	for {
		if e := s.entries[host]; e != nil {
			return e
		}
		i := strings.IndexByte(host, '.')
		if i < 0 {
			return nil
		}
		host = host[i+1:]
	}
}
