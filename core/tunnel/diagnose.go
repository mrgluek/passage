package tunnel

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Diagnosis is one network test: every target checked on every way.
type Diagnosis struct {
	Time   time.Time    `json:"time"`
	Ways   []string     `json:"ways"` // column names: direct, each strategy, each tunnel route
	Rows   []DiagRow    `json:"rows"`
	Routes []string     `json:"routes"` // set-up routes
	Checks []RouteCheck `json:"checks,omitempty"`
	// IrohPaths has "iroh route <id>: direct N% / relay M%" for each iroh
	// route whose helper reported its path.
	IrohPaths []string `json:"iroh_paths,omitempty"`
	// RelayPaths has one status line for each turn-v2 route: paths up, rate,
	// resent share, credential age bucket and the provider's last outcome.
	RelayPaths []string `json:"relay_paths,omitempty"`
	// SitesNotTested counts listed sites beyond diagSiteRows.
	SitesNotTested int `json:"sites_not_tested,omitempty"`
	// OwnNotTested counts the user's own sites beyond diagOwnRows.
	OwnNotTested int `json:"own_sites_not_tested,omitempty"`
	// Stopped: DiagnoseExtended was cancelled, the results are incomplete.
	Stopped bool `json:"stopped,omitempty"`
}

// DiagRow is one target's results, in the order of Diagnosis.Ways.
type DiagRow struct {
	Target  string       `json:"target"`
	Kind    string       `json:"kind"` // relay, canary, reference, telegram, site or ladder
	Results []DiagResult `json:"results"`
	// Ladder is set on "ladder" rows only.
	Ladder *LadderResult `json:"ladder,omitempty"`
	// Site is a listed site's number (Target is then "site #N (via)"), Via
	// its kind. Host is its name, for the user's own screen only: it never
	// goes into JSON or a report.
	Site int    `json:"site,omitempty"`
	Via  string `json:"via,omitempty"`
	Host string `json:"-"`
	// Own: one of the user's sites, numbered on its own ("own site #N").
	Own bool `json:"own,omitempty"`
}

// diagSiteRows caps the listed sites a network test checks, and diagOwnRows
// the user's own sites, which come after them.
const (
	diagSiteRows = 16
	diagOwnRows  = 16
)

// DiagResult is one check: OK with the time it took, or the error.
type DiagResult struct {
	OK    bool   `json:"ok"`
	MS    int64  `json:"ms,omitempty"`
	KB    int    `json:"kb,omitempty"` // data received, for checks that read data
	Error string `json:"error,omitempty"`
	Skip  bool   `json:"skip,omitempty"` // the way doesn't apply here
}

// diagTelegramDCs are the data centers the test checks.
var diagTelegramDCs = []string{telegramDCs[1], telegramDCs[3]}

// Diagnose checks every relay, canary and two Telegram data centers
// directly, with each smart strategy and through the tunnel, all at once.
// It is the user's own test, so it runs whether or not a route needs it.
func (t *Tunnel) Diagnose(ctx context.Context) Diagnosis {
	d, _ := t.diagnose(ctx)
	return d
}

// diagnose is Diagnose plus the direct and route paths it tested.
func (t *Tunnel) diagnose(ctx context.Context) (Diagnosis, []ladderPath) {
	type target struct {
		addr, kind string
		site       *siteEntry // a listed site: addr is its label, the name stays here
	}
	ipv6 := t.hasIPv6Route()
	t.mu.Lock()
	var targets []target
	names := make([]string, 0, len(t.relays))
	for n := range t.relays {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		for _, hp := range t.targetsLocked(t.relays[n]) {
			targets = append(targets, target{addr: hp, kind: "relay"})
		}
	}
	for _, c := range t.cfg.Canaries {
		targets = append(targets, target{addr: c, kind: "canary"})
	}
	for _, r := range t.cfg.References {
		targets = append(targets, target{addr: r, kind: "reference"})
	}
	for _, dc := range diagTelegramDCs {
		targets = append(targets, target{addr: dc, kind: "telegram"})
	}
	sites := diagSiteOrder(t.diagSitesLocked())
	own, ownNotTested := t.diagOwnSitesLocked()
	strategies := t.strategies
	var tunnels []tunnelWay
	pool, _ := t.client.(*routePool)
	if pool != nil {
		tunnels = pool.ways()
	} else if dial := t.ways[RouteTunnel].dial; dial != nil {
		tunnels = []tunnelWay{{name: "soar", kind: "soar", dial: dial, ipv6: t.cfg.TunnelIPv6}}
	}
	direct, directMT := t.probeTLS, t.probeMT
	directDial := t.ways[RouteDirect].dial
	via := t.smartProbe
	if via == nil {
		via = probeTLSVia
	}
	routes := t.routes()
	reference := referenceName(t.cfg.References)
	t.mu.Unlock()

	picked, siteAddrs, notTested := t.diagPickSites(sites, own)
	sites = picked
	for _, e := range sites {
		targets = append(targets, target{addr: e.label(), kind: "site", site: e})
	}

	d := Diagnosis{Time: time.Now().UTC(), Ways: []string{"direct"}, Routes: routes, SitesNotTested: notTested, OwnNotTested: ownNotTested}
	for _, s := range strategies {
		d.Ways = append(d.Ways, s.name)
	}
	tunnelCol := len(d.Ways)
	for _, w := range tunnels {
		d.Ways = append(d.Ways, w.name)
	}
	otherCol, otherName := -1, diagOtherName(t.cfg)
	if len(sites) > 0 {
		otherCol = len(d.Ways)
		d.Ways = append(d.Ways, diagOtherNameCol)
	}
	d.Rows = make([]DiagRow, len(targets))
	var wg sync.WaitGroup
	t.prepareWays(ctx, tunnels, &wg)
	for i, tg := range targets {
		d.Rows[i] = DiagRow{Target: tg.addr, Kind: tg.kind, Results: make([]DiagResult, len(d.Ways))}
		if tg.site != nil {
			d.Rows[i].Site, d.Rows[i].Via, d.Rows[i].Own = tg.site.num, tg.site.via(), tg.site.own
		}
		check := func(col int, timeout time.Duration, f func(context.Context) error) {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if k := col - tunnelCol; k >= 0 && k < len(tunnels) {
					tunnels[k].await(ctx)
				}
				cctx, cancel := context.WithTimeout(ctx, timeout)
				defer cancel()
				start := time.Now()
				err := f(cctx)
				r := DiagResult{OK: err == nil, MS: time.Since(start).Milliseconds()}
				if err != nil {
					r.MS, r.Error = 0, shortError(err)
				}
				d.Rows[i].Results[col] = r
			}()
		}
		if tg.site != nil {
			t.diagSite(ctx, &d.Rows[i], tg.site, siteAddrs[tg.site], strategies, tunnels, tunnelCol, otherCol, otherName, directDial, &wg, check)
			continue
		}
		if otherCol >= 0 {
			d.Rows[i].Results[otherCol] = DiagResult{Skip: true}
		}
		host, _, _ := net.SplitHostPort(tg.addr)
		telegram := tg.kind == "telegram"
		skipDirect := !ipv6 && isIPv6Address(tg.addr)
		if skipDirect {
			d.Rows[i].Results[0] = DiagResult{Skip: true}
		} else if telegram {
			check(0, probeTimeout, func(c context.Context) error { return directMT(c, tg.addr) })
		} else {
			check(0, probeTimeout, func(c context.Context) error { return direct(c, tg.addr, host) })
		}
		for j, s := range strategies {
			if telegram || skipDirect {
				d.Rows[i].Results[1+j] = DiagResult{Skip: true}
				continue
			}
			check(1+j, probeTimeout, func(c context.Context) error { return via(c, s.dial, tg.addr, host) })
		}
		for k, w := range tunnels {
			col := tunnelCol + k
			if isIPv6Address(tg.addr) && !w.ipv6 {
				d.Rows[i].Results[col] = DiagResult{Skip: true}
			} else if telegram {
				check(col, diagRouteTimeout, func(c context.Context) error { return probeMTProtoVia(c, w.dial, tg.addr) })
			} else {
				check(col, diagRouteTimeout, func(c context.Context) error { return probeTLSVia(c, w.dial, tg.addr, host) })
			}
		}
	}
	data := dataTargets(d.Rows)
	for _, w := range tunnels {
		if w.server.addr == "" {
			continue
		}
		i := len(d.Checks)
		d.Checks = append(d.Checks, RouteCheck{})
		wg.Add(1)
		go func() {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			server := w.server
			server.other = reference
			d.Checks[i] = checkRoute(cctx, w.name, server, w.dial, data)
			d.Checks[i].Exit = w.exit
		}()
	}
	wg.Wait()
	if pool != nil {
		d.IrohPaths = pool.irohPathLines()
		d.RelayPaths = pool.turnPathLines()
	}
	t.log.add("network test: %d targets, %d ways", len(d.Rows), len(d.Ways))
	paths := []ladderPath{{col: 0, name: "direct", dial: directDial, ipv6: ipv6}}
	for k, w := range tunnels {
		paths = append(paths, ladderPath{col: tunnelCol + k, name: w.name, dial: w.dial, ipv6: w.ipv6, dns: w.kind == "soar"})
	}
	return d, paths
}

// dataTargets lists where the data stage can fetch from, those on port 443
// first, then Telegram.
func dataTargets(rows []DiagRow) []dataTarget {
	var page, other, telegram []dataTarget
	for i := range rows {
		r := &rows[i] // site rows are still being filled in: read Kind and Target only
		_, port, _ := net.SplitHostPort(r.Target)
		switch {
		case r.Kind == "site":
			// Not an address; the data stage never fetches from a listed site.
		case r.Kind == "telegram":
			telegram = append(telegram, dataTarget{r.Target, true})
		case port == "443":
			page = append(page, dataTarget{r.Target, false})
		default:
			other = append(other, dataTarget{r.Target, false})
		}
	}
	return slices.Concat(page, other, telegram)
}

// shortError keeps the part of an error a person can act on.
func shortError(err error) string {
	var stall *dataStall
	var route *routeFailure
	switch {
	case errors.As(err, &stall):
		return stall.Error()
	case errors.As(err, &route):
		return route.Error() // already short and without addresses
	case errors.Is(err, errSiteDoT):
		return "dot failed"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case strings.Contains(err.Error(), "connection refused"), strings.Contains(err.Error(), "actively refused"):
		return "refused"
	case strings.Contains(err.Error(), "connection reset"), strings.Contains(err.Error(), "forcibly closed"):
		return "reset"
	case strings.Contains(err.Error(), "i/o timeout"):
		return "timeout"
	case strings.Contains(err.Error(), "no such host"):
		return "no such host"
	case probeReachable(err):
		return "answered, untrusted chain"
	case strings.Contains(err.Error(), "certificate"):
		return "bad certificate"
	}
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i >= 0 {
		s = s[i+2:]
	}
	if len(s) > 40 {
		s = s[:40]
	}
	return s
}

// diagSitesLocked lists every site of the subscriptions' lists in number order.
func (t *Tunnel) diagSitesLocked() []*siteEntry {
	if t.sites == nil || t.browserLn == nil {
		return nil // no browser port (Android in this release): no site rows
	}
	out := make([]*siteEntry, 0, len(t.sites.entries))
	for _, e := range t.sites.entries {
		if !e.own {
			out = append(out, e)
		}
	}
	slices.SortFunc(out, func(a, b *siteEntry) int { return a.num - b.num })
	return out
}

// diagOwnSitesLocked is the own sites a network test checks: the first
// diagOwnRows in the user's order that no subscription covers. notTested
// counts the rest of those.
func (t *Tunnel) diagOwnSitesLocked() (own []*siteEntry, notTested int) {
	if t.sites == nil || t.browserLn == nil {
		return nil, 0
	}
	for _, e := range t.sites.entries {
		if e.own {
			own = append(own, e)
		}
	}
	slices.SortFunc(own, func(a, b *siteEntry) int { return a.num - b.num })
	if len(own) > diagOwnRows {
		own, notTested = own[:diagOwnRows], len(own)-diagOwnRows
	}
	return own, notTested
}

// diagSite checks a listed site on the ways its kind allows: the name is
// resolved as site connections resolve it (DoT for direct and smart; the
// exit resolves on the tunnel), and each way must carry data, not only a
// handshake. A bare name without an address is tried with "www.". The
// network's own ways run one after another, so a site does not get a burst
// of hellos at once; the tunnel routes run beside them.
func (t *Tunnel) diagSite(ctx context.Context, row *DiagRow, e *siteEntry, pre siteAddr, strategies []strategy, tunnels []tunnelWay, tunnelCol, otherCol int, otherName string,
	directDial dialFunc, wg *sync.WaitGroup, check func(int, time.Duration, func(context.Context) error)) {
	probe := t.siteDataProbe
	if probe == nil {
		probe = probeData
	}
	other := t.siteOtherProbe
	if other == nil {
		other = probeOtherName
	}
	res := row.Results
	wg.Add(1)
	go func() {
		defer wg.Done()
		host, addr, err := pre.host, pre.addr, pre.err
		if pre.noAddress() {
			row.Host = e.name
			res[0] = DiagResult{Error: "no address"}
			for i := 1; i < len(res); i++ {
				res[i] = DiagResult{Skip: true}
			}
			return
		}
		row.Host = host
		ip, _, _ := net.SplitHostPort(addr)
		// An error text may quote the name or address: the report gets neither.
		masked := func(err error) string {
			m := shortError(err)
			for _, x := range []string{host, e.name, ip} {
				if x != "" {
					m = strings.ReplaceAll(m, x, "site")
				}
			}
			return m
		}
		for k, w := range tunnels {
			if !e.tunnel {
				res[tunnelCol+k] = DiagResult{Skip: true}
				continue
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				w.await(ctx)
				c, cancel := context.WithTimeout(ctx, 2*sitePerProbe)
				defer cancel()
				start := time.Now()
				n, err := probe(c, w.dial, net.JoinHostPort(host, "443"), host)
				r := DiagResult{OK: err == nil, MS: time.Since(start).Milliseconds(), KB: n / 1024}
				if err != nil {
					r.MS, r.Error = 0, masked(err)
				}
				res[tunnelCol+k] = r
			}()
		}
		one := func(col int, f func(context.Context) (int, error)) {
			if err != nil {
				res[col] = DiagResult{Error: masked(err)}
				return
			}
			c, cancel := context.WithTimeout(ctx, sitePerProbe)
			start := time.Now()
			n, perr := f(c)
			cancel()
			r := DiagResult{OK: perr == nil, MS: time.Since(start).Milliseconds(), KB: n / 1024}
			if perr != nil {
				r.MS, r.Error = 0, masked(perr)
			}
			res[col] = r
		}
		ways := append([]strategy{{"direct", directDial}}, strategies...)
		for col, s := range ways {
			if s.dial == nil || e.only { // a tunnel-only site never uses these ways
				res[col] = DiagResult{Skip: true}
				continue
			}
			one(col, func(c context.Context) (int, error) { return probe(c, s.dial, addr, host) })
		}
		if otherName == "" || e.only {
			res[otherCol] = DiagResult{Skip: true}
			return
		}
		one(otherCol, func(c context.Context) (int, error) { return 0, other(c, directDial, addr, otherName) })
	}()
}

// diagRouteTimeout bounds one check of a target through a route.
var diagRouteTimeout = 15 * time.Second

// prepareWays starts preparing the relay routes. Their checks wait for it and
// only then start their own time: a relay route asks for credentials before
// its first connection, and routes that share a guest ask in turn. The wait
// leaves time for one check before ctx ends; the other routes do not wait.
func (t *Tunnel) prepareWays(ctx context.Context, ways []tunnelWay, wg *sync.WaitGroup) {
	for k := range ways {
		w := &ways[k]
		if w.prepare == nil {
			continue
		}
		w.ready = make(chan struct{})
		prepare, ready, name := w.prepare, w.ready, w.name
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer close(ready)
			pctx, cancel := ctx, context.CancelFunc(func() {})
			if end, ok := ctx.Deadline(); ok {
				pctx, cancel = context.WithDeadline(ctx, end.Add(-diagRouteTimeout))
			}
			defer cancel()
			start := time.Now()
			prepare(pctx)
			if waited := time.Since(start); waited >= time.Second {
				t.log.add("relay route %s: network test waited %d s for credentials", name, int(waited.Seconds()))
			}
		}()
	}
}

// sitePerProbe bounds one check of a listed site on one way. A site's
// network ways run in turn: direct, each strategy and the other-name check,
// so a test takes at most about (2 + strategies) * sitePerProbe.
var sitePerProbe = 6 * time.Second

// diagOtherNameCol is the column of the other-name check.
const diagOtherNameCol = "other name"

// diagOtherName is the first reference or canary target's name, "" if none.
func diagOtherName(cfg Config) string {
	for _, hp := range append(slices.Clone(cfg.References), cfg.Canaries...) {
		if h, _, err := net.SplitHostPort(hp); err == nil && net.ParseIP(h) == nil && h != "" {
			return h
		}
	}
	return ""
}

// probeOtherName asks the site's address for a handshake with another
// name, one of the configured reference or canary targets. Any answer from
// the server counts; no answer is "silent".
func probeOtherName(ctx context.Context, dial dialFunc, addr, name string) error {
	if dial == nil || name == "" {
		return errors.New("no direct way")
	}
	c, err := dial(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	defer c.Close()
	tc := tls.Client(c, &tls.Config{ServerName: name, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
	err = tc.HandshakeContext(ctx)
	var alert tls.AlertError
	if err == nil || errors.As(err, &alert) || strings.Contains(err.Error(), "remote error") {
		return nil // the server answered
	}
	if errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "timeout") {
		return errors.New("silent")
	}
	return err
}

// siteAddr is a listed site's name and address as the test resolved them.
type siteAddr struct {
	host, addr string
	err        error
}

func (a siteAddr) noAddress() bool { return a.err != nil && noAddress(a.err) }

// diagSiteOrder puts the first host of every subscription group first, in
// group order, then the other hosts by number, so that every group gets
// a row before any group gets a second one.
func diagSiteOrder(all []*siteEntry) []*siteEntry {
	seen := map[int]bool{}
	var first, rest []*siteEntry
	for _, e := range all { // all is in number order
		if !seen[e.group] {
			seen[e.group] = true
			first = append(first, e)
		} else {
			rest = append(rest, e)
		}
	}
	slices.SortStableFunc(first, func(a, b *siteEntry) int { return a.group - b.group })
	return append(first, rest...)
}

// diagPickSites resolves the sites in order and picks up to diagSiteRows
// that have an address. A site with no address at all gets its row but
// does not use up the cap; at most diagSiteRows of those are looked at
// beyond it. notTested counts the sites left out. own is resolved along
// with them and picked whole, after them.
func (t *Tunnel) diagPickSites(order, own []*siteEntry) (picked []*siteEntry, addrs map[*siteEntry]siteAddr, notTested int) {
	listed := min(len(order), 2*diagSiteRows)
	cand := append(slices.Clone(order[:listed]), own...)
	res := make([]siteAddr, len(cand))
	var wg sync.WaitGroup
	for i, e := range cand {
		wg.Add(1)
		go func() {
			defer wg.Done()
			h, a, err := t.diagSiteAddr(e)
			res[i] = siteAddr{h, a, err}
		}()
	}
	wg.Wait()
	addrs = map[*siteEntry]siteAddr{}
	counted, used := 0, 0
	for i, e := range cand[:listed] {
		if counted == diagSiteRows {
			break
		}
		used = i + 1
		picked = append(picked, e)
		addrs[e] = res[i]
		if !res[i].noAddress() {
			counted++
		}
	}
	for i, e := range own {
		picked = append(picked, e)
		addrs[e] = res[listed+i]
	}
	return picked, addrs, len(order) - used
}

// diagSiteAddr resolves a listed site for the test, with "www." when the
// bare name has no address. A tunnel-only site is not resolved here.
func (t *Tunnel) diagSiteAddr(e *siteEntry) (host, addr string, err error) {
	if e.only { // the exit resolves it; the device never sees the name
		return e.name, "", nil
	}
	ctx, cancel := context.WithTimeout(t.ctx, 2*pinnedDoTLimit)
	defer cancel()
	for _, h := range []string{e.name, "www." + e.name} {
		var addrs []string
		addrs, err = t.siteResolver().lookup(ctx, h, !e.tunnel)
		if err == nil {
			if addrs = addrsIPv4First(addrs); len(addrs) > 0 {
				return h, net.JoinHostPort(addrs[0], "443"), nil
			}
			err = errNoAddress
		}
		if !noAddress(err) {
			return e.name, "", err
		}
	}
	return e.name, "", err
}

var errNoAddress = errors.New("no addresses")

// noAddress: the name exists nowhere (an answer, not a failed lookup).
func noAddress(err error) bool {
	var dnsErr *net.DNSError
	return errors.Is(err, errNoAddress) || errors.As(err, &dnsErr) && dnsErr.IsNotFound
}

// siteDataWait bounds the data part of a site check; siteDataLimit is
// what counts as data flowing.
var siteDataWait = 8 * time.Second

const siteDataLimit = 64 << 10

// dataStall is a check that got a handshake but not the data.
type dataStall struct{ got int }

func (e *dataStall) Error() string {
	if e.got == 0 {
		return "no data"
	}
	return fmt.Sprintf("stall %dKB", (e.got+1023)/1024)
}

// probeData opens TLS through dial, asks for "/" and reads: ok when
// siteDataLimit arrives or the reply ends, a dataStall when it stops short.
// It returns the bytes received. The request carries filler headers of
// about 24 KB; a server that refuses them (any error status, or a close
// without a reply) is asked again with a long path instead.
func probeData(ctx context.Context, dial dialFunc, hostport, sni string) (int, error) {
	n, status, sent, err := fetchData(ctx, dial, hostport, sni, true)
	// Some servers answer the filler with 431, 400 or 500, others close or
	// reset the connection without a word.
	var ne net.Error
	closed := sent && n == 0 && err != nil && !(errors.As(err, &ne) && ne.Timeout()) && !errors.As(err, new(*dataStall))
	if status >= 400 || closed {
		n, _, _, err = fetchData(ctx, dial, hostport, sni, false)
	}
	return n, err
}

// fillerHeaders: 6 headers of 4 KB each.
var fillerHeaders = func() string {
	var b strings.Builder
	for i := range 6 {
		fmt.Fprintf(&b, "X-Pad-%d: %s\r\n", i, strings.Repeat("x", 4000))
	}
	return b.String()
}()

// fetchData reports the bytes, the HTTP status and whether the request
// went out (the handshake worked).
func fetchData(ctx context.Context, dial dialFunc, hostport, sni string, filler bool) (int, int, bool, error) {
	c, err := dial(ctx, "tcp", hostport)
	if err != nil {
		return 0, 0, false, err
	}
	defer c.Close()
	tc := tls.Client(c, &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS12, RootCAs: probeRoots, NextProtos: []string{"http/1.1"}})
	if err := tc.HandshakeContext(ctx); err != nil {
		return 0, 0, false, err
	}
	deadline := time.Now().Add(siteDataWait)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	tc.SetDeadline(deadline)
	path, extra := "/", fillerHeaders
	if !filler {
		path, extra = "/?"+strings.Repeat("a", 6000), ""
	}
	if _, err := fmt.Fprintf(tc, "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\n%sConnection: close\r\n\r\n", path, sni, extra); err != nil {
		return 0, 0, true, err
	}
	n, status, err := readData(tc)
	return n, status, true, err
}

// readData reads until siteDataLimit or the end of the reply. It returns
// the bytes read and the HTTP status of the reply, 0 when there is none.
func readData(r io.Reader) (int, int, error) {
	buf := make([]byte, 16<<10)
	got, status := 0, 0
	for got < siteDataLimit {
		n, err := r.Read(buf)
		if got == 0 && n >= 12 && string(buf[:5]) == "HTTP/" {
			status, _ = strconv.Atoi(string(buf[9:12]))
		}
		got += n
		if err == nil {
			continue
		}
		if got >= siteDataLimit || errors.Is(err, io.EOF) && got > 0 {
			return got, status, nil
		}
		var ne net.Error
		if got > 0 || errors.As(err, &ne) && ne.Timeout() {
			return got, status, &dataStall{got}
		}
		return got, status, err
	}
	return got, status, nil
}
