package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"time"
)

// Listed sites' names are resolved over DNS-over-TLS for direct and smart
// attempts. The tunnel's exit resolves on its own.
const (
	siteDNSFor     = 2 * time.Minute  // a found answer (the TTL is not available here)
	siteDNSFailFor = 30 * time.Second // no answer: the next connection does not wait again
	siteDNSMax     = 512
)

// siteAddrMin is the least time one of several addresses gets.
const siteAddrMin = time.Second

// siteSystemMin is the least time the system-resolver fallback gets, even
// when the caller's time ran out while DoT and DoH were still being tried.
const siteSystemMin = time.Second

// errSiteDoT: DoT gave no answer for a listed site.
var errSiteDoT = errors.New("DoT lookup failed")

// errSiteTunnelOnly: a tunnel-only site while the tunnel is off or has no route.
var errSiteTunnelOnly = errors.New("tunnel only: no tunnel")

type siteAnswer struct {
	addrs []string
	err   error
	until time.Time
}

type siteLookup struct {
	done  chan struct{}
	addrs []string
	err   error
}

type siteDNS struct {
	dot    lookupFunc
	doh    lookupFunc
	system lookupFunc
	now    func() time.Time

	// ownDot and ownDoH are the publisher's servers. When set they are asked
	// first, alone, for ownShare; the public ones only if they gave nothing.
	ownDot, ownDoH lookupFunc
	// private reports a name of one of the user's own sites: those servers
	// are skipped for it.
	private func(host string) bool

	// onFallback is told when a name went to the system resolver: what the
	// encrypted servers did, and what the system resolver then answered.
	onFallback func(host string, tried []dnsAttempt, sys fallbackResult)

	mu     sync.Mutex
	cache  map[string]siteAnswer
	flight map[string]*siteLookup
}

// siteOwnShare is the time the publisher's own servers get before the public
// ones are asked.
var siteOwnShare = pinnedDoTLimit / 2

// siteServers are the encrypted servers for site names, in the order asked:
// the config's own first (cfg.DoT, cfg.DoH), then the built-in public ones
// (the first DoT servers of the resolver list, builtinDoH) without any the
// config already names.
type siteServers struct {
	ownDoT, pubDoT []dotServer
	ownDoH, pubDoH []dohServer
}

func serversFor(cfg Config) siteServers {
	s := siteServers{ownDoT: dotServersOf(cfg.DoT, true), ownDoH: ownDoH(cfg.DoH)}
	for _, d := range dotServersOf(dotServers(cfg.Effective()), false) {
		if !slices.ContainsFunc(s.ownDoT, func(o dotServer) bool { return o.Addr == d.Addr }) {
			s.pubDoT = append(s.pubDoT, d)
		}
	}
	for _, d := range builtinDoH {
		if !slices.ContainsFunc(s.ownDoH, func(o dohServer) bool { return o.URL == d.URL }) {
			s.pubDoH = append(s.pubDoH, d)
		}
	}
	return s
}

func newSiteDNS(cfg Config, now func() time.Time) *siteDNS {
	s := serversFor(cfg)
	dot := func(list []dotServer) lookupFunc {
		if len(list) == 0 {
			return nil
		}
		return func(ctx context.Context, host string) ([]string, error) { return dotSiteLookup(ctx, host, list) }
	}
	doh := func(list []dohServer) lookupFunc {
		if len(list) == 0 {
			return nil
		}
		return func(ctx context.Context, host string) ([]string, error) { return dohLookup(ctx, host, list) }
	}
	return &siteDNS{
		private: ownNames(cfg),
		dot:     dot(s.pubDoT), doh: doh(s.pubDoH), ownDot: dot(s.ownDoT), ownDoH: doh(s.ownDoH),
		system: net.DefaultResolver.LookupHost,
		now:    now,
	}
}

// ownNames reports the names that belong to an own site: the closest listed
// entry decides, so an own parent domain leaves a subscription's site alone.
func ownNames(cfg Config) func(string) bool {
	sites := newSiteSet(cfg.siteGroupsInOrder())
	sites.addOwn(cfg.OwnSites, 0)
	return func(host string) bool {
		e := sites.match(host)
		return e != nil && e.own
	}
}

// lookup resolves host over DoT. Without an answer, fallback allows the
// system resolver, except after an authenticated "no such name".
func (d *siteDNS) lookup(ctx context.Context, host string, fallback bool) ([]string, error) {
	addrs, err := d.dotCached(ctx, host)
	if err == nil {
		return addrs, nil
	}
	var dnsErr *net.DNSError
	if !fallback || errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return nil, fmt.Errorf("%w: %w", errSiteDoT, err)
	}
	start := time.Now()
	sctx := ctx
	if dl, ok := ctx.Deadline(); ctx.Err() != nil || ok && time.Until(dl) < siteSystemMin {
		var cancel context.CancelFunc
		sctx, cancel = context.WithTimeout(context.WithoutCancel(ctx), siteSystemMin)
		defer cancel()
	}
	addrs, serr := d.system(sctx, host)
	if d.onFallback != nil {
		d.onFallback(host, attemptsOf(err), fallbackResult{n: len(addrs), err: serr, ms: time.Since(start).Milliseconds()})
	}
	return addrs, serr
}

// fallbackResult is what the system resolver gave after the encrypted ones did not.
type fallbackResult struct {
	n   int
	err error
	ms  int64
}

// reset drops the cached answers, e.g. after a network change.
func (d *siteDNS) reset() {
	d.mu.Lock()
	d.cache = nil
	d.mu.Unlock()
}

func (d *siteDNS) dotCached(ctx context.Context, host string) ([]string, error) {
	d.mu.Lock()
	now := d.now()
	if a, ok := d.cache[host]; ok && now.Before(a.until) {
		d.mu.Unlock()
		return a.addrs, a.err
	}
	call, ok := d.flight[host]
	if !ok {
		call = &siteLookup{done: make(chan struct{})}
		if d.flight == nil {
			d.flight = map[string]*siteLookup{}
		}
		d.flight[host] = call
		go d.run(host, call)
	}
	d.mu.Unlock()
	select {
	case <-call.done:
		return call.addrs, call.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// run does one lookup for everyone waiting on host. It has its own deadline,
// so a waiter that gives up does not cancel it for the others.
func (d *siteDNS) run(host string, call *siteLookup) {
	ctx, cancel := context.WithTimeout(context.Background(), pinnedDoTLimit)
	addrs, err := d.encrypted(ctx, host)
	cancel()
	if err == nil && len(addrs) == 0 {
		err = errors.New("no addresses")
	}
	call.addrs, call.err = addrs, err
	d.mu.Lock()
	ttl := siteDNSFor
	if err != nil {
		ttl = siteDNSFailFor
	}
	if d.cache == nil || len(d.cache) >= siteDNSMax {
		d.cache = map[string]siteAnswer{}
	}
	d.cache[host] = siteAnswer{addrs, err, d.now().Add(ttl)}
	delete(d.flight, host)
	d.mu.Unlock()
	close(call.done)
}

// encrypted asks the own servers (if any), then the public ones. Within a
// tier DoT and DoH run at once and the first answer with addresses wins; an
// authenticated "no such name" ends the search.
func (d *siteDNS) encrypted(ctx context.Context, host string) ([]string, error) {
	var traces []dnsAttempt
	// The subscription's own servers are not asked about the user's sites.
	if (d.ownDot != nil || d.ownDoH != nil) && (d.private == nil || !d.private(host)) {
		octx, cancel := context.WithTimeout(ctx, siteOwnShare)
		addrs, err := raceLookups(octx, host, d.ownDot, d.ownDoH)
		cancel()
		if len(addrs) > 0 || isNotFound(err) {
			return addrs, err
		}
		traces = attemptsOf(err)
	}
	addrs, err := raceLookups(ctx, host, d.dot, d.doh)
	if err == nil && (len(addrs) > 0 || len(traces) == 0) {
		return addrs, nil
	}
	if err == nil { // the public tier is empty: keep what the own servers did
		err = errors.New("no addresses")
	}
	if len(traces) > 0 {
		return nil, &lookupTrace{append(traces, attemptsOf(err)...), err}
	}
	return nil, err
}

func isNotFound(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}

// raceLookups runs the non-nil lookups at once and returns the first answer
// with addresses, or the first not-found answer, or all attempts of the failure.
func raceLookups(ctx context.Context, host string, fs ...lookupFunc) ([]string, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type res struct {
		addrs []string
		err   error
	}
	ch := make(chan res, len(fs))
	n := 0
	for _, f := range fs {
		if f == nil {
			continue
		}
		n++
		go func() {
			a, err := f(ctx, host)
			ch <- res{a, err}
		}()
	}
	var attempts []dnsAttempt
	var last error
	for range n {
		r := <-ch
		if r.err == nil && len(r.addrs) > 0 || r.err != nil && isNotFound(r.err) {
			return r.addrs, r.err
		}
		attempts = append(attempts, attemptsOf(r.err)...)
		if r.err != nil || last == nil {
			last = r.err
		}
	}
	if last == nil {
		return nil, nil
	}
	if len(attempts) > 0 {
		return nil, &lookupTrace{attempts, last}
	}
	return nil, last
}

// newSiteResolver builds the resolver from the config and logs its
// system-resolver fallbacks.
func (t *Tunnel) newSiteResolver() *siteDNS {
	d := newSiteDNS(t.cfg, t.timeNow)
	d.onFallback = t.noteSiteFallback
	return d
}

func (t *Tunnel) siteResolver() *siteDNS {
	t.siteDNSMu.Lock()
	defer t.siteDNSMu.Unlock()
	if t.siteDNS == nil {
		t.siteDNS, t.siteDNSBuilt = t.newSiteResolver(), true
	}
	return t.siteDNS
}

// rebuildSiteResolver makes the site-name resolver again from the config,
// after a network change, so its server list is read anew and nothing cached
// from the old network is kept. A resolver set by a test stays as it is.
func (t *Tunnel) rebuildSiteResolver() {
	t.siteDNSMu.Lock()
	defer t.siteDNSMu.Unlock()
	if t.siteDNS == nil || t.siteDNSBuilt {
		t.siteDNS, t.siteDNSBuilt = t.newSiteResolver(), true
	} else {
		t.siteDNS.reset()
	}
}

// noteSiteFallback logs that a listed name went to the system resolver (clear
// text) after DoT and DoH gave nothing: per attempt the server, stage, result
// and time, then what the system resolver answered. At most once in
// lookupLogEvery for a name, and not more than one line in siteFallbackGap.
func (t *Tunnel) noteSiteFallback(host string, tried []dnsAttempt, sys fallbackResult) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.timeNow()
	if now.Sub(t.siteFallbackAt) < siteFallbackGap {
		return
	}
	if at, ok := t.siteFallbackNames[host]; ok && now.Sub(at) < lookupLogEvery {
		return
	}
	if t.siteFallbackNames == nil || len(t.siteFallbackNames) >= siteDNSMax {
		t.siteFallbackNames = map[string]time.Time{}
	}
	t.siteFallbackNames[host], t.siteFallbackAt = now, now
	label := "site"
	if e := t.sites.match(host); e != nil {
		label = e.label()
	}
	t.log.addAt(now, "dns: %s: %s", label, fallbackLine(tried, sys))
}

const siteFallbackGap = 5 * time.Second

// fallbackLine: "DoT/DoH no answer [dot 77.88.8.8:853 handshake timeout 1500ms; ...]; system answered 2 addresses in 31ms".
func fallbackLine(tried []dnsAttempt, sys fallbackResult) string {
	parts := make([]string, 0, len(tried))
	for _, a := range tried {
		parts = append(parts, a.String())
	}
	line := "name fell back to the system resolver"
	if len(parts) > 0 {
		line += " after " + strings.Join(parts, "; ")
	}
	if sys.err != nil {
		return fmt.Sprintf("%s; system failed %s %dms", line, classifyDNSErr2(sys.err), sys.ms)
	}
	return fmt.Sprintf("%s; system answered %d addresses %dms", line, sys.n, sys.ms)
}

// classifyDNSErr2 names a system resolver failure: Go reports SERVFAIL as
// "server misbehaving".
func classifyDNSErr2(err error) string {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		switch {
		case dnsErr.IsNotFound:
			return "NXDOMAIN"
		case dnsErr.IsTimeout:
			return "timeout"
		case strings.Contains(dnsErr.Err, "misbehaving"):
			return "SERVFAIL"
		}
	}
	return classifyDNSErr(err)
}

// resolvedSiteDial wraps a direct or smart dial: the name is resolved over
// DoT and the addresses are dialed in turn. The browser does TLS itself, so
// its SNI and Host stay as they are.
func (t *Tunnel) resolvedSiteDial(dial dialFunc, fallback bool) dialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil || net.ParseIP(host) != nil {
			return dial(ctx, network, addr)
		}
		addrs, err := t.siteResolver().lookup(ctx, host, fallback)
		if err != nil {
			return nil, err
		}
		var last error
		list := addrsIPv4First(addrs)
		for i, ip := range list {
			// Each address gets its share of the time left, so one that
			// never answers does not use it all; the last gets the rest.
			actx, cancel := ctx, context.CancelFunc(func() {})
			if dl, ok := ctx.Deadline(); ok && i < len(list)-1 {
				actx, cancel = context.WithTimeout(ctx, max(time.Until(dl)/time.Duration(len(list)-i), siteAddrMin))
			}
			c, err := dial(actx, network, net.JoinHostPort(ip, port))
			cancel()
			if err == nil {
				return c, nil
			}
			last = err
			if ctx.Err() != nil {
				break
			}
		}
		if last == nil {
			last = errNoAddress
		}
		return nil, last
	}
}

// addrsIPv4First keeps the order within each family, IPv4 first: many networks
// have no working IPv6, and a hanging attempt would use the route's time.
func addrsIPv4First(addrs []string) []string {
	out := make([]string, 0, len(addrs))
	for _, v6 := range []bool{false, true} {
		for _, a := range addrs {
			if ip := net.ParseIP(a); ip != nil && (ip.To4() == nil) == v6 {
				out = append(out, a)
			}
		}
	}
	return out
}
