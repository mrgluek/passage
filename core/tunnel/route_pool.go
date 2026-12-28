package tunnel

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/getlantern/soar"
	links "github.com/mrgluek/passage-link/link"
)

// A route that failed goes behind the others for routeCooldown, so new
// connections don't each wait on it before the backup.
const (
	routeCooldown       = 30 * time.Second
	routeGoneCooldown   = 10 * time.Minute
	routeAttemptTimeout = 8 * time.Second
)

// routeStagger is how long a route gets before the next one starts in
// parallel; the first connection wins and the others are dropped.
var routeStagger = 2 * time.Second

// A destination a route refused is not asked of that route again for
// refusedFor: apps retry at once, and each ask costs the exit work. One the
// exit could not reach is skipped only for unreachableFor. A route that
// merely dropped a site connection before its first byte (it may be a reset
// on the way, not a policy) is skipped for droppedFor. The marks are RAM
// only: a network change clears them, and so does a success on that route.
const (
	refusedFor     = 10 * time.Minute
	unreachableFor = 5 * time.Second
	droppedFor     = 30 * time.Second
)

// A route that answered "network unreachable" for an IPv6 destination (or
// "not allowed" for an IPv6 literal) has no IPv6: it is not sent IPv6
// destinations for ipv6OffFor, or until the network changes.
const ipv6OffFor = 30 * time.Minute

// lazyProbeWindow is how long a normal turn-v2 route stays in background
// dials after it last carried a connection.
const lazyProbeWindow = 15 * time.Minute

type routePool struct {
	log          *eventLog
	onFailure    func()
	clients      []soarClient
	ipv6         []bool
	kinds        []string // route type per client, reported as the connection's via
	uses         []string
	lazy         []bool            // normal turn-v2 routes: left out of background dials until they carried a connection
	lastWin      map[int]time.Time // route index -> last real connection it won
	exits        []string
	ids          []string
	servers      []routeServer
	established  atomic.Bool
	mu           sync.Mutex
	failedUntil  map[int]time.Time
	recent       []routeEventWindow
	lateCloses   map[string]lateClose // destination -> last late close
	lateBursts   map[int]*lateBurst
	lateBurstNet string
	cfg          Config
	memoryConfig func() Config
	network      string
	stalls       map[string]map[int]*hold
	refused      map[string]time.Time // "route index|address" -> until
	refusedStage map[string]string    // last refusal answer per address, for diagnostics
	noIPv6       map[int]time.Time    // route index -> until it is asked for IPv6 again
	demoted      map[int]*routeDemotion
	demotedNet   string           // the network demoted belongs to
	only         string           // a route type or route:<id>; empty tries all
	now          func() time.Time // for tests; nil = time.Now
	badKeys      []string         // ids of routes left out for an exit key that cannot work
}

func newRoutePool(cfg Config) (soarClient, error) {
	p := &routePool{network: networkKey(cfg), cfg: cfg}
	routes := links.Sorted(cfg.Routes)
	if cfg.My != "" {
		// Before link routes of the same priority.
		at := len(routes)
		for i, r := range routes {
			if r.Priority >= myPriority {
				at = i
				break
			}
		}
		routes = slices.Insert(routes, at, links.Route{ID: "my", Type: "my", Priority: myPriority, IPv6: true})
	}
	guests := fileGuests
	if cfg.PrivateDir == "" {
		guests = &guestShares{} // in memory: for this router only
	}
	for _, r := range routes {
		var client soarClient
		var server routeServer
		lazy := false
		// A route that names an exit key never runs without it.
		if links.HasExitFields(r) || links.RequiresExitKey(r) {
			if ok, err := links.ValidateRoute(r); !ok || err != nil {
				continue
			}
			if _, err := exitPublicKey(r.ExitPub); err != nil {
				p.badKeys = append(p.badKeys, r.ID) // the codec checks the length only
				continue
			}
		}
		switch r.Type {
		case "my":
			c, err := newMyClient(cfg.My)
			if err != nil {
				p.Close()
				return nil, err
			}
			client = c
			server.addr, _, _ = parseMy(cfg.My)
		case "soar":
			params, err := links.Params[links.SoarParams](r)
			if err != nil {
				p.Close()
				return nil, err
			}
			c := cfg
			c.Resolvers = params.Resolvers
			resolvers, _ := withoutForeignPrivate(c.Effective(), cfg.SystemResolvers)
			resolvers = ipv4First(resolvers)
			if !hasIPv6Route() {
				resolvers, _ = withoutIPv6(resolvers)
			}
			probe := newIPv6Probe(hasIPv6Route)
			client = newLazySoar(soar.Config{Zone: params.Zone, ServerKey: ed25519.PublicKey(params.Key), Resolvers: resolvers, TCP: "auto", SafeQName: cmp.Or(cfg.SafeQName, soarSafeQName), MaxPathWindow: soarPathWindow, ListenPacket: soarListenPacket(probe), DialTCP: soarDialTCP(probe), StreamOnly: isDoT, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
		case "turn":
			if isTURNV2(r) {
				params, err := links.Params[links.TURNV2Params](r)
				if err != nil {
					continue // an unusable optional route must not take the others down
				}
				c, err := NewTURNV2Client(params, r.ExitPub, TURNV2Options{Dir: cfg.PrivateDir, guests: guests, Network: networkKey(cfg), Log: func(s string) {
					if p.log != nil {
						p.log.add("relay route %s: %s", r.ID, s)
					}
				}})
				if err != nil {
					continue
				}
				if r.Use == "" && !r.Normal {
					r.Use = "reserve" // leans on a third party: tried only when nothing else is pending
				}
				lazy = r.Use == "" && r.Normal
				client = c
				server = routeServer{received: c.received} // no TLS server to probe: the network test has no stage for it
				break
			}
			params, err := links.Params[links.TURNParams](r)
			if err != nil {
				p.Close()
				return nil, err
			}
			c, err := NewTURNClient(params, r.ExitPub)
			if err != nil {
				p.Close()
				return nil, err
			}
			client = c
			server = turnServer(params, r.ExitPub, c)
		case "http":
			params, err := links.Params[links.HTTPParams](r)
			if err != nil {
				p.Close()
				return nil, err
			}
			c, err := NewHTTPClient(params, r.ExitPub)
			if err != nil {
				p.Close()
				return nil, err
			}
			c.setResolvers(cfg.Effective())
			client = c
			server = httpServer(params, r.ExitPub, c)
		case "wss":
			if supported, err := links.ValidateRoute(r); err != nil || !supported {
				p.Close()
				if err == nil {
					err = errors.New("unsupported WSS wire")
				}
				return nil, err
			}
			params, err := links.Params[links.WSSParams](r)
			if err != nil {
				p.Close()
				return nil, err
			}
			c, err := NewWSSClient(params, r.ExitPub)
			if err != nil {
				p.Close()
				return nil, err
			}
			c.setResolvers(cfg.Effective())
			client = c
			server = wssServer(params, r.ExitPub, c)
		case "iroh":
			restarted := "iroh helper " + r.ID
			client = &irohClient{route: r, binary: cfg.IrohBinary, dir: cfg.PrivateDir, dns: cfg.SystemResolvers,
				now: p.clock, onIdle: func(now time.Time) {
					if p.log != nil {
						p.log.addAt(now, "iroh helper stopped: idle")
					}
				}, onRestart: func(now time.Time) {
					if p.log != nil {
						p.log.addAt(now, "%s", historyLine(historyTransition{prefix: "restarted", unit: restarted, reason: "no answer"}))
					}
				}}
			if r.Direct {
				ic, id := client.(*irohClient), r.ID
				ic.paths = &irohPaths{now: p.clock}
				ic.onFallback = func(now time.Time) {
					if p.log != nil {
						p.log.addAt(now, "iroh route %s: no direct path, relay only for %d min", id, int(irohRelayOnlyFor.Minutes()))
					}
				}
			}
			if params, err := links.Params[links.IrohParams](r); err == nil {
				server = urlServer(params.Relay)
			}
		default:
			continue
		}
		p.clients = append(p.clients, client)
		p.ipv6 = append(p.ipv6, r.IPv6)
		p.kinds = append(p.kinds, r.Type)
		p.ids = append(p.ids, r.ID)
		p.uses = append(p.uses, r.Use)
		p.lazy = append(p.lazy, lazy)
		p.exits = append(p.exits, r.Exit)
		p.servers = append(p.servers, server)
	}
	if len(p.clients) == 0 {
		return nil, errors.New("no supported routes")
	}
	p.restoreHolds()
	return p, nil
}
func (p *routePool) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return p.dialContext(ctx, network, address, false, true)
}

func (p *routePool) probeDialContext(ctx context.Context, network, address string) (net.Conn, error) {
	// Probes keep each route's own credential, never an app's isolation id.
	return p.dialContext(withoutIsolation(ctx), network, address, true, false)
}

func (p *routePool) maintenanceDialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return p.dialContext(withoutIsolation(ctx), network, address, false, false)
}

type quietDialKey struct{}

// preferRouteKey names a route (by ID) to try first in this dial only. It
// changes the order and nothing else.
type preferRouteKey struct{}

// routeIDOf names the pool route that carries c, or "".
func routeIDOf(c net.Conn) string {
	if v, ok := c.(viaConn); ok {
		c = v.Conn
	}
	if pc, ok := c.(*poolConn); ok && pc.index < len(pc.pool.ids) {
		return pc.pool.ids[pc.index]
	}
	return ""
}

// anyRouteKey lets one dial use every route, whatever the tunnel is pinned to.
type anyRouteKey struct{}

// anyRouteDialContext is for the app's own requests, once the pinned route
// has failed or refused them. User traffic never takes it.
func (p *routePool) anyRouteDialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return p.dialContext(context.WithValue(ctx, anyRouteKey{}, true), network, address, false, false)
}

// siteDialContext dials for a browser connection. A failure is returned to
// the caller only: no cooldown, no route statistics, no subscription refresh.
func (p *routePool) siteDialContext(ctx context.Context, network, address string) (net.Conn, error) {
	c, err := p.dialContext(context.WithValue(ctx, quietDialKey{}, true), network, address, false, false)
	return c, p.stageRefusal(address, err)
}

func (p *routePool) dialContext(ctx context.Context, network, address string, background, recordStats bool) (net.Conn, error) {
	quiet := ctx.Value(quietDialKey{}) != nil
	p.tick(p.clock())
	host, _, _ := net.SplitHostPort(address)
	anyRoute := ctx.Value(anyRouteKey{}) != nil
	order := p.orderFor(net.ParseIP(host), anyRoute)
	if background && len(order) > 0 {
		order = slices.DeleteFunc(order, p.reserveRoute)
		now := p.clock()
		p.mu.Lock()
		order = slices.DeleteFunc(order, func(i int) bool { return p.coldLazyLocked(i, now) })
		p.mu.Unlock()
		// Only reserve or cold routes could carry it: nothing was checked,
		// which says nothing about the pool.
		if len(order) == 0 {
			if isIPv6Address(address) {
				return nil, errNoProbeRouteIPv6
			}
			return nil, errNoProbeRoute
		}
	}
	// No route can carry an IPv6 destination: not a failure of the pool.
	if len(order) == 0 && isIPv6Address(address) && len(p.clients) > 0 {
		return nil, errIPv6Off
	}
	available := slices.Clone(order)
	asked := p.withoutRefused(order, address)
	if len(order) > 0 && len(asked) == 0 {
		return nil, errDestinationRefused
	}
	order = asked
	if id, _ := ctx.Value(preferRouteKey{}).(string); id != "" {
		if n := slices.IndexFunc(order, func(i int) bool { return i < len(p.ids) && p.ids[i] == id }); n > 0 {
			order = append([]int{order[n]}, slices.Delete(slices.Clone(order), n, n+1)...)
		}
	}
	refusals, isoRefusals := 0, 0
	race, stop := context.WithCancel(ctx)
	defer stop()
	type result struct {
		i       int
		conn    net.Conn
		err     error
		connect time.Duration
		waited  time.Duration // how long a failed attempt took
	}
	results := make(chan result, len(order))
	started, pending, reservePending := 0, 0, 0
	skipped := 0
	finished := map[int]bool{}
	// failed: routes that did not deliver in this dial for any reason but a
	// refusal. A quiet dial and a busy route leave no mark in the pool.
	failed := map[int]bool{}
	// Warm-up and confirmation need a cold helper only if no other route answers.
	var sleeping []int
	wakeProbe := false
	canStart := func() bool {
		if pending == 0 && started == len(order) && len(sleeping) > 0 {
			order = append(order, sleeping...)
			sleeping = nil
			wakeProbe = true
		}
		if wakeProbe && pending != 0 {
			return false
		}
		if started >= len(order) || reservePending > 0 {
			return false
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		now := p.clock()
		p.tickLocked(now)
		reserveAllowed := pending == 0
		// A route that refused this address does not block a reserve route,
		// but a refusal alone never starts one: some route must be down.
		down, refusedHere := false, false
		for _, i := range available {
			if p.reserveRoute(i) {
				continue
			}
			switch {
			case failed[i] || now.Before(p.failedUntil[i]) || p.stalledLocked(p.network, i):
				down = true
			case now.Before(p.refused[refusedKey(i, address)]):
				refusedHere = true
			default:
				reserveAllowed = false
			}
			if !reserveAllowed {
				break
			}
		}
		if refusedHere && !down {
			reserveAllowed = false
		}
		for n := started; n < len(order); n++ {
			i := order[n]
			if p.reserveRoute(i) && !reserveAllowed {
				continue
			}
			if pending > 0 && p.stalledLocked(p.network, i) {
				return false
			}
			copy(order[started+1:n+1], order[started:n])
			order[started] = i
			return true
		}
		return false
	}
	startNext := func() {
		n, i := started, order[started]
		started++
		pending++
		if p.reserveRoute(i) {
			reservePending++
		}
		child, cancel := race, context.CancelFunc(func() {})
		if n < len(order)-1 || len(sleeping) > 0 {
			child, cancel = context.WithTimeout(race, routeAttemptTimeout)
		}
		dial := p.clients[i].DialContext
		if ic, ok := p.clients[i].(*irohClient); ok && background {
			mode := irohProbe
			if wakeProbe {
				mode = irohRequiredProbe
			}
			dial = func(ctx context.Context, n, a string) (net.Conn, error) {
				return ic.dialContext(ctx, n, a, mode)
			}
		}
		go func() {
			start := time.Now()
			conn, err := dial(child, network, address)
			var connect, waited time.Duration
			if err == nil && recordStats {
				connect = time.Since(start)
			}
			if err != nil {
				waited = time.Since(start)
			}
			if err != nil && !errors.Is(err, errIrohSleeping) && !errors.Is(err, context.Canceled) && !errors.Is(err, errDestinationRefused) && !errors.Is(err, errIsolationRefused) && !errors.Is(err, errRelayBusy) && !errors.Is(err, errCredPending) && !quiet { // our own allocation bound is not the route's fault
				cooldown := routeCooldown
				if routeGone(err) {
					cooldown = routeGoneCooldown
				}
				p.markFor(i, true, cooldown)
			}
			cancel()
			results <- result{i, conn, err, connect, waited}
		}()
	}
	// drain closes connections that win after the race is decided.
	drain := func() {
		go func(left int) {
			for ; left > 0; left-- {
				if r := <-results; r.err == nil {
					r.conn.Close()
				}
			}
		}(pending)
	}
	if canStart() {
		startNext()
	}
	stagger := time.NewTimer(routeStagger)
	defer stagger.Stop()
	for pending > 0 {
		select {
		case r := <-results:
			pending--
			finished[r.i] = true
			if p.reserveRoute(r.i) {
				reservePending--
			}
			if r.err == nil {
				p.mu.Lock()
				allowed := anyRoute || p.matches(r.i, p.only)
				p.mu.Unlock()
				if !allowed {
					r.conn.Close()
					if canStart() {
						startNext()
						stagger.Reset(routeStagger)
					}
					continue
				}
				stop()
				drain()
				p.mark(r.i, false)
				p.mu.Lock()
				if !background && r.i < len(p.lazy) && p.lazy[r.i] {
					if p.lastWin == nil {
						p.lastWin = map[int]time.Time{}
					}
					p.lastWin[r.i] = p.clock()
				}
				delete(p.refused, refusedKey(r.i, address)) // it carries this address now
				p.mu.Unlock()
				p.established.Store(true)
				if recordStats {
					p.mu.Lock()
					p.noteOpenLocked(address, p.clock())
					p.mu.Unlock()
					p.recordRace(order[:started], r.i, r.connect)
					p.mu.Lock()
					p.noteRaceLocked(order[:started], finished, r.i)
					p.mu.Unlock()
				}
				conn := net.Conn(&poolConn{Conn: r.conn, pool: p, index: r.i, network: p.network, address: address, recordStats: recordStats})
				if r.i < len(p.kinds) {
					conn = viaConn{conn, p.kinds[r.i]}
				}
				return conn, nil
			}
			if ctx.Err() != nil {
				drain()
				return nil, ctx.Err()
			}
			if errors.Is(r.err, errIrohSleeping) {
				skipped++
				sleeping = append(sleeping, r.i)
			} else if !errors.Is(r.err, errDestinationRefused) && !errors.Is(r.err, errIsolationRefused) {
				failed[r.i] = true
			}
			if observe, ok := ctx.Value(connectionObserverKey{}).(func(string, error, time.Duration)); ok && !background {
				observe(p.routeName(r.i), r.err, r.waited)
			}
			if errors.Is(r.err, errIsolationRefused) {
				isoRefusals++
			}
			if errors.Is(r.err, errDestinationRefused) {
				refusals++
				p.markRefused(r.i, address, errors.Is(r.err, errDestinationUnreachable))
				p.noteRefusalStage(address, r.err)
				if isIPv6Address(address) && (errors.Is(r.err, errNetworkUnreachable) || !errors.Is(r.err, errDestinationUnreachable)) {
					p.markNoIPv6(r.i)
				}
			}
			if canStart() {
				startNext()
				stagger.Reset(routeStagger)
			}
		case <-stagger.C:
			if canStart() {
				startNext()
				stagger.Reset(routeStagger)
			}
		case <-ctx.Done():
			stop()
			drain()
			return nil, ctx.Err()
		}
	}
	if refusals == started-skipped && (refusals > 0 || len(order) < len(available)) {
		return nil, errDestinationRefused
	}
	if isoRefusals > 0 && isoRefusals == started-skipped {
		return nil, errIsolationRefused
	}
	// A route that answers with a refusal works: with another route failing,
	// it is still this destination that failed, not the pool.
	if refusals > 0 || p.refusedByWorking(available, address) {
		return nil, errDestinationRefused
	}
	if quiet {
		return nil, errors.New("all configured routes failed")
	}
	p.established.Store(false)
	if p.onFailure != nil {
		p.onFailure()
	}
	return nil, errors.New("all configured routes failed")
}

// errNoProbeRoute: a background check found no route it may use.
var (
	errNoProbeRoute     = errors.New("no route to check")
	errNoProbeRouteIPv6 = fmt.Errorf("%w: %w", errIPv6Off, errNoProbeRoute)
)

func refusedKey(i int, address string) string { return strconv.Itoa(i) + "|" + address }

// withoutRefused drops the routes that refused address recently.
func (p *routePool) withoutRefused(order []int, address string) []int {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.clock()
	out := make([]int, 0, len(order))
	for _, i := range order {
		if !now.Before(p.refused[refusedKey(i, address)]) {
			out = append(out, i)
		}
	}
	return out
}

// refusedByWorking reports a route that recently refused address and is
// neither cooling down nor stalled.
func (p *routePool) refusedByWorking(order []int, address string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.clock()
	return slices.ContainsFunc(order, func(i int) bool {
		return now.Before(p.refused[refusedKey(i, address)]) && !now.Before(p.failedUntil[i]) && !p.stalledLocked(p.network, i)
	})
}

func (p *routePool) markRefused(i int, address string, unreachable bool) {
	skip := refusedFor
	if unreachable {
		skip = unreachableFor
	}
	p.markRefusedFor(i, address, skip)
}

func (p *routePool) markRefusedFor(i int, address string, skip time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.markRefusedLocked(i, address, skip)
}

func (p *routePool) markRefusedLocked(i int, address string, skip time.Duration) {
	now := p.clock()
	if p.refused == nil {
		p.refused = map[string]time.Time{}
	}
	if len(p.refused) >= 1024 {
		for k, until := range p.refused {
			if !now.Before(until) {
				delete(p.refused, k)
			}
		}
	}
	if len(p.refused) >= 1024 { // all still fresh: the marks last minutes now
		for k := range p.refused {
			delete(p.refused, k)
			break
		}
	}
	p.refused[refusedKey(i, address)] = now.Add(skip)
}

// markNoIPv6 remembers that route i cannot reach IPv6.
func (p *routePool) markNoIPv6(i int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.noIPv6 == nil {
		p.noIPv6 = map[int]time.Time{}
	}
	if !p.clock().Before(p.noIPv6[i]) && p.log != nil {
		p.log.add("%s: no IPv6, not asked for IPv6 destinations for %d min", p.routeName(i), int(ipv6OffFor.Minutes()))
	}
	p.noIPv6[i] = p.clock().Add(ipv6OffFor)
}

// anyIPv6Off reports whether some route is skipped for IPv6 right now.
func (p *routePool) anyIPv6Off() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.clock()
	for _, until := range p.noIPv6 {
		if now.Before(until) {
			return true
		}
	}
	return false
}

// resetIPv6 forgets the routes' IPv6 answers and refusals, after a network
// change: what a route refused on the old network may work on the new one.
func (p *routePool) resetIPv6() {
	p.mu.Lock()
	p.noIPv6 = nil
	p.refused = nil
	p.mu.Unlock()
}

// order lists the routes that can carry ip in priority order, the ones that
// failed recently last.
func (p *routePool) order(ip net.IP) []int { return p.orderFor(ip, false) }

// orderFor is order; anyRoute ignores the pinned type or route.
func (p *routePool) orderFor(ip net.IP, anyRoute bool) []int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.orderForLocked(ip, anyRoute)
}

func (p *routePool) orderForLocked(ip net.IP, anyRoute bool) []int {
	now := p.clock()
	p.tickLocked(now)
	var ready, late, reserve, cooling, stalled []int
	for i := range p.clients {
		if ip != nil && ip.To4() == nil && (!p.ipv6[i] || now.Before(p.noIPv6[i])) || !anyRoute && !p.matches(i, p.only) {
			continue
		}
		if p.stalledLocked(p.network, i) {
			stalled = append(stalled, i)
		} else if now.Before(p.failedUntil[i]) {
			cooling = append(cooling, i)
		} else if p.reserveRoute(i) {
			reserve = append(reserve, i)
		} else if p.demotedLocked(i, now) {
			late = append(late, i)
		} else {
			ready = append(ready, i)
		}
	}
	return append(append(append(append(ready, late...), reserve...), cooling...), stalled...)
}

// coldLazyLocked reports a lazy route that has not carried a connection
// within lazyProbeWindow: background dials skip it, so it costs nothing until
// real traffic reaches it. Callers hold p.mu.
func (p *routePool) coldLazyLocked(i int, now time.Time) bool {
	if i >= len(p.lazy) || !p.lazy[i] {
		return false
	}
	won, ok := p.lastWin[i]
	return !ok || now.Sub(won) > lazyProbeWindow
}

func (p *routePool) reserveRoute(i int) bool { return i < len(p.uses) && p.uses[i] == "reserve" }

// matches is called with p.mu held.
func (p *routePool) matches(i int, selection string) bool {
	if selection == "" {
		return true
	}
	if id, ok := strings.CutPrefix(selection, "route:"); ok {
		return i < len(p.ids) && p.ids[i] == id && p.kinds[i] != "my"
	}
	return p.kinds[i] == selection
}

// restrict limits new connections to a type or route ID ("" = all).
func (p *routePool) restrict(selection string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	found := selection == ""
	for i := range p.clients {
		found = found || p.matches(i, selection)
	}
	if !found {
		return false
	}
	p.only = selection
	return true
}

func (p *routePool) mark(i int, failed bool) { p.markFor(i, failed, routeCooldown) }

func (p *routePool) markFor(i int, failed bool, cooldown time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !failed {
		delete(p.failedUntil, i)
		return
	}
	if p.failedUntil == nil {
		p.failedUntil = map[int]time.Time{}
	}
	// A shorter cooldown never cuts an active longer one.
	if until := p.clock().Add(cooldown); until.After(p.failedUntil[i]) {
		p.failedUntil[i] = until
	}
}

// Route states in Status.Tunnels.
const (
	routeUp     = "up"     // has a working connection
	routeFailed = "failed" // failed recently; new connections try it last
	routeIdle   = "idle"   // not started yet, or released when unused
)

// RouteState is one configured tunnel route in Status.
type RouteState struct {
	Exit   string            `json:"exit,omitempty"`
	Use    string            `json:"use,omitempty"`
	ID     string            `json:"id"`
	Type   string            `json:"type"`
	State  string            `json:"state"`
	Reason string            `json:"reason,omitempty"`
	Stalls int64             `json:"stalls"`
	Recent *RouteRecentStats `json:"recent,omitempty"`
	// Direct is the route's own setting: set with no IrohPath means no path
	// was reported yet.
	Direct bool `json:"direct,omitempty"`
	// Streams counts the open connections of a soar route.
	Streams int `json:"streams,omitempty"`
	// IrohPath is set for an iroh route once its helper reported a path.
	IrohPath *IrohPathStats `json:"iroh_path,omitempty"`
	// Paths is set for a turn-v2 route.
	Paths *TURNPathStats `json:"paths,omitempty"`
	// ExitKey is set when the route's sessions require the exit's own key.
	ExitKey bool `json:"exit_key,omitempty"`
}

func (p *routePool) states() []RouteState {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.clock()
	out := make([]RouteState, len(p.clients))
	for i, c := range p.clients {
		out[i].State = routeIdle
		if i < len(p.exits) {
			out[i].Exit = p.exits[i]
		}
		if i < len(p.uses) {
			out[i].Use = p.uses[i]
		}
		pinnedFailure := strings.HasPrefix(p.only, "route:") && p.matches(i, p.only) && !p.failedUntil[i].IsZero()
		switch {
		case now.Before(p.failedUntil[i]) || pinnedFailure || p.stalledLocked(p.network, i):
			out[i].State = routeFailed
		case c.Established():
			out[i].State = routeUp
		}
		if h := p.stalls[p.network][i]; h != nil {
			out[i].Stalls = h.count
			if h.blocked() {
				out[i].Reason = "stalled"
			}
		}
		if i < len(p.ids) {
			out[i].ID, out[i].Type = p.ids[i], p.kinds[i]
		}
		if i < len(p.recent) {
			out[i].Recent = p.recent[i].snapshot()
		}
		if sc, ok := c.(*lazySoar); ok {
			out[i].Streams = sc.streams()
		}
		if ic, ok := c.(*irohClient); ok {
			out[i].Direct = ic.route.Direct
			out[i].IrohPath = ic.paths.snapshot(out[i].ID)
		}
		if wc, ok := c.(*WSSClient); ok {
			out[i].ExitKey = wc.exit != nil
			if wc.turnV2 != nil {
				out[i].Paths = wc.turnV2.snapshot(out[i].ID, now)
			}
		}
	}
	return out
}

// turnPathLines has one line per turn-v2 route.
func (p *routePool) turnPathLines() []string {
	var lines []string
	for _, s := range p.states() {
		if s.Paths != nil {
			lines = append(lines, s.Paths.Line)
		}
	}
	return lines
}

// irohPathLines has one line per iroh route whose helper reported a path.
func (p *routePool) irohPathLines() []string {
	var lines []string
	for _, s := range p.states() {
		if s.IrohPath != nil {
			lines = append(lines, s.IrohPath.Line)
		}
	}
	return lines
}

// tunnelWay is one tunnel route as a column of the network test.
type tunnelWay struct {
	kind   string // route type
	exit   string
	name   string
	dial   dialFunc
	ipv6   bool
	server routeServer
	// prepare, set for a relay route, fetches what its first dial needs;
	// ready closes when the network test is done waiting for it.
	prepare func(context.Context)
	ready   chan struct{}
}

// await holds a check back until the route is prepared.
func (w tunnelWay) await(ctx context.Context) {
	if w.ready == nil {
		return
	}
	select {
	case <-w.ready:
	case <-ctx.Done():
	}
}

// ways names each route by its type, or by its ID when two share a type.
func (p *routePool) ways() []tunnelWay {
	count := map[string]int{}
	for _, k := range p.kinds {
		count[k]++
	}
	out := make([]tunnelWay, len(p.clients))
	for i, c := range p.clients {
		name := p.kinds[i]
		if count[name] > 1 {
			name = p.ids[i]
		}
		out[i] = tunnelWay{name: name, kind: p.kinds[i], dial: c.DialContext, ipv6: p.ipv6[i]}
		if ic, ok := c.(*irohClient); ok {
			out[i].dial = ic.testDial
		}
		if wc, ok := c.(*WSSClient); ok && wc.turnV2 != nil {
			out[i].prepare = wc.turnV2.fetchCreds
		}
		if i < len(p.exits) {
			out[i].exit = p.exits[i]
		}
		if i < len(p.servers) {
			out[i].server = p.servers[i]
		}
	}
	return out
}

// viaConn records which kind of route carries a tunnel connection.
type viaConn struct {
	net.Conn
	via string
}

func (c viaConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}

// markConnRefusedIfAlternative marks the route that carried c as refusing
// address for droppedFor, if the pool has another route that can still carry
// it. False if not (or c is not a pool connection): nothing is marked.
func markConnRefusedIfAlternative(c net.Conn, address string) bool {
	if v, ok := c.(viaConn); ok {
		c = v.Conn
	}
	pc, ok := c.(*poolConn)
	if !ok {
		return false
	}
	return pc.pool.markDroppedIfAlternative(pc.index, address)
}

// markDroppedIfAlternative checks for an alternative and marks under one
// lock, so two drops at once cannot mark every route. A reserve route only
// counts when a regular one is down: the pool starts none otherwise.
func (p *routePool) markDroppedIfAlternative(index int, address string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.clock()
	host, _, _ := net.SplitHostPort(address)
	order := p.orderForLocked(net.ParseIP(host), false)
	// The dropping route does not count as down: its own cooldown ends before
	// the mark would, and the mark would then block the reserve route.
	down := false
	for _, i := range order {
		if i != index && !p.reserveRoute(i) && (now.Before(p.failedUntil[i]) || p.stalledLocked(p.network, i)) {
			down = true
		}
	}
	alternative := false
	for _, i := range order {
		// A route that is cooling down or stalled cannot carry it either.
		if i == index || now.Before(p.refused[refusedKey(i, address)]) || p.reserveRoute(i) && !down ||
			now.Before(p.failedUntil[i]) || p.stalledLocked(p.network, i) {
			continue
		}
		alternative = true
		break
	}
	if !alternative {
		return false
	}
	p.markRefusedLocked(index, address, droppedFor)
	return true
}

func connRouteID(c net.Conn) string {
	if v, ok := c.(viaConn); ok {
		c = v.Conn
	}
	if v, ok := c.(*poolConn); ok {
		if v.index < len(v.pool.ids) {
			return v.pool.ids[v.index]
		}
	}
	return ""
}

func connVia(c net.Conn) string {
	if v, ok := c.(viaConn); ok {
		return v.via
	}
	return ""
}

func (p *routePool) clock() time.Time {
	if p.now != nil {
		return p.now()
	}
	return time.Now()
}
func (p *routePool) Established() bool { return p.established.Load() }
func (p *routePool) PathStats() []soar.PathStat {
	var out []soar.PathStat
	for _, c := range p.clients {
		out = append(out, c.PathStats()...)
	}
	return out
}
func (p *routePool) Close() error {
	for _, c := range p.clients {
		c.Close()
	}
	return nil
}

const irohIdleTimeout = 10 * time.Minute

type irohDialMode int

const (
	irohTraffic irohDialMode = iota
	irohProbe
	irohRequiredProbe
	irohDiagnosis
)

// A helper that keeps failing is restarted at most irohRestartBudget times in
// irohRestartWindow.
const (
	irohRestartBudget = 3
	irohRestartWindow = 30 * time.Minute
)

var errIrohSleeping = errors.New("iroh helper asleep")

type irohClient struct {
	mu          sync.Mutex
	route       links.Route
	binary, dir string
	dns         []string
	dial        dialFunc
	cleanup     func()
	closed      bool
	startMu     sync.Mutex // not under mu: Close must reach a start in progress
	stopStart   context.CancelFunc
	closing     bool
	generation  uint64
	ready       atomic.Bool
	now         func() time.Time
	onRestart   func(time.Time)
	start       func(context.Context) (dialFunc, func(), error)
	failures    int
	lastRestart time.Time
	restarts    []time.Time // within irohRestartWindow
	active      int         // pending dials and open streams in this generation
	idleAt      time.Time
	timer       *time.Timer
	afterFunc   func(time.Duration, func()) *time.Timer
	onIdle      func(time.Time)
	paths       *irohPaths // direct routes only: the path the helper reports
	// direct is whether the running helper may use a direct path; see
	// iroh_direct.go for the trial and the relay-only phase.
	direct         bool
	directStart    time.Time
	directTimer    *time.Timer
	relayOnlyUntil time.Time
	retired        map[uint64]*irohRetired // replaced helpers that still carry streams, by generation
	pathGen        atomic.Uint64           // the generation whose path lines count
	onFallback     func(time.Time)
}

func (c *irohClient) DialContext(ctx context.Context, n, a string) (net.Conn, error) {
	return c.dialContext(ctx, n, a, irohTraffic)
}

// testDial is DialContext for the network test: its failures are expected
// results of a check, so they do not count toward restarting the helper.
func (c *irohClient) testDial(ctx context.Context, n, a string) (net.Conn, error) {
	return c.dialContext(ctx, n, a, irohDiagnosis)
}

func (c *irohClient) dialContext(ctx context.Context, n, a string, mode irohDialMode) (net.Conn, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, net.ErrClosed
	}
	if c.dial == nil {
		if mode == irohProbe {
			c.mu.Unlock()
			return nil, errIrohSleeping
		}
		if mode == irohRequiredProbe && ctx.Err() != nil {
			c.mu.Unlock()
			return nil, ctx.Err()
		}
		if c.dir == "" {
			c.mu.Unlock()
			return nil, errors.New("iroh storage is unavailable")
		}
		if err := os.MkdirAll(c.dir, 0700); err != nil {
			c.mu.Unlock()
			return nil, err
		}
		life, cancel := context.WithCancel(context.Background())
		c.direct = c.route.Direct && !c.clock().Before(c.relayOnlyUntil)
		c.pathGen.Store(c.generation + 1)
		start := c.start
		if start == nil {
			start = c.defaultStart()
		}
		c.startMu.Lock()
		if c.closing {
			c.startMu.Unlock()
			cancel()
			c.mu.Unlock()
			return nil, net.ErrClosed
		}
		c.stopStart = cancel
		c.startMu.Unlock()
		dial, cleanup, err := start(life)
		c.startMu.Lock()
		c.stopStart = nil
		c.startMu.Unlock()
		if err != nil {
			cancel()
			c.mu.Unlock()
			return nil, err
		}
		// A traffic dial that starts the helper gets a full deadline. Probes
		// and checks keep the expired one, so that they return it to sleep.
		if c.idleAt.IsZero() || mode == irohTraffic {
			c.idleAt = c.clock().Add(irohIdleTimeout)
		}
		c.generation++
		c.dial = dial
		c.cleanup = func() { cancel(); cleanup() }
		c.startedLocked()
	}
	c.active++
	generation := c.generation
	dial := c.dial
	c.mu.Unlock()
	conn, err := dial(ctx, n, a)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.generation == generation && c.dial != nil && !c.closed {
		// A network test dial is a check, not traffic, and a site dial for a
		// browser stays with that connection: their outcome neither marks
		// the route up or down nor counts toward a restart.
		counts := mode != irohDiagnosis && ctx.Value(quietDialKey{}) == nil
		if counts {
			c.ready.Store(err == nil)
		}
		restart := false
		now := c.clock()
		if err == nil {
			if counts {
				c.failures = 0
			}
		} else if counts && !errors.Is(err, errDestinationRefused) && !errors.Is(err, context.Canceled) {
			c.failures++
			c.restarts = slices.DeleteFunc(c.restarts, func(at time.Time) bool { return now.Sub(at) >= irohRestartWindow })
			restart = c.failures >= 3 && len(c.restarts) < irohRestartBudget && (c.lastRestart.IsZero() || now.Sub(c.lastRestart) >= 5*time.Minute)
		}
		if errors.Is(err, errIrohExited) || restart {
			c.stopLocked()
			c.idleAt = time.Time{}
			c.ready.Store(false)
			c.failures = 0
			if restart {
				c.lastRestart = now
				c.restarts = append(c.restarts, now)
				if c.onRestart != nil {
					c.onRestart(now)
				}
			}
		}
		if c.dial != nil {
			traffic := mode == irohTraffic
			if err == nil {
				return &irohStream{Conn: conn, release: func() {
					c.mu.Lock()
					defer c.mu.Unlock()
					if c.dial != nil && c.generation == generation {
						c.releaseLocked(traffic)
					} else {
						c.releaseRetiredLocked(generation)
					}
				}}, nil
			}
			c.releaseLocked(false)
		}
	} else if c.retired[generation] != nil {
		// The helper was replaced while this dial ran: it keeps the stream.
		if err == nil {
			return &irohStream{Conn: conn, release: func() {
				c.mu.Lock()
				defer c.mu.Unlock()
				c.releaseRetiredLocked(generation)
			}}, nil
		}
		c.releaseRetiredLocked(generation)
	}
	if err == nil {
		// The helper was stopped or closed while this dial ran, and nothing
		// keeps the stream: a raw connection to a dead helper is no success.
		conn.Close()
		if c.closed {
			return nil, net.ErrClosed
		}
		return nil, errIrohExited
	}
	return conn, err
}

func (c *irohClient) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

func (c *irohClient) releaseLocked(traffic bool) {
	c.active--
	if traffic {
		c.idleAt = c.clock().Add(irohIdleTimeout)
	}
	if c.active == 0 && c.timer == nil {
		c.armIdleLocked()
	}
}

func (c *irohClient) armIdleLocked() {
	generation := c.generation
	after := c.afterFunc
	if after == nil {
		after = time.AfterFunc
	}
	c.timer = after(c.idleAt.Sub(c.clock()), func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.generation != generation || c.dial == nil {
			return
		}
		c.timer = nil
		if c.active != 0 {
			return
		}
		now := c.clock()
		if now.Before(c.idleAt) {
			c.armIdleLocked()
			return
		}
		c.stopLocked()
		if c.onIdle != nil {
			c.onIdle(now)
		}
	})
}

func (c *irohClient) stopLocked() {
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	if c.directTimer != nil {
		c.directTimer.Stop()
		c.directTimer = nil
	}
	if c.cleanup != nil {
		c.cleanup()
		c.cleanup = nil
		if c.paths != nil {
			c.paths.set("")
			c.paths.relayOnlyHelper(false)
		}
	}
	c.dial = nil
	c.active = 0
}

type irohStream struct {
	net.Conn
	once    sync.Once
	release func()
}

func (s *irohStream) Close() error {
	err := s.Conn.Close()
	s.once.Do(s.release)
	return err
}

func (s *irohStream) CloseWrite() error {
	if cw, ok := s.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return s.Close()
}

func (c *irohClient) Established() bool          { return c.ready.Load() }
func (c *irohClient) PathStats() []soar.PathStat { return nil }
func (c *irohClient) Close() error {
	c.startMu.Lock()
	c.closing = true
	if c.stopStart != nil {
		c.stopStart()
	}
	c.startMu.Unlock()
	c.mu.Lock()
	c.closed = true
	c.stopLocked()
	var retired []func()
	for generation, r := range c.retired {
		if r.timer != nil {
			r.timer.Stop()
		}
		retired = append(retired, r.cleanup)
		delete(c.retired, generation)
	}
	c.ready.Store(false)
	c.mu.Unlock()
	for _, cleanup := range retired {
		cleanup()
	}
	return nil
}

// poolConn keeps feedback attached to the route that won the dial race.
type poolConn struct {
	net.Conn
	pool        *routePool
	index       int
	network     string
	address     string
	recordStats bool
}

func (c *poolConn) feedback(stalled bool, first ...bool) { c.feedbackNote("", stalled, first...) }

// feedbackNote is feedback with a note about the connection for the event line
// of a late stall.
func (c *poolConn) feedbackNote(note string, stalled bool, first ...bool) {
	p := c.pool
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stalls == nil {
		p.stalls = map[string]map[int]*hold{}
	}
	if p.stalls[c.network] == nil {
		p.stalls[c.network] = map[int]*hold{}
	}
	h := p.stalls[c.network][c.index]
	if h == nil {
		h = &hold{}
		p.stalls[c.network][c.index] = h
	}
	defer func() { p.rememberHoldLocked(c.index, h, p.clock()) }()
	if stalled {
		if c.recordStats {
			event := routeStopped
			if len(first) > 0 && !first[0] {
				event = routeLater
				p.noteLateCloseLocked(c.index, c.address, p.clock())
				p.noteLateBurstLocked(c.index, p.clock())
			}
			p.recordRouteEventLocked(c.index, routeEvent{kind: event})
		}
		pinned := strings.HasPrefix(p.only, "route:")
		h.note = note
		corroborated := h.onStallReason(p.clock(), p.log, p.routeName(c.index), "first reply, 2 destinations", len(first) == 0 || first[0], c.address, pinned)
		h.note = ""
		if pinned || !corroborated {
			return
		}
		p.tickLocked(p.clock())
		all := len(p.clients) > 0
		for i := range p.clients {
			if p.matches(i, p.only) && !p.stalledLocked(p.network, i) && !p.clock().Before(p.failedUntil[i]) {
				all = false
				break
			}
		}
		if all && p.onFailure != nil {
			p.onFailure()
		}
	} else {
		h.onReply(p.log, p.routeName(c.index))
		delete(p.failedUntil, c.index)
	}
}
func (c *poolConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}
func (p *routePool) stalledLocked(network string, i int) bool {
	h := p.stalls[network][i]
	return h.blocked()
}
func poolFeedback(c net.Conn, stalled bool, first ...bool) {
	poolFeedbackNote(c, "", stalled, first...)
}

func poolFeedbackNote(c net.Conn, note string, stalled bool, first ...bool) {
	if v, ok := c.(viaConn); ok {
		c = v.Conn
	}
	if v, ok := c.(*poolConn); ok {
		v.feedbackNote(note, stalled, first...)
	}
}

func (p *routePool) routeName(i int) string {
	if i >= len(p.ids) {
		return "tunnel"
	}
	if i < len(p.exits) {
		return routeDisplayName(p.ids[i], p.exits[i])
	}
	return p.ids[i]
}

func routeDisplayName(id, exit string) string {
	if exit != "" {
		return id + " (exit=" + exit + ")"
	}
	return id
}

func (p *routePool) tick(now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tickLocked(now)
}

func (p *routePool) tickLocked(now time.Time) {
	for _, holds := range p.stalls {
		for i, h := range holds {
			h.tick(now, p.log, p.routeName(i))
			p.rememberHoldLocked(i, h, now)
		}
	}
}
