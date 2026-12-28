package tunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// Before a site's first reply, a connection can move to another way: a
// connection may be made and still get no reply.
var siteSwitchWait = 3 * time.Second // without a reply, try the next way

const siteReplayMax = 16 << 10 // client bytes kept for a replay

// A tunnel exit may accept the connection and close it before the first
// byte of the site, for a name outside its groups. For a listed tunnel site
// the connection then falls through to the next route of the pool, with the
// client's first flight replayed, if the drop came within siteSwitchWait of
// the connection (the bound the other ways already use for "no reply") and
// within firstResponseTimeout of the browser's request; the route is skipped
// for this address for droppedFor and is not marked failed.

// siteStallWait: after the first reply, a site that sends nothing this long
// while a request of the browser waits has stalled on this way.
var siteStallWait = 10 * time.Second

// siteLastWayWait bounds the wait for a first reply on the last way of a
// site on a web port.
var siteLastWayWait = 60 * time.Second

// A stall marks a way only early in a connection: later quiet periods are
// WebSockets and long polls doing their job.
var siteStallEarlyAge = 60 * time.Second

const siteStallEarlyBytes = 64 << 10

// siteWay is one way to a site: a route and, for smart, its strategy.
type siteWay struct {
	route    Route
	strategy string
}

func (w siteWay) String() string {
	if w.route == RouteSmart && w.strategy != "" {
		return "smart:" + w.strategy
	}
	return w.route.String()
}

// siteNextWays are the ways to try after first, in order: the smart
// strategies not failed lately (failed ones last), then the tunnel.
func (t *Tunnel) siteNextWays(entry *siteEntry, first siteWay) []siteWay {
	if first.route == RouteTunnel || entry.only {
		return nil
	}
	t.mu.Lock()
	strategies := t.siteStrategiesLocked()
	tunnelOK := t.ways[RouteTunnel].dial != nil && entry.tunnel && t.mode != ModeOff
	smartOK := !(entry.tunnel && (t.mode == ModeAlways || tunnelOK && entry.tunnelOnlyNow(t.timeNow())))
	t.mu.Unlock()
	now := t.timeNow()
	var good, late []siteWay
	if smartOK {
		for _, s := range strategies {
			if first.route == RouteSmart && s.name == first.strategy {
				continue
			}
			w := siteWay{RouteSmart, s.name}
			if entry.strategyBadUntil(s.name).After(now) {
				late = append(late, w)
			} else {
				good = append(good, w)
			}
		}
	}
	if tunnelOK && entry.tunnel {
		// A tunnel site goes to the tunnel next, as at dial time: trying the
		// strategies first would keep it waiting several times over.
		return []siteWay{{route: RouteTunnel}}
	}
	return append(good, late...)
}

// dialWay dials one way of a chain.
func (t *Tunnel) dialWay(base context.Context, entry *siteEntry, w siteWay, addr string) (net.Conn, error) {
	t.mu.Lock()
	ways := t.ways
	strategies := t.siteStrategiesLocked()
	t.mu.Unlock()
	if w.route == RouteSmart {
		ways[RouteSmart] = way{}
		for _, s := range strategies {
			if s.name == w.strategy {
				ways[RouteSmart] = way{s.dial, directDialTimeout}
			}
		}
	}
	if ways[w.route].dial == nil {
		return nil, errNoWay
	}
	ctx, cancel := context.WithTimeout(base, ways[w.route].timeout)
	defer cancel()
	return t.siteDial(entry, w.route, ways, "")(ctx, "tcp", addr)
}

var errNoWay = &net.OpError{Op: "dial", Err: io.ErrUnexpectedEOF}

func (t *Tunnel) markWayBad(entry *siteEntry, w siteWay) {
	t.markWayBadRated(entry, w, true)
}

// markWayBadRated is markWayBad; rate false leaves the rating to the caller
// (a freeze or stall counts with its own weight).
func (t *Tunnel) markWayBadRated(entry *siteEntry, w siteWay, rate bool) {
	until := t.timeNow().Add(siteBadFor)
	if w.route == RouteSmart && w.strategy != "" {
		entry.markStrategyBad(w.strategy, until)
		if rate {
			t.rateStrategy(entry, w.strategy, false)
		}
		return
	}
	entry.markBad(w.route, until)
}

// weighBad counts a freeze or early stall on smart way w against its
// strategy, once per connection, cancelling the connection's own success.
func (r *siteRelay) weighBad(w siteWay) {
	if w.route != RouteSmart {
		return
	}
	r.mu.Lock()
	if r.weighed {
		r.mu.Unlock()
		return
	}
	r.weighed = true
	cancel := r.successRated
	r.mu.Unlock()
	if !r.t.rateFreeze(r.entry, w.strategy, cancel) {
		r.t.rateStrategy(r.entry, w.strategy, false) // over the daily cap: an ordinary failure
	}
}

// noReplyFinal is a connection that ended without a reply and cannot move to
// another way: the way was remembered when it connected, so it is forgotten
// and, unless it is the tunnel, marked bad; the next connection tries the
// others first.
func (t *Tunnel) noReplyFinal(entry *siteEntry, w siteWay) {
	if w.route != RouteTunnel { // the tunnel is never marked bad
		t.markWayBad(entry, w)
	}
	if win, ok := entry.winner(t.timeNow()); ok && win.route == w.route {
		entry.forget()
	}
}

// siteRelay carries one browser connection whose remote side may change
// until the first byte from the site.
type siteRelay struct {
	t       *Tunnel
	browser net.Conn

	mu        sync.Mutex
	cur       net.Conn
	way       siteWay
	gen       int
	buf       []byte // client bytes since the start, until the first reply
	overflow  bool   // more than siteReplayMax: no replay possible
	answered  bool
	gone      bool // the browser stopped sending
	switching bool
	wrote     chan struct{} // closed at the first client byte
	wroteOnce sync.Once
	events    chan relayEvent
	finished  chan struct{} // the answering remote's copy is done

	// After the first reply, for the stall check.
	started          time.Time
	lastUp, lastDown time.Time
	downTotal        int64
	requestWaiting   bool // a write of a request size since the site's last byte
	canSwitch        bool // connectSite has another way to try
	entry            *siteEntry
	frozen           bool // the answering remote stopped inside a TLS record
	earlyNoted       bool // this connection already counted as an early stall
	successRated     bool // the first reply counted as a success in the rating
	weighed          bool // a freeze or stall of this connection is in the rating
}

// tlsFlightLocked: the kept client bytes start a TLS handshake. Only such
// a first flight is replayed on another way: plain data may already have
// done something on the server.
func (r *siteRelay) tlsFlightLocked() bool {
	return len(r.buf) > 0 && r.buf[0] == 0x16 && !r.overflow
}

// siteRequestMin: a smaller client write is taken for protocol upkeep (an
// acknowledgement or window update fits in one small record), not a request
// that waits for an answer; several of them do not add up to one.
const siteRequestMin = 64

// siteSetupHook runs while a relay's goroutines already run; tests only.
var siteSetupHook func()

type relayEvent struct {
	gen      int
	answered bool // else: the remote closed or failed before a reply
}

func (r *siteRelay) setRemote(c net.Conn, w siteWay) int {
	r.t.mu.Lock()
	if r.t.ctx.Err() != nil {
		c.Close() // the router is closing: Close has already dropped the others
	}
	if r.t.siteRemotes == nil {
		r.t.siteRemotes = map[net.Conn]struct{}{}
	}
	r.t.siteRemotes[c] = struct{}{}
	r.t.mu.Unlock()
	r.mu.Lock()
	r.cur, r.way = c, w
	r.gen++
	gen := r.gen
	r.mu.Unlock()
	go r.down(c, gen, w)
	return gen
}

func (r *siteRelay) dropRemote(c net.Conn) {
	c.Close()
	r.t.mu.Lock()
	delete(r.t.siteRemotes, c)
	r.t.mu.Unlock()
}

// up copies the browser to the current remote, keeping the bytes for a
// replay until the first reply.
// browserGone says the browser left before any reply.
func (r *siteRelay) browserGone() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.gone && !r.answered
}

func (r *siteRelay) up() {
	b := make([]byte, 32<<10)
	for {
		n, err := r.browser.Read(b)
		if n > 0 {
			r.wroteOnce.Do(func() { close(r.wrote) })
			r.mu.Lock()
			if !r.answered || r.switching { // a replay in progress still needs them
				if len(r.buf)+n <= siteReplayMax {
					r.buf = append(r.buf, b[:n]...)
				} else {
					r.overflow = true
				}
			}
			cur, way, hold := r.cur, r.way, r.switching
			if r.answered && n >= siteRequestMin {
				r.lastUp = time.Now()
				r.requestWaiting = true
			}
			r.mu.Unlock()
			if !hold {
				if m, _ := cur.Write(b[:n]); m > 0 {
					r.t.upBytes[way.route].Add(int64(m))
				}
			}
		}
		if err != nil {
			r.mu.Lock()
			r.gone = true // before the remote closes: that close is ours
			cur := r.cur
			r.mu.Unlock()
			if cw, ok := cur.(interface{ CloseWrite() error }); ok {
				cw.CloseWrite()
			} else {
				cur.Close()
			}
			return
		}
	}
}

// down copies one remote to the browser once it is the current one and
// has answered; a remote replaced before its first byte writes nothing.
func (r *siteRelay) down(c net.Conn, gen int, w siteWay) {
	b := make([]byte, 32<<10)
	n, err := c.Read(b)
	r.mu.Lock()
	if gen != r.gen {
		r.mu.Unlock()
		return
	}
	// An alert in answer to a TLS hello is this way failing, not the
	// site's reply, as long as there is another way to try.
	if n == 0 || b[0] == 0x15 && r.canSwitch && r.tlsFlightLocked() {
		r.mu.Unlock()
		r.events <- relayEvent{gen: gen}
		return
	}
	r.answered = true
	if !r.switching {
		r.buf = nil // else replay drops it when done
	}
	r.lastDown, r.downTotal = time.Now(), int64(n)
	r.mu.Unlock()
	// Counted here, before the event, so a freeze cannot come first.
	if w.route == RouteSmart && r.t.rateStrategy(r.entry, w.strategy, true) {
		r.mu.Lock()
		r.successRated = true
		r.mu.Unlock()
	}
	r.events <- relayEvent{gen: gen, answered: true}
	fw := newFreezeWatch(func(kb int64) { r.frozenOn(c, w, kb) })
	defer fw.stop()
	fw.feed(b[:n])
	r.browser.Write(b[:n])
	r.t.downBytes[w.route].Add(int64(n))
	for err == nil {
		n, err = c.Read(b)
		if n > 0 {
			fw.feed(b[:n])
			r.mu.Lock()
			r.lastDown = time.Now()
			r.downTotal += int64(n)
			r.requestWaiting = false
			r.mu.Unlock()
			if _, werr := r.browser.Write(b[:n]); werr != nil {
				break
			}
			r.t.downBytes[w.route].Add(int64(n))
		}
	}
	r.mu.Lock()
	frozen := r.frozen
	r.mu.Unlock()
	if cw, ok := r.browser.(interface{ CloseWrite() error }); ok && !frozen {
		cw.CloseWrite()
	} else {
		r.browser.Close() // a frozen connection is dead: the browser retries
	}
	close(r.finished)
}

// frozenOn handles the answering remote c stopping inside a TLS record:
// the same marks as a stall, and the connection is closed.
func (r *siteRelay) frozenOn(c net.Conn, w siteWay, kb int64) {
	r.mu.Lock()
	r.frozen = true
	r.mu.Unlock()
	t, entry := r.t, r.entry
	t.noteFreeze("site", w.route.String(), kb, c, w.route == RouteTunnel)
	name := wayName(w, c)
	if w.route == RouteTunnel {
		entry.forgetExit(routeIDOf(c)) // frozen: not preferred for this site again
	}
	now := t.timeNow()
	if w.route != RouteTunnel {
		entry.note(ownStalled)
		t.markWayBadRated(entry, w, false)
		r.weighBad(w)
		t.siteNote(entry, "freeze", "frozen: %s %s after %d KB", entry.label(), w, kb)
		if entry.tunnel && r.claimEarly() && entry.noteEarlyStall(now) && entry.useTunnelOnly(now) {
			t.siteNote(entry, "tunnel-only", "%s uses the tunnel for 24 h after a freeze on %s", entry.label(), w)
		}
	} else {
		t.siteNote(entry, "freeze", "frozen: %s %s after %d KB (not marked)", entry.label(), name, kb)
	}
	r.dropRemote(c)
}

// claimEarly reports whether this connection has not yet counted as an early
// stall: a stall and a freeze of one connection count once.
func (r *siteRelay) claimEarly() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.earlyNoted {
		return false
	}
	r.earlyNoted = true
	return true
}

func (r *siteRelay) current() (net.Conn, siteWay, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cur, r.way, r.gen
}

// replay writes the kept client bytes to the new remote, also those that
// arrive meanwhile, then lets up() write to it directly.
func (r *siteRelay) replay(c net.Conn, w siteWay, upEnded bool) bool {
	written := 0
	for {
		r.mu.Lock()
		if r.overflow {
			r.mu.Unlock()
			return false // bytes were lost while switching: no faithful replay
		}
		if written >= len(r.buf) {
			r.switching = false
			if r.answered {
				r.buf = nil
			}
			r.mu.Unlock()
			break
		}
		d := r.buf[written:]
		written = len(r.buf)
		r.mu.Unlock()
		if m, _ := c.Write(d); m > 0 {
			r.t.upBytes[w.route].Add(int64(m))
		}
	}
	if upEnded {
		if cw, ok := c.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
	}
	return true
}

// tunnelFallThrough redials the tunnel for addr without the route that
// carried cur, which closed before the site's first byte.
func (t *Tunnel) tunnelFallThrough(base context.Context, entry *siteEntry, cur net.Conn, addr string, deadline time.Time) (net.Conn, error) {
	// Without another usable route the drop is left unmarked: a mark would
	// fail every retry for a while.
	if !markConnRefusedIfAlternative(cur, addr) {
		return nil, errNoWay
	}
	ctx, cancel := context.WithDeadline(base, deadline)
	defer cancel()
	t.mu.Lock()
	ways := t.ways
	t.mu.Unlock()
	return t.siteDial(entry, RouteTunnel, ways, "")(ctx, "tcp", addr)
}

// maxTunnelFallThroughs is the number of routes of the pool but one: at most
// one fall-through per alternative route; 0 when the tunnel is not a pool.
func (t *Tunnel) maxTunnelFallThroughs() int {
	if pool, ok := t.client.(*routePool); ok {
		return max(len(pool.clients)-1, 0)
	}
	return 0
}

// connectSite carries one browser connection. It keeps its own counters and
// per-site memory; it never reaches the groups, probes or stall statistics.
// Until the site's first byte it may move to the next way (see siteSwitchWait).
// socks says whether c still waits for the SOCKS reply (the browser port and
// the main port); a plain connection (a tun flow) gets none.
func (t *Tunnel) connectSite(c net.Conn, entry *siteEntry, host, addr string, socks bool, iso ...string) {
	base := t.ctx
	if len(iso) > 0 && iso[0] != "" {
		base = withIsolation(base, iso[0])
	}
	started := t.timeNow()
	entry = entry.forHost(host, started) // memory per host, not per listed entry
	remote, route, strat, tried, err := t.dialSiteWay(base, entry, addr)
	if err != nil {
		for _, x := range tried {
			t.countSite(entry, x.String(), 1, 0)
		}
		t.siteFailed(entry, host, siteFailStage(err), tried, t.timeNow().Sub(started))
		if socks {
			socksReply(c, repHostUnreachable)
			t.siteSocksError(repHostUnreachable, "host unreachable")
		}
		return
	}
	if t.ctx.Err() != nil || socks && socksReply(c, repSucceeded) != nil {
		remote.Close()
		return
	}
	t.siteSucceeded()
	t.siteTotal.Add(1)
	t.siteOpen.Add(1)
	defer t.siteOpen.Add(-1)

	first := siteWay{route, strat}
	next := t.siteNextWays(entry, first)
	r := &siteRelay{t: t, entry: entry, browser: c, started: time.Now(), wrote: make(chan struct{}), events: make(chan relayEvent, 16), finished: make(chan struct{}), canSwitch: len(next) > 0}
	r.setRemote(remote, first)
	defer func() {
		cur, _, _ := r.current()
		r.dropRemote(cur)
		c.Close()
	}()
	upDone := make(chan struct{})
	go func() { r.up(); close(upDone) }()
	names := make([]string, 0, len(tried)+4)
	for _, x := range tried {
		if x != route {
			names = append(names, x.String())
			t.countSite(entry, x.String(), 1, 0)
		}
	}
	names = append(names, wayName(first, remote))
	t.countSite(entry, statWay(first, remote), 1, 0)
	if siteSetupHook != nil {
		siteSetupHook()
	}
	// A listed tunnel site may fall through to the next route (see above).
	falls, maxFalls := 0, 0
	if entry.tunnel || entry.only { // also when the tunnel comes after direct or smart
		maxFalls = t.maxTunnelFallThroughs()
	}

	// An own site may be on any port, where a server may answer late or only
	// after a long upload: only on the web ports is the wait bounded.
	_, port, _ := net.SplitHostPort(addr)
	bounded := !entry.own || port == "80" || port == "443"
	// Off the web ports the server may speak first, or close without a word.
	var early <-chan relayEvent
	if !bounded {
		early = r.events
	}
	select {
	case <-r.wrote:
	case ev := <-early:
		r.events <- ev // for the loop below; there is room
	case <-upDone:
		return // the browser left before sending anything
	}
	// The bounds count from the browser's first bytes, not from a socket it
	// opened early and kept idle.
	requestAt := time.Now()
	wayStart := requestAt
	wait := siteSwitchWait
	if entry.tunnel {
		wait = min(wait, siteTunnelDelay)
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	timerC := timer.C
	var lastWait <-chan time.Time // the bound on waiting when there is nowhere to switch
	upEnded := false
	for {
		closed := false
		select {
		case ev := <-r.events:
			if _, _, gen := r.current(); ev.gen != gen {
				continue
			}
			if ev.answered {
				cur, w, _ := r.current()
				t.countSite(entry, statWay(w, cur), 0, 1)
				entry.note(w.route.String())
				entry.clear(w.route)
				exit := ""
				if w.route == RouteTunnel {
					cur, _, _ := r.current()
					exit = routeIDOf(cur)
					t.noteSiteExit(entry, wayName(w, cur), t.timeNow())
				}
				// A smart-listed site that got the tunnel only after its
				// name failed to resolve keeps what it knew (see dialSiteRoutes).
				if w.route != RouteTunnel || entry.tunnel {
					entry.remember(w.route, exit, t.timeNow(), w.strategy)
				}
				t.siteLastOK.Store(t.timeNow().UnixNano())
				t.wg.Add(1)
				go r.watchStall(entry, w)
				if !upEnded {
					<-upDone
				}
				<-r.finished
				return
			}
			closed = true // closed or failed before a reply: the next way at once
		case <-timerC:
		case <-upDone:
			r.mu.Lock()
			answered := r.answered
			r.mu.Unlock()
			if !answered {
				return // the browser left before any reply: nobody to answer, nothing to mark
			}
			upDone, upEnded = nil, true
			continue
		case <-lastWait:
			if r.browserGone() {
				return
			}
			_, w, _ := r.current()
			t.noReplyFinal(entry, w)
			t.siteFailed(entry, host, siteNoReply, nil, t.timeNow().Sub(started), names...)
			return
		case <-t.ctx.Done():
			return
		}
		r.mu.Lock()
		if r.answered {
			r.mu.Unlock()
			continue // its event is on the way
		}
		if r.gone {
			r.mu.Unlock()
			return // the browser left before any reply: the way did not fail
		}
		if closed && falls < maxFalls && r.way.route == RouteTunnel && r.tlsFlightLocked() &&
			time.Since(wayStart) < siteSwitchWait && time.Since(requestAt) < firstResponseTimeout {
			r.switching = true
			r.gen++ // the dropped remote can no longer answer into this connection
			cur := r.cur
			r.mu.Unlock()
			falls++
			entry.forgetExit(routeIDOf(cur)) // the remembered exit failed: not preferred again
			nc, err := t.tunnelFallThrough(base, entry, cur, addr, requestAt.Add(firstResponseTimeout))
			r.dropRemote(cur)
			if err != nil {
				t.noReplyFinal(entry, siteWay{route: RouteTunnel})
				t.siteFailed(entry, host, siteNoReply, nil, t.timeNow().Sub(started), names...)
				return
			}
			dropped, next := wayName(siteWay{route: RouteTunnel}, cur), wayName(siteWay{route: RouteTunnel}, nc)
			t.siteNote(entry, "fallthrough", "%s dropped by %s before a reply, trying %s", entry.label(), dropped, next)
			names = append(names, next)
			t.countSite(entry, next, 1, 0)
			r.setRemote(nc, siteWay{route: RouteTunnel})
			if !r.replay(nc, siteWay{route: RouteTunnel}, upEnded) {
				return
			}
			wayStart = time.Now()
			continue
		}
		if len(next) == 0 || !r.tlsFlightLocked() {
			w := r.way
			r.mu.Unlock()
			if closed {
				t.noReplyFinal(entry, w)
				t.siteFailed(entry, host, siteNoReply, nil, t.timeNow().Sub(started), names...)
				return
			}
			// Nowhere to switch to, or too much sent to replay: a slow site
			// is still a site, so keep waiting on this way, for a while.
			timerC = nil
			if lastWait == nil && bounded {
				lastWait = time.After(siteLastWayWait)
			}
			continue
		}
		r.switching = true
		r.gen++ // the old remote can no longer answer into this connection
		cur, w := r.cur, r.way
		r.mu.Unlock()
		t.markWayBad(entry, w)
		// No reply counts like an early stall for the tunnel-only rule.
		if now := t.timeNow(); entry.tunnel && w.route != RouteTunnel && entry.noteEarlyStall(now) && entry.useTunnelOnly(now) {
			t.siteNote(entry, "tunnel-only", "%s uses the tunnel for 24 h after no reply on %s", entry.label(), w)
		}
		r.dropRemote(cur)
		var nc net.Conn
		for len(next) > 0 && nc == nil {
			nw := next[0]
			next = next[1:]
			r.mu.Lock()
			r.canSwitch = len(next) > 0
			r.mu.Unlock()
			conn, err := t.dialWay(base, entry, nw, addr)
			if err != nil {
				names = append(names, nw.String())
				t.countSite(entry, nw.route.String(), 1, 0)
				t.siteDialFailed(entry, nw.route, err, t.timeNow())
				var dnsErr *net.DNSError
				if nw.route == RouteSmart && !errors.Is(err, errSiteDoT) && !errors.Is(err, errDestinationRefused) && !errors.As(err, &dnsErr) {
					entry.markStrategyBad(nw.strategy, t.timeNow().Add(siteBadFor))
				}
				continue
			}
			nc = conn
			names = append(names, wayName(nw, nc))
			t.countSite(entry, statWay(nw, nc), 1, 0)
			r.setRemote(nc, nw)
			if !r.replay(nc, nw, upEnded) {
				return
			}
			wayStart = time.Now()
		}
		if nc == nil {
			t.siteFailed(entry, host, siteNoReply, nil, t.timeNow().Sub(started), names...)
			return
		}
		timer.Reset(wait)
		timerC = timer.C
	}
}

// watchStall marks a direct or smart way bad for the site once, when early
// in the connection a request of the browser has waited siteStallWait
// without a byte back. A quiet connection
// with nothing asked (a WebSocket at rest, a kept-alive socket) is never a
// stall, and the connection itself is left alone.
func (r *siteRelay) watchStall(entry *siteEntry, w siteWay) {
	defer r.t.wg.Done()
	wait := siteStallWait
	tick := time.NewTicker(max(wait/4, 10*time.Millisecond))
	defer tick.Stop()
	for {
		select {
		case <-r.finished:
			return
		case <-r.t.ctx.Done():
			return
		case <-tick.C:
		}
		r.mu.Lock()
		waiting := r.requestWaiting && !r.frozen
		stalled := waiting && time.Since(r.lastUp) >= wait
		got := r.downTotal
		cur := r.cur
		r.mu.Unlock()
		if stalled {
			// A stall on the tunnel, or a late one, is noted only.
			early := got < siteStallEarlyBytes && time.Since(r.started) < siteStallEarlyAge
			now := r.t.timeNow()
			if w.route != RouteTunnel && early {
				entry.note(ownStalled)
				r.t.markWayBadRated(entry, w, false)
				r.weighBad(w)
				r.t.siteNote(entry, "stall", "%s stalled on %s after %d KB", entry.label(), w, got/1024)
				// One stall can be a slow reply; a second one soon after is not.
				if entry.tunnel && r.claimEarly() && entry.noteEarlyStall(now) && entry.useTunnelOnly(now) {
					r.t.siteNote(entry, "tunnel-only", "%s uses the tunnel for 24 h after a stall on %s", entry.label(), w)
				}
			} else {
				r.t.siteNote(entry, "stall", "%s stalled on %s after %d KB (not marked)", entry.label(), wayName(w, cur), got/1024)
			}
			return
		}
	}
}
