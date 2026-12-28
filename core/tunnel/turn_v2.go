package tunnel

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	links "github.com/mrgluek/passage-link/link"
	"github.com/mrgluek/passage/core/internal/handshake"
	"github.com/mrgluek/passage/core/internal/mpath"
)

// turn-v2 carries the same sealed record stream as turn-v1 over relay
// allocations, with providers for the credentials, a cloak that frames each
// packet, and the multipath transport (internal/mpath) that spreads the
// stream over the allocations and paces each one at its provider's rate. A
// path is one allocation.
// A route has one or more providers; their paths are mixed in one session,
// whose sequence space is shared by all of them, so a provider only changes
// which allocation a packet leaves on and how fast that allocation may go.
//
// Allocations belong to the route, not to a session: an idle session hands its
// healthy allocations back to a small pool of the provider they came from and
// the next session takes them, so sessions that come and go reuse allocations
// instead of opening new ones. A provider holds at most its path
// count plus one allocations at any time, pooled, in use or being opened.

const (
	turnV2DefaultRateKB = links.TURNV2DefaultRateKB
	turnV2MaxData       = 1300 // largest ChannelData payload: an ARQ packet plus the cloak
	relayCooldown       = 30 * time.Second
	pathDrain           = time.Second // an old path stays this long after its replacement is up

	// How often a path's allocation is refreshed and the credentials' age is checked.
	turnV2RefreshEvery = 4 * time.Minute
	turnV2AgeEvery     = time.Minute
	// A provider that cannot give a path is asked again after this long, or
	// when its own backoff ends, whichever is later.
	turnV2RetryEvery = 5 * time.Second
	turnV2RetryMax   = 5 * time.Minute
	// An idle allocation waits for the next session this long; its lifetime
	// on the relay is 600 s and is refreshed at least every 4 minutes while
	// in use, so one that was refreshed less than turnV2PoolMaxAge ago is
	// still good.
	turnV2PoolIdle    = 2 * time.Minute
	turnV2PoolMaxAge  = 4 * time.Minute  // permissions last 300 s, so a path not refreshed for this long is released
	turnV2PoolFresh   = time.Minute      // an idle path older than this is refreshed before it is handed out
	turnV2HeardWithin = 10 * time.Second // a path is pooled only if the exit answered on it this recently
	turnV2OpenWait    = 20 * time.Second // one relay allocation attempt
	// A path the session closed on purpose is not handed out again for this
	// long: the exit may still hold its old entry for that address (its idle
	// timer is a keep-alive interval plus the dead-path wait), and a new path
	// of the same session would be taken for the old one.
	turnV2RetireHold = 10 * time.Second
	// Streams per session: the multipath session carries many.
	turnV2Streams = 64
)

// How long a dial waits for credentials; a cold paced flow alone takes about
// 20 s. A variable for tests.
var turnV2CredWait = 45 * time.Second

// TURNV2Options are what the host gives a turn-v2 route besides its link.
type TURNV2Options struct {
	// Dir is a private directory; the service-guest provider keeps its guest
	// identity there (mode 0600). Empty keeps it in memory.
	Dir string
	// Network is a short key of the current network; the guest provider
	// restarts its no-reply backoff when it changes.
	Network string
	// Log receives short status lines. They never carry credentials,
	// identifiers or relay addresses.
	Log func(string)
	// guests is where routes find a guest they share; nil shares it within
	// the route only.
	guests *guestShares
}

// turnV2Events counts what happened to the paths of a route. Counts only:
// no addresses, names or credentials.
type turnV2Events struct {
	opened, reused, lost atomic.Int64 // paths opened, taken from the idle pool, lost while a session ran
	rejoins              atomic.Int64 // paths added to a session that had none left
	graceEnded, resets   atomic.Int64 // sessions that ended without a peer, or were reset by it
	sent, resent         atomic.Int64 // data packets of finished sessions
}

// turnV2Entry is one provider of a route: its credentials, how many paths it
// carries and how fast each may go.
type turnV2Entry struct {
	idx        int
	kind       string
	creds      *credManager
	rateKB     int
	want       int
	dialIP     string
	sni        string
	publicOnly bool // dial public relay addresses only
	choice     *transportChoice
	live       atomic.Int64 // its paths up now, over all sessions
	allocs     atomic.Int64 // allocations held (in use or idle), being opened or released
	authFails  atomic.Int64 // allocation attempts in a row the relay rejected

	mu       sync.Mutex
	next     int
	cooldown map[string]time.Time
	idle     []*turnPath // healthy allocations waiting for a session, newest last
	fails    int         // attempts in a row that failed
	holdOff  time.Time   // no attempt before this
	holdErr  error       // why; carries a class and a step label, never an address
}

type turnV2 struct {
	p       links.TURNV2Params
	entries []*turnV2Entry
	log     func(string)
	events  turnV2Events
	diag    turnDiag
	live    atomic.Int64                  // paths up now, over all sessions
	cur     atomic.Pointer[turnV2Session] // the newest session
	bytes   atomic.Int64                  // framed bytes sent and received
	mkey    []byte                        // multipath packet key
	sealed  bool                          // the route has an exit key: its packets are sealed
	total   int                           // paths a session wants over all providers
	janitor sync.Once
	closed  atomic.Bool // the route is closed: nothing goes back to the pool

	refreshEvery, ageEvery, retryEvery time.Duration

	mu     sync.Mutex
	rate   float64 // KB/s
	rateAt time.Time
	rateB  int64
}

// NewTURNV2Client returns a client for a turn-v2 route. It takes the exit_pub
// of the route, nil for a route without one.
func NewTURNV2Client(p links.TURNV2Params, exitKey links.ExitKey, opt TURNV2Options) (*WSSClient, error) {
	r := links.Route{ID: "turn", Type: "turn", Wire: "turn-v2", Params: turnV2RouteParams(p)}
	if ok, err := links.ValidateRoute(r); err != nil || !ok {
		return nil, errors.New("invalid TURN route")
	}
	if _, err := newCloak(p.Cloak, p.Key, false); err != nil {
		return nil, err
	}
	p = p.Usable() // entries of kinds from a later version are left out
	v := &turnV2{p: p, log: opt.Log, refreshEvery: turnV2RefreshEvery, ageEvery: turnV2AgeEvery, retryEvery: turnV2RetryEvery}
	plan := p.PathPlan()
	v.mkey = wssKey(p.Key, nil, "turn-v2 mpath")
	for _, n := range plan {
		v.total += n
	}
	v.total = min(v.total, 20)
	if opt.guests == nil {
		opt.guests = &guestShares{}
	}
	for i, e := range p.Providers {
		provider, err := newTURNProvider(e, opt)
		if err != nil {
			return nil, err
		}
		if g, ok := provider.(*guestProvider); ok {
			opt.guests.attach(g)
		}
		label := "relay provider"
		if len(p.Providers) > 1 {
			label += fmt.Sprintf(" %d", i+1)
		}
		cm := newCredManager(provider, opt.Log)
		cm.label = label
		v.entries = append(v.entries, &turnV2Entry{idx: i, kind: e.Kind, creds: cm, rateKB: cmp.Or(int(e.RateKB), turnV2DefaultRateKB), want: plan[i], dialIP: e.DialIP, sni: e.SNI, publicOnly: publicOnly(provider), cooldown: map[string]time.Time{}, choice: newTransportChoice(e)})
	}
	c, err := NewWSSClient(links.WSSParams{Endpoint: "wss://example.org/", Key: p.Key}, exitKey)
	if err != nil {
		return nil, err
	}
	c.params.Key = wssKey(p.Key, nil, "turn-v2")
	c.turnV2 = v
	v.sealed = c.exit != nil
	for _, e := range v.entries {
		e.creds.base = c.life
	}
	return c, nil
}

// turnV2RouteParams is the generic form of p, for the shared validator.
func turnV2RouteParams(p links.TURNV2Params) map[string]any {
	list := make([]any, len(p.Providers))
	for i, e := range p.Providers {
		cfg := make(map[string]any, len(e.Cfg))
		for k, v := range e.Cfg {
			cfg[k] = v
		}
		relays := make([]any, len(e.Relays))
		for j, r := range e.Relays {
			relays[j] = r
		}
		list[i] = map[string]any{"kind": e.Kind, "cfg": cfg, "relays": relays, "paths": int(e.Paths), "rate_kb": int(e.RateKB), "dial_ip": e.DialIP, "sni": e.SNI}
	}
	return map[string]any{"exit": p.Exit, "key": p.Key, "providers": list, "paths": int(p.Paths), "cloak": p.Cloak}
}

// turnPath is one allocation: a relay wire and a cloak. It outlives a session
// when the session hands it back to the pool.
type turnPath struct {
	wire      *turnWire
	cloak     Cloak
	seq       atomic.Uint32
	gen       int // credential generation it was opened with
	e         *turnV2Entry
	v         *turnV2
	refreshed atomic.Int64 // unix nanoseconds of the last allocation refresh
	stale     atomic.Bool  // do not reuse: the credentials or the allocation are suspect
	idleSince time.Time
	holdUntil time.Time // pooled but not handed out before this time
	once      sync.Once
	transport relayTransport
	rung      rung         // the step of the transport order it was opened at
	answered  atomic.Bool  // the exit sent something on it
	fault     atomic.Int32 // pathFault already known, such as a failed refresh
}

// release gives the allocation back to the relay (a refresh with lifetime 0,
// best effort) before the socket goes, so allocations are not left behind on
// the relay. It is idempotent.
func (p *turnPath) release() {
	p.once.Do(func() {
		go func() {
			defer p.e.allocs.Add(-1)
			defer p.wire.close()
			select {
			case <-p.wire.done:
				return
			default:
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			p.wire.request(ctx, 4, []turnAttr{{0xd, turnU32(0)}}, true)
		}()
	})
}

func (p *turnPath) refresh(ctx context.Context) error {
	_, err := p.wire.request(ctx, 4, []turnAttr{{0xd, turnU32(600)}}, true)
	if err == nil {
		err = p.wire.bind(ctx)
	}
	if err == nil {
		p.refreshed.Store(time.Now().UnixNano())
	}
	return err
}

// healthy reports whether an idle allocation can carry a session again.
func (p *turnPath) healthy(now time.Time) bool {
	select {
	case <-p.wire.done:
		return false
	default:
	}
	return !p.stale.Load() && now.Sub(time.Unix(0, p.refreshed.Load())) < turnV2PoolMaxAge
}

var (
	errRelayUnreachable = errors.New("relay unreachable")
	errRelayRefused     = errors.New("relay refused")
	errRelayBusy        = errors.New("relay allocations in use")
	errCredPending      = errors.New("credentials still being fetched")
)

// relayError drops the detail of a network error, which holds an address.
func relayError(err error) error {
	switch {
	case errors.Is(err, errTURNAuth):
		return errTURNAuth
	case errors.Is(err, context.Canceled):
		return context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded
	}
	var ne net.Error
	if errors.As(err, &ne) {
		return errRelayUnreachable
	}
	return errRelayRefused
}

// openPath gets credentials from e and opens one allocation. A relay that
// rejects the credentials makes one new fetch; a relay that does not answer
// is put aside for a while and the next address is tried.
func (v *turnV2) openPath(ctx context.Context, e *turnV2Entry) (*turnPath, error) {
	if p := v.takeIdle(ctx, e); p != nil {
		v.events.reused.Add(1)
		return p, nil
	}
	// A client never holds more allocations of a provider than it plans for
	// plus one to replace a path with: sessions come and go.
	if e.allocs.Add(1) > int64(e.want+1) {
		e.allocs.Add(-1)
		return nil, errRelayBusy
	}
	p, err := v.openPathSlot(ctx, e)
	if err != nil {
		e.allocs.Add(-1)
	}
	return p, err
}

// fetchCreds waits until a provider of the route has credentials, as a first
// dial would, or ctx ends. A fetch it started goes on.
func (v *turnV2) fetchCreds(ctx context.Context) {
	for _, e := range v.entries {
		if _, _, err := e.creds.Get(ctx); err == nil || ctx.Err() != nil {
			return
		}
	}
}

func (v *turnV2) openPathSlot(ctx context.Context, e *turnV2Entry) (*turnPath, error) {
	var last error = errRelayUnreachable
	for attempt := 0; attempt < 2; attempt++ {
		cctx, cancel := context.WithTimeout(ctx, e.creds.credWait())
		creds, gen, err := e.creds.Get(cctx)
		waited := cctx.Err()
		cancel()
		if err != nil {
			if errors.Is(waited, context.DeadlineExceeded) {
				return nil, errCredPending // this wait ran out; the fetch goes on
			}
			return nil, err
		}
		actx, cancel := context.WithTimeout(ctx, turnV2OpenWait)
		w, addr, err := v.allocate(actx, e, creds, gen)
		cancel()
		if errors.Is(err, errTURNAuth) {
			e.creds.Invalidate(gen)
			e.authFails.Add(1)
			last = err
			continue
		}
		if err != nil {
			return nil, err
		}
		e.authFails.Store(0)
		cloak, err := newCloak(v.p.Cloak, v.p.Key, v.sealed)
		if err != nil {
			w.close()
			return nil, err
		}
		p := &turnPath{wire: w, cloak: cloak, gen: gen, e: e, v: v, transport: rungTransport[addr.rung], rung: addr.rung}
		p.refreshed.Store(time.Now().UnixNano())
		v.events.opened.Add(1)
		v.diag.noteOpened(p.transport)
		return p, nil
	}
	return nil, last
}

func (v *turnV2) allocate(ctx context.Context, e *turnV2Entry, creds Credentials, gen int) (*turnWire, relayAddr, error) {
	e.mu.Lock()
	start := e.next
	e.next++
	e.mu.Unlock()
	rotated := make([]string, len(creds.Relays))
	for i := range rotated {
		rotated[i] = creds.Relays[(start+i)%len(creds.Relays)]
	}
	tried := map[string]bool{}
	next := func() []relayAddr {
		order := e.choice.order(rotated, gen, time.Now())
		e.mu.Lock()
		defer e.mu.Unlock()
		return slices.DeleteFunc(order, func(a relayAddr) bool { return tried[a.uri] || !time.Now().After(e.cooldown[a.uri]) })
	}
	order := next()
	if len(order) == 0 {
		return nil, relayAddr{}, errRelayUnreachable
	}
	var last error
	retried := false
	// A guess that rejected the credentials while no offered address has
	// opened yet.
	var rejected *relayAddr
	giveUp := func(err error) (*turnWire, relayAddr, error) {
		if rejected != nil {
			e.choice.setGuessRenewed(true)
			err = errTURNAuth
		}
		return nil, relayAddr{}, err
	}
	for len(order) > 0 {
		a := order[0]
		order = order[1:]
		tried[a.uri] = true
		lead := e.choice.lead()
		relay, transport := a.uri, rungTransport[a.rung]
		started := time.Now()
		octx, cancel := ctx, context.CancelFunc(func() {})
		if a.guessed {
			octx, cancel = context.WithTimeout(ctx, guessOpenWait)
		}
		w, err := openTURNTarget(octx, turnTarget{Relay: relay, Exit: v.p.Exit, Username: creds.Username, Credential: creds.Credential, DialIP: e.dialIP, SNI: e.sni, MaxData: turnV2MaxData, PublicOnly: e.publicOnly})
		cancel()
		if err == nil {
			switch {
			case a.guessed:
				e.choice.setGuessRenewed(false)
			case rejected != nil: // the credentials are good, the guess is not
				e.choice.guessFailed(rejected.rung, faultAuth, time.Now())
			}
			return w, a, nil
		}
		fault := openFault(err, transport)
		if ctx.Err() != nil && time.Since(started) < pathConfirmWait {
			fault = faultNone // the caller's time ran out: nothing to hold against the relay
		}
		v.diag.noteOpenFailed(transport, fault)
		if a.guessed && fault == faultAuth && (e.choice.mayRenewForGuess() || e.creds.superseded(gen)) {
			// Judged after the offered addresses; no cooldown, so that new
			// credentials try it again.
			rejected, last = &a, errRelayRefused
			continue
		}
		switch {
		case noNetwork(err):
		case a.guessed:
			e.choice.guessFailed(a.rung, fault, time.Now())
		default:
			e.choice.died(a.rung, fault, time.Now())
		}
		took := time.Since(started)
		err = relayError(err)
		// An address this client made up must not by itself make the provider
		// hand out new credentials.
		if a.guessed && errors.Is(err, errTURNAuth) {
			err = errRelayRefused
		}
		if errors.Is(err, errTURNAuth) {
			return nil, relayAddr{}, err
		}
		if ctx.Err() != nil {
			if fault == faultNone {
				return nil, relayAddr{}, err
			}
			return giveUp(err)
		}
		last = err
		// The only address of the preferred step is tried once more at once,
		// if there is time for it, rather than after its cooldown; without
		// time it stays free for the next dial.
		if !a.guessed && !slices.ContainsFunc(order, func(o relayAddr) bool { return o.rung == a.rung }) && e.choice.wantsMore(a.rung, time.Now()) {
			if dl, ok := ctx.Deadline(); !retried && (!ok || time.Until(dl) > took) {
				retried = true
				order = append([]relayAddr{a}, order...)
			}
			continue
		}
		e.mu.Lock()
		e.cooldown[relay] = time.Now().Add(relayCooldown)
		e.mu.Unlock()
		// The failure moved the choice: go on with the new step in this dial.
		if e.choice.lead() != lead {
			order = next()
		}
	}
	return giveUp(last)
}

// takeIdle returns a healthy idle allocation of e, newest first, or nil. One
// that has waited a while is refreshed first (its permission on the relay
// lasts 300 s); one that cannot be refreshed is released.
func (v *turnV2) takeIdle(ctx context.Context, e *turnV2Entry) *turnPath {
	for {
		now := time.Now()
		e.mu.Lock()
		i := len(e.idle) - 1
		for i >= 0 && now.Before(e.idle[i].holdUntil) {
			i--
		}
		if i < 0 {
			e.mu.Unlock()
			return nil
		}
		p := e.idle[i]
		e.idle = append(e.idle[:i:i], e.idle[i+1:]...)
		e.mu.Unlock()
		if !p.healthy(now) || p.gen < e.creds.Gen() {
			p.release() // dead, or from before the last credential rotation
			continue
		}
		drainData(p.wire.data) // what arrived while idle must not starve the refresh
		if now.Sub(time.Unix(0, p.refreshed.Load())) > turnV2PoolFresh {
			rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			err := p.refresh(rctx)
			cancel()
			if err != nil {
				p.release()
				continue
			}
		}
		drainData(p.wire.data) // what arrived while it was idle belongs to an ended session
		return p
	}
}

func drainData(ch chan []byte) {
	for {
		select {
		case <-ch:
		default:
			return
		}
	}
}

// putIdle keeps p for the next session, or releases it when the pool is full.
// With hold set, p is not handed out before turnV2RetireHold has passed.
func (v *turnV2) putIdle(p *turnPath, hold bool) {
	e := p.e
	if !p.healthy(time.Now()) || v.closed.Load() {
		p.release()
		return
	}
	e.mu.Lock()
	if v.closed.Load() || len(e.idle) >= e.want {
		e.mu.Unlock()
		p.release()
		return
	}
	p.idleSince = time.Now()
	p.holdUntil = time.Time{}
	if hold {
		p.holdUntil = p.idleSince.Add(turnV2RetireHold)
	}
	e.idle = append(e.idle, p)
	e.mu.Unlock()
}

// sweep releases idle allocations that waited too long.
func (v *turnV2) sweep(all bool) {
	now := time.Now()
	for _, e := range v.entries {
		e.mu.Lock()
		keep := e.idle[:0]
		var drop []*turnPath
		for _, p := range e.idle {
			if all || now.Sub(p.idleSince) > turnV2PoolIdle || !p.healthy(now) {
				drop = append(drop, p)
			} else {
				keep = append(keep, p)
			}
		}
		e.idle = keep
		e.mu.Unlock()
		for _, p := range drop {
			p.release()
		}
	}
}

func (v *turnV2) runJanitor(life context.Context) {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			v.sweep(false)
		case <-life.Done():
			v.closed.Store(true) // sessions that end later release their paths instead of pooling them
			v.sweep(true)
			return
		}
	}
}

// failed puts provider e on hold after a failed attempt: its own backoff and
// the longer of that and its credential manager's.
func (v *turnV2) failed(e *turnV2Entry, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.fails++
	e.holdErr = err
	d := v.retryEvery << min(e.fails-1, 6) // a provider that keeps failing is not asked every few seconds
	e.holdOff = time.Now().Add(min(max(d, e.creds.Backoff()), turnV2RetryMax))
}

func (v *turnV2) succeeded(e *turnV2Entry) {
	e.mu.Lock()
	e.fails, e.holdOff = 0, time.Time{}
	e.mu.Unlock()
}

func (e *turnV2Entry) onHold(now time.Time) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return now.Before(e.holdOff)
}

// turnLease is one session's use of an allocation: the mpath.Path. Closing it
// ends the use; the allocation goes back to the pool when it proved itself.
type turnLease struct {
	p        *turnPath
	s        *turnV2Session
	stop     chan struct{}
	once     sync.Once
	heard    atomic.Int64 // unix nanoseconds of the last packet from the exit; 0 before the first
	since    time.Time    // when the session took the path
	dropped  atomic.Bool  // closed on purpose by the session, not lost
	retiring atomic.Bool  // a replacement is being opened or is up
	out      chan []byte  // stream relays (TLS): writes must not block the session
}

func (l *turnLease) Rate() int { return l.p.e.rateKB * 1000 }

func (l *turnLease) Read(b []byte) (int, error) {
	for {
		select {
		case <-l.stop:
			return 0, net.ErrClosed
		default:
		}
		select {
		case d := <-l.p.wire.data:
			inner, ok := l.p.cloak.Unwrap(d)
			if !ok {
				continue
			}
			select {
			case <-l.stop:
				return 0, net.ErrClosed
			default:
			}
			now := time.Now()
			l.heard.Store(now.UnixNano())
			if !l.p.answered.Load() && l.p.answered.CompareAndSwap(false, true) {
				l.p.v.diag.noteAnswered(l.p.transport)
				l.p.e.choice.answered(l.p.rung, now)
			} else {
				l.p.e.choice.heard(l.p.rung, now)
			}
			l.p.v.bytes.Add(int64(len(d)))
			l.s.agg.n.Add(int64(len(d)))
			return copy(b, inner), nil
		case <-l.p.wire.done:
			return 0, io.EOF
		case <-l.stop:
			return 0, net.ErrClosed
		}
	}
}

func (l *turnLease) Write(b []byte) (int, error) {
	select {
	case <-l.stop:
		return 0, net.ErrClosed
	default:
	}
	framed := l.p.cloak.Wrap(l.p.seq.Add(1)-1, b)
	l.p.v.bytes.Add(int64(len(framed)))
	if l.out == nil {
		if err := l.p.wire.send(framed); err != nil {
			return 0, err
		}
		return len(b), nil
	}
	select {
	case l.out <- framed:
	default: // a stalled stream: dropped like a lost packet, the transport resends
	}
	return len(b), nil
}

func (l *turnLease) writer() {
	for {
		select {
		case b := <-l.out:
			if l.p.wire.send(b) != nil {
				return
			}
		case <-l.stop:
			return
		case <-l.p.wire.done:
			return
		}
	}
}

// Retire is called when the session closes the path because it is idle.
func (l *turnLease) Retire() { l.dropped.Store(true) }

func (l *turnLease) Close() error {
	l.once.Do(func() {
		close(l.stop)
		s := l.s
		s.mu.Lock()
		ended := s.endedLocked()
		delete(s.leases, l)
		s.counts[l.p.e.idx]--
		if len(s.leases) == 0 && s.conn != nil && !s.endedLocked() {
			s.empty = true
		}
		s.mu.Unlock()
		l.p.e.live.Add(-1)
		l.p.v.live.Add(-1)
		l.p.v.diag.noteUp(l.p.transport, -1)
		if !l.dropped.Load() && !ended {
			l.p.v.events.lost.Add(1)
		}
		// Only a path that was let go on purpose, or whose session ended, and
		// that the exit answered a moment ago, is worth keeping: a path that
		// went silent in a running session is dead or has lost its permission.
		recent := time.Since(time.Unix(0, l.heard.Load())) < turnV2HeardWithin
		if l.heard.Load() != 0 && recent && (l.dropped.Load() || ended) && !l.p.stale.Load() {
			l.p.v.putIdle(l.p, l.dropped.Load() && !ended)
		} else {
			// Given up: count why, unless the route itself is closing.
			if !l.p.v.closed.Load() {
				fault, answered := l.deathOf(ended), l.p.answered.Load()
				l.p.v.diag.noteDeath(l.p.transport, fault, answered)
				if !answered {
					l.p.e.choice.died(l.p.rung, fault, time.Now())
				}
			}
			l.p.release()
		}
	})
	return nil
}

// turnV2Session is one multipath session of a route: the providers' leases
// and the counts per provider.
type turnV2Session struct {
	v      *turnV2
	conn   *mpath.Conn
	agg    *countingConn // bytes received on any path, for the route's receive count
	ctx    context.Context
	cancel context.CancelFunc

	mu     sync.Mutex
	leases map[*turnLease]struct{}
	counts []int // leases per provider, by entry index
	empty  bool  // every path was lost; the next one rejoins
}

func newTurnV2Session(v *turnV2, life context.Context) *turnV2Session {
	s := &turnV2Session{v: v, agg: &countingConn{}, leases: map[*turnLease]struct{}{}, counts: make([]int, len(v.entries))}
	s.ctx, s.cancel = context.WithCancel(life)
	return s
}

// count is how many paths of e the session holds.
func (s *turnV2Session) count(e *turnV2Entry) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.counts[e.idx]
}

// ended reports whether the multipath session is over.
func (s *turnV2Session) ended() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.endedLocked()
}

func (s *turnV2Session) endedLocked() bool {
	c := s.conn
	if c == nil {
		return false
	}
	select {
	case <-c.Done():
		return true
	default:
		return false
	}
}

// candidates are the providers that may take one more path of this session,
// the least filled first (counted against their plan), in route order on a tie.
func (s *turnV2Session) candidates(skip map[*turnV2Entry]bool) []*turnV2Entry {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*turnV2Entry
	for _, e := range s.v.entries {
		if skip[e] || s.counts[e.idx] >= e.want || e.onHold(now) {
			continue
		}
		out = append(out, e)
	}
	slices.SortStableFunc(out, func(a, b *turnV2Entry) int {
		return cmp.Compare(s.counts[a.idx]*b.want, s.counts[b.idx]*a.want)
	})
	return out
}

var errProvidersHeld = errors.New("relay providers unavailable")

// dial gives the multipath session its next path: from the provider with the
// most room, or, when that one fails, from the next. Only when every provider
// fails does it return an error. A provider that fails goes on hold while the
// others carry the session; a lost path is replaced from whichever provider
// is now the least filled, which is the one that lost it.
func (s *turnV2Session) dial(ctx context.Context) (mpath.Path, error) {
	skip := map[*turnV2Entry]bool{}
	var firstErr error
	for ctx.Err() == nil {
		c := s.candidates(skip)
		if len(c) == 0 {
			break
		}
		e := c[0]
		p, err := s.v.openPath(ctx, e)
		if err != nil {
			skip[e] = true
			if firstErr == nil || errors.Is(firstErr, errRelayBusy) {
				firstErr = err
			}
			if !errors.Is(err, errRelayBusy) && !errors.Is(err, errCredPending) && ctx.Err() == nil { // busy is our own bound, not the provider's fault
				s.v.failed(e, err)
			}
			continue
		}
		s.v.succeeded(e)
		return s.lease(p), nil
	}
	if ctx.Err() != nil {
		if errors.Is(firstErr, errCredPending) {
			return nil, firstErr
		}
		return nil, ctx.Err()
	}
	if firstErr == nil { // every provider is waiting out a failure: say why
		for _, e := range s.v.entries {
			e.mu.Lock()
			err := e.holdErr
			e.mu.Unlock()
			if firstErr == nil && err != nil {
				firstErr = err
			}
		}
	}
	return nil, cmp.Or(firstErr, errProvidersHeld)
}

func (s *turnV2Session) lease(p *turnPath) *turnLease {
	l := &turnLease{p: p, s: s, stop: make(chan struct{}), since: time.Now()}
	if p.wire.stream {
		l.out = make(chan []byte, 64)
		go l.writer()
	}
	s.mu.Lock()
	s.leases[l] = struct{}{}
	s.counts[p.e.idx]++
	if s.empty { // the exit keeps the session through its grace window and takes this path into it
		s.empty = false
		s.v.events.rejoins.Add(1)
	}
	s.mu.Unlock()
	p.e.live.Add(1)
	s.v.live.Add(1)
	s.v.diag.noteUp(p.transport, 1)
	return l
}

func (s *turnV2Session) list() []*turnLease {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*turnLease, 0, len(s.leases))
	for l := range s.leases {
		out = append(out, l)
	}
	return out
}

// drop closes a path on purpose; the transport dials a replacement if the
// session is short of paths.
func (s *turnV2Session) drop(l *turnLease, stale bool) {
	if stale {
		l.p.stale.Store(true)
	}
	l.dropped.Store(true)
	l.Close()
}

// replace opens a new path of the same provider next to old and retires old
// after a short overlap, so the session never goes short of a path on the way.
// A broken old path goes even when no replacement could be opened (the
// transport refills the slot); a working one stays until the next check.
func (s *turnV2Session) replace(old *turnLease, broken bool) {
	if !old.retiring.CompareAndSwap(false, true) {
		return
	}
	p, err := s.v.openPath(s.ctx, old.p.e)
	if err != nil {
		if broken {
			s.drop(old, true)
		} else {
			old.retiring.Store(false)
		}
		return
	}
	s.mu.Lock()
	c := s.conn
	_, still := s.leases[old]
	s.mu.Unlock()
	if !still { // the shrink retired old while the new path was opening
		s.v.putIdle(p, false)
		return
	}
	nl := s.lease(p)
	if c == nil {
		s.drop(nl, false)
		return
	}
	id, err := c.AddPath(nl, 0)
	if err != nil {
		s.drop(nl, false)
		old.retiring.Store(false)
		return
	}
	// The old path stays until the exit has answered the new one. A new path
	// that is not confirmed in time is given up and a working old one stays.
	confirmed := s.confirmed(c, id, pathConfirmWait)
	if !confirmed && !broken {
		s.drop(nl, true)
		old.retiring.Store(false)
		return
	}
	if confirmed {
		select {
		case <-time.After(pathDrain):
		case <-s.ctx.Done():
		}
	}
	s.drop(old, true)
}

// confirmed waits until path id of c has been answered by the exit.
func (s *turnV2Session) confirmed(c *mpath.Conn, id int, wait time.Duration) bool {
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		for _, ps := range c.Stats().Paths {
			if ps.ID == id && ps.Confirmed {
				return true
			}
		}
		select {
		case <-tick.C:
		case <-deadline.C:
			return false
		case <-s.ctx.Done():
			return false
		}
	}
}

// maintain refreshes the allocations, and replaces those opened with
// credentials older than the current ones.
func (s *turnV2Session) maintain() {
	// Every path is refreshed when its own last refresh is older than
	// refreshEvery, whatever sessions it has served: a path that moved
	// through the pool keeps the rhythm its permission needs.
	refresh := time.NewTicker(max(min(s.v.refreshEvery/4, 30*time.Second), 10*time.Millisecond))
	defer refresh.Stop()
	age := time.NewTicker(s.v.ageEvery)
	defer age.Stop()
	var rotating atomic.Bool
	for {
		select {
		case <-refresh.C:
			for _, l := range s.list() {
				if time.Since(time.Unix(0, l.p.refreshed.Load())) < s.v.refreshEvery {
					continue
				}
				rctx, cancel := context.WithTimeout(s.ctx, 10*time.Second)
				err := l.p.refresh(rctx)
				cancel()
				if err == nil {
					continue
				}
				fault := faultTimeout
				switch {
				case errors.Is(err, errTURNAuth):
					l.p.e.creds.Invalidate(l.p.gen)
					fault = faultAuth
				case !errors.Is(err, errTURNTimeout) && !errors.Is(err, context.DeadlineExceeded):
					fault = openFault(err, l.p.transport)
				}
				if s.ctx.Err() == nil {
					l.p.fault.Store(int32(fault))
				}
				l.p.stale.Store(true)
				go s.replace(l, true)
			}
		case <-age.C:
			// Proactive refresh: new credentials, then new paths one at a time
			// (each new path first, then its old one goes, which frees the
			// slot for the next), so rotating all paths does not wait on the
			// allocation bound.
			if !rotating.CompareAndSwap(false, true) {
				continue
			}
			go func() {
				defer rotating.Store(false)
				for _, e := range s.v.entries {
					_, gen, err := e.creds.Renew(s.ctx)
					if err != nil {
						continue
					}
					for _, l := range s.list() {
						if s.ctx.Err() != nil {
							return
						}
						if l.p.e == e && l.p.gen < gen {
							s.replace(l, false)
						}
					}
				}
			}()
		case <-s.ctx.Done():
			return
		}
	}
}

// watch records how the session ended and lets go of what it still holds.
func (s *turnV2Session) watch() {
	<-s.conn.Done()
	st := s.conn.Stats()
	// Out of cur first: the totals below take over this session's counts, and
	// a status read must not add them twice or report its stale RTT.
	s.v.cur.CompareAndSwap(s, nil)
	s.v.events.sent.Add(st.Sent)
	s.v.events.resent.Add(st.Resent)
	switch err := s.conn.Err(); {
	case errors.Is(err, mpath.ErrNoPaths), errors.Is(err, mpath.ErrHandshake):
		s.v.events.graceEnded.Add(1)
		s.v.say("session ended: no answer from the exit")
	case errors.Is(err, mpath.ErrReset):
		s.v.events.resets.Add(1)
		s.v.say("session reset by the exit")
	}
	s.cancel()
	for _, l := range s.list() {
		s.drop(l, false)
	}
}

func (v *turnV2) say(s string) {
	if v.log != nil {
		v.log(s)
	}
}

// window is the transport's packet window for the whole route: about half a
// second of its summed rate, within the transport's own limits.
func (v *turnV2) window() int {
	var rate int
	for _, e := range v.entries {
		rate += e.want * e.rateKB * 1000
	}
	return min(max(rate/2/1024, 512), 4096)
}

func (c *WSSClient) dialTURNV2Session(ctx context.Context) (*wssSession, error) {
	v := c.turnV2
	v.janitor.Do(func() { go v.runJanitor(c.life) })
	ctx, cancel := context.WithCancel(ctx)
	stopClient := context.AfterFunc(c.life, cancel)
	defer func() { stopClient(); cancel() }()
	sess := newTurnV2Session(v, c.life)
	first := true // the first path is dialled while this call waits, and it ends with it
	conn, err := mpath.Dial(mpath.Config{
		Key:   v.mkey,
		Paths: v.total,
		DialContext: func(dctx context.Context) (mpath.Path, error) {
			if first {
				first = false
				dctx = ctx
			}
			return sess.dial(dctx)
		},
		SendWindow: v.window(),
		RecvWindow: v.window(),
		Keyed:      c.exit != nil,
	})
	if err != nil {
		sess.cancel()
		return nil, err
	}
	sess.mu.Lock()
	sess.conn = conn
	sess.mu.Unlock()
	v.cur.Store(sess)
	go sess.watch()
	go sess.maintain()
	stopLife := context.AfterFunc(c.life, func() { conn.Close() })
	rec := &wssRecords{conn: conn}
	prepare, err := c.startStream(conn, rec)
	if err != nil {
		conn.Abort()
		return nil, err
	}
	s := newWSSSession(c.life, nil, rec, turnV2Streams, nil, c.forget)
	s.wire = sess.agg
	s.noRotate = true
	stop := context.AfterFunc(s.life, func() { conn.Close() })
	go func() {
		<-conn.Done()
		stop()
		stopLife()
		s.fail(net.ErrClosed)
	}()
	go s.run(prepare)
	select {
	case <-s.ready:
		return s, nil
	case <-s.done:
		conn.Abort()
		return nil, errors.New("TURN session refused")
	case <-ctx.Done():
		s.fail(ctx.Err())
		conn.Abort() // no FIN linger: it would keep dialing and hold allocation slots
		return nil, ctx.Err()
	}
}

// startStream keys rec for one multipath session and returns the step that
// reads what the exit sends before its first record. With an exit key, the
// request goes first in the stream and rec has no keys until the exit has
// answered it.
func (c *WSSClient) startStream(conn *mpath.Conn, rec *wssRecords) (func() error, error) {
	id := conn.Session()
	if c.exit == nil {
		rec.seal = wssAEAD(wssKey(c.params.Key, id[:], "c2s"))
		return func() error {
			salt := make([]byte, wssSalt)
			if _, err := io.ReadFull(conn, salt); err != nil {
				return err
			}
			rec.open = wssAEAD(wssKey(c.params.Key, slices.Concat(id[:], salt), "s2c"))
			return nil
		}, nil
	}
	pending, request, err := handshake.Start(c.routeKey, *c.exit, handshake.TURN, id[:], nil, time.Now())
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write(request); err != nil {
		return nil, err
	}
	return func() error { return finishExchange(pending, rec) }, nil
}

// TURNProviderStats is one provider of a turn-v2 route.
type TURNProviderStats struct {
	Kind     string `json:"kind"` // static, secret, service-guest or external-services
	Up       int    `json:"up"`
	Total    int    `json:"total"`
	RateKB   int    `json:"rate_kb"`
	Creds    string `json:"credentials"`
	Provider string `json:"provider"`
	State    string `json:"state"`            // up, down, hold (waiting out a backoff)
	Idle     int    `json:"idle"`             // allocations kept for the next session
	Paced    string `json:"paced,omitempty"`  // registration or flows: why the provider is not asked
	NextS    int    `json:"next_s,omitempty"` // seconds until it may be asked again
	// The last error of the provider since the app started: its class, the
	// step it happened at and how long ago.
	Error     string `json:"error,omitempty"`
	ErrorStep string `json:"error_step,omitempty"`
	ErrorAgeS *int   `json:"error_age_s,omitempty"`
	// Of that error: the HTTP status, what was wrong with the reply (not_json,
	// missing_field or wrong_value), the service's numeric code if the route
	// says where it is, and whether a rejected guest was kept.
	ErrorHTTP  int    `json:"error_http,omitempty"`
	ErrorReply string `json:"error_reply,omitempty"`
	ErrorCode  *int   `json:"error_code,omitempty"`
	GuestKept  bool   `json:"guest_kept,omitempty"`
	// Of a stored guest: its age, the flows of the last hour (all routes that
	// use it), the last success, and how long after the first rejection since
	// then the network last changed (negative: before it).
	GuestAge              string `json:"guest_age,omitempty"`
	Flows1h               *int   `json:"flows_1h,omitempty"`
	LastOKAgeS            *int   `json:"last_ok_age_s,omitempty"`
	NetChangeAfterRejectS *int   `json:"net_change_after_reject_s,omitempty"`
	// Set when paths that got no data made the client try another transport.
	Preferred    string `json:"preferred_transport,omitempty"` // tcp or tls; udp when absent
	Switches     int    `json:"transport_switches,omitempty"`
	SwitchReason string `json:"transport_switch_reason,omitempty"` // of the last switch
	FailedRounds int    `json:"transport_failed_rounds,omitempty"`
	// Of an offer of udp only: the preferred address is on port 443, and how
	// many of the addresses tried at the relay's host did not open.
	PreferredAltPort bool `json:"preferred_alt_port,omitempty"`
	GuessesRefused   int  `json:"guesses_refused,omitempty"`
}

// TURNPathEvents counts what happened to the paths since the app started.
type TURNPathEvents struct {
	Opened     int64 `json:"opened"`
	Reused     int64 `json:"reused"`      // taken from the idle pool instead of opened
	Lost       int64 `json:"lost"`        // lost while their session ran
	Rejoins    int64 `json:"rejoins"`     // paths added to a session that had lost all of them
	GraceEnded int64 `json:"grace_ended"` // sessions that ended because the exit stopped answering
	Resets     int64 `json:"resets"`      // sessions the exit reset
}

// TURNPathStats describes a turn-v2 route for status and reports. It holds
// counts, rates and age buckets only: no addresses, names or credentials.
type TURNPathStats struct {
	Up        int                 `json:"up"`
	Total     int                 `json:"total"`            // paths planned, the most the route opens
	Target    int                 `json:"target,omitempty"` // paths the session keeps now: fewer than total while the route is quiet
	KBps      int                 `json:"kbps"`
	ResentPct float64             `json:"resent_pct"`
	RTTms     []int               `json:"rtt_ms,omitempty"`
	Creds     string              `json:"credentials"` // age bucket of the oldest in use, or "none"
	Provider  string              `json:"provider"`    // last outcome, one word per provider: none, ok, refused, error, paced
	Providers []TURNProviderStats `json:"providers"`
	Events    TURNPathEvents      `json:"events"`
	// Transport is how the paths reach their relays now ("udp", "tcp", "tls",
	// joined by "+" when mixed), or of the last attempt when none is up.
	Transport  string                        `json:"transport,omitempty"`
	Transports map[string]TURNTransportStats `json:"transports,omitempty"`
	Deaths     *TURNPathDeaths               `json:"deaths,omitempty"`
	Line       string                        `json:"line"` // "relay route <id>: 4/4 paths, 780 KB/s, 0.2% resent, credentials 5-15 min, provider ok"
}

func credAgeBucket(age time.Duration, have bool) string {
	switch {
	case !have:
		return "none"
	case age < 5*time.Minute:
		return "under 5 min"
	case age < 15*time.Minute:
		return "5-15 min"
	case age < 30*time.Minute:
		return "15-30 min"
	case age < time.Hour:
		return "30-60 min"
	}
	return "over 60 min"
}

func (v *turnV2) snapshot(id string, now time.Time) *TURNPathStats {
	v.mu.Lock()
	if dt := now.Sub(v.rateAt); v.rateAt.IsZero() || dt >= 2*time.Second {
		b := v.bytes.Load()
		if !v.rateAt.IsZero() {
			v.rate = float64(b-v.rateB) / 1024 / dt.Seconds()
		}
		v.rateAt, v.rateB = now, b
	}
	rate := v.rate
	v.mu.Unlock()
	s := &TURNPathStats{KBps: int(rate + 0.5), Providers: []TURNProviderStats{}}
	cur := v.cur.Load() // the newest live session: its packet counts and RTTs; paths (up, total) sum every live session
	var oldest time.Duration
	haveAny := false
	var outcomes []string
	var pacedNotes []string
	var offered [numTransports]int
	for _, e := range v.entries {
		e.creds.offered(&offered)
		age, have, outcome := e.creds.Snapshot()
		if have {
			haveAny = true
			oldest = max(oldest, age)
		}
		up := int(e.live.Load()) // over every live session of the route
		state := "down"
		switch {
		case e.onHold(now):
			state = "hold"
		case up > 0:
			state = "up"
		}
		e.mu.Lock()
		idle := len(e.idle)
		e.mu.Unlock()
		s.Up += up
		total := max(e.want, up)
		s.Total += total
		outcomes = append(outcomes, outcome)
		ps := TURNProviderStats{Kind: e.kind, Up: up, Total: total, RateKB: e.rateKB, Creds: credAgeBucket(age, have), Provider: outcome, State: state, Idle: idle}
		if what, next := e.creds.Paced(); what != "" {
			ps.Paced, ps.NextS = what, int(next.Seconds())
			pacedNotes = append(pacedNotes, " ("+pacedText(what, next)+")")
		}
		if f, ago := e.creds.lastFault(); f.class != "" {
			secs := int(ago.Seconds())
			ps.Error, ps.ErrorStep, ps.ErrorAgeS = f.class, f.step, &secs
			ps.ErrorHTTP, ps.ErrorReply, ps.GuestKept = f.status, f.reply, f.kept
			if f.hasCode {
				ps.ErrorCode = &f.code
			}
		}
		if g, ok := e.creds.p.(*guestProvider); ok {
			g.report(&ps)
		}
		if e.choice != nil {
			e.choice.report(&ps)
		}
		s.Providers = append(s.Providers, ps)
	}
	s.Creds, s.Provider = credAgeBucket(oldest, haveAny), strings.Join(outcomes, ",")
	sent, resent := v.events.sent.Load(), v.events.resent.Load()
	if cur != nil && cur.conn != nil {
		st := cur.conn.Stats()
		sent += st.Sent
		resent += st.Resent
		s.Target = st.Target
		for _, p := range st.Paths {
			if p.Confirmed && p.RTT > 0 {
				s.RTTms = append(s.RTTms, int(p.RTT/time.Millisecond))
			}
		}
	}
	if sent > 0 {
		s.ResentPct = float64(int(float64(resent)*1000/float64(sent)+0.5)) / 10
	}
	v.diag.report(s, offered, now)
	ev := &v.events
	s.Events = TURNPathEvents{Opened: ev.opened.Load(), Reused: ev.reused.Load(), Lost: ev.lost.Load(), Rejoins: ev.rejoins.Load(), GraceEnded: ev.graceEnded.Load(), Resets: ev.resets.Load()}
	word := "provider"
	if len(v.entries) > 1 {
		word = "providers"
	}
	paths := fmt.Sprintf("%d/%d paths", s.Up, s.Total)
	if s.Target > 0 && s.Target < s.Total {
		paths += fmt.Sprintf(" (target %d)", s.Target)
	}
	s.Line = fmt.Sprintf("relay route %s: %s, %d KB/s, %.1f%% resent, credentials %s, %s %s", id, paths, s.KBps, s.ResentPct, s.Creds, word, s.Provider)
	for _, n := range pacedNotes {
		s.Line += n
	}
	return s
}

func publicOnly(p Provider) bool {
	f, ok := p.(relayFilter)
	return ok && f.PublicRelaysOnly()
}

// pathConfirmWait is how long the exit has to answer a new path before it is
// given up (a variable for tests).
var pathConfirmWait = 3 * time.Second
