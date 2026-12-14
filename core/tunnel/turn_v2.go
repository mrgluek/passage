package tunnel

import (
	"cmp"
	"context"
	"encoding/base64"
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
)

// turn-v2 carries the same sealed record stream as turn-v1 over relay
// allocations, with providers for the credentials, a cloak that gives each
// packet the shape the relay lets through, and a pacer that keeps each
// allocation under the rate its relay shapes at. A path is one allocation.
// A route has one or more providers; their paths are mixed in one session,
// whose sequence space is shared by all of them, so a provider only changes
// which allocation a packet leaves on and how fast that allocation may go.

const (
	turnV2DefaultRateKB = links.TURNV2DefaultRateKB
	turnV2MaxData       = 1300 // largest ChannelData payload: an ARQ packet plus the cloak
	relayCooldown       = 30 * time.Second
	pathDrain           = time.Second // an old path stays this long after its replacement is up
	pathOpenSpacing     = 250 * time.Millisecond
	// How often a path's allocation is refreshed and the credentials' age is checked.
	turnV2RefreshEvery = 4 * time.Minute
	turnV2AgeEvery     = time.Minute
	// A provider that cannot give a path is asked again after this long, or
	// when its own backoff ends, whichever is later.
	turnV2RetryEvery = 5 * time.Second
	turnV2RetryMax   = 5 * time.Minute
)

// TURNV2Options are what the host gives a turn-v2 route besides its link.
type TURNV2Options struct {
	// Dir is a private directory; the service-guest provider keeps its guest
	// identity there (mode 0600). Empty keeps it in memory.
	Dir string
	// Log receives short status lines. They never carry credentials,
	// identifiers or relay addresses.
	Log func(string)
}

// turnV2Stats counts data packets and measures the round trip. It holds no
// addresses and no secrets.
type turnV2Stats struct {
	tx, resent atomic.Int64
	srtt       atomic.Int64 // ns, 0 until measured
}

// sample folds one round-trip measurement in and returns the retransmission
// delay to use next.
func (s *turnV2Stats) sample(d time.Duration) time.Duration {
	old := time.Duration(s.srtt.Load())
	if old == 0 {
		old = d
	}
	n := (old*7 + d) / 8
	s.srtt.Store(int64(n))
	return min(max(2*n+50*time.Millisecond, 200*time.Millisecond), time.Second)
}

// turnV2Entry is one provider of a route: its credentials, how many paths it
// carries and how fast each may go.
type turnV2Entry struct {
	idx       int
	kind      string
	creds     *credManager
	rateKB    int
	want      int
	dialIP    string
	sni       string
	live      atomic.Int64 // its paths up now, over all sessions
	allocs    atomic.Int64 // allocations held or being opened or released, over all sessions
	authFails atomic.Int64 // allocation attempts in a row the relay rejected

	mu       sync.Mutex
	next     int
	cooldown map[string]time.Time
}

type turnV2 struct {
	p       links.TURNV2Params
	entries []*turnV2Entry
	log     func(string)
	stats   turnV2Stats
	live    atomic.Int64            // paths up now, over all sessions
	mux     atomic.Pointer[turnMux] // the newest session's
	bytes   atomic.Int64            // framed bytes sent and received

	refreshEvery, ageEvery, retryEvery time.Duration

	mu     sync.Mutex
	rate   float64 // KB/s
	rateAt time.Time
	rateB  int64
}

// NewTURNV2Client returns a client for a turn-v2 route.
func NewTURNV2Client(p links.TURNV2Params, opt TURNV2Options) (*WSSClient, error) {
	r := links.Route{ID: "turn", Type: "turn", Wire: "turn-v2", Params: turnV2RouteParams(p)}
	if ok, err := links.ValidateRoute(r); err != nil || !ok {
		return nil, errors.New("invalid TURN route")
	}
	if _, err := newCloak(p.Cloak, nil); err != nil {
		return nil, err
	}
	p = p.Usable() // entries of kinds from a later version are left out
	v := &turnV2{p: p, log: opt.Log, refreshEvery: turnV2RefreshEvery, ageEvery: turnV2AgeEvery, retryEvery: turnV2RetryEvery}
	plan := p.PathPlan()
	for i, e := range p.Providers {
		provider, err := newTURNProvider(e, opt)
		if err != nil {
			return nil, err
		}
		label := "relay provider"
		if len(p.Providers) > 1 {
			label += fmt.Sprintf(" %d", i+1)
		}
		cm := newCredManager(provider, opt.Log)
		cm.label = label
		v.entries = append(v.entries, &turnV2Entry{idx: i, kind: e.Kind, creds: cm, rateKB: cmp.Or(int(e.RateKB), turnV2DefaultRateKB), want: plan[i], dialIP: e.DialIP, sni: e.SNI, cooldown: map[string]time.Time{}})
	}
	c, err := NewWSSClient(links.WSSParams{Endpoint: "wss://example.org/", Key: p.Key})
	if err != nil {
		return nil, err
	}
	c.params.Key = wssKey(p.Key, nil, "turn-v2")
	c.turnV2 = v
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

// turnPath is one allocation: a relay wire, a cloak, and a pacer.
type turnPath struct {
	wire     *turnWire
	cloak    Cloak
	out      *paceSender
	seq      atomic.Uint32
	gen      int // credential generation it was opened with
	e        *turnV2Entry
	v        *turnV2
	retiring atomic.Bool // a replacement is being opened or is up; do not replace again
	once     sync.Once
}

func (p *turnPath) send(b []byte) error {
	framed := p.cloak.Wrap(p.seq.Add(1)-1, b)
	p.v.bytes.Add(int64(len(framed)))
	return p.out.enqueue(framed, nil)
}

// close stops the pacer and gives the allocation back to the relay (a
// refresh with lifetime 0, best effort) before the socket goes, so idle
// sessions do not leave allocations behind for the relay's 10 per address.
func (p *turnPath) close() {
	p.once.Do(func() {
		p.out.close()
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

// Rate is the pacing rate of the path in bytes a second, as the multipath
// transport reads it from a path that announces its provider's rate.
func (p *turnPath) Rate() int { return p.e.rateKB * 1000 }
func (p *turnPath) refresh(ctx context.Context) error {
	_, err := p.wire.request(ctx, 4, []turnAttr{{0xd, turnU32(600)}}, true)
	if err == nil {
		err = p.wire.bind(ctx)
	}
	return err
}

var (
	errRelayUnreachable = errors.New("relay unreachable")
	errRelayRefused     = errors.New("relay refused")
	errRelayBusy        = errors.New("relay allocations in use")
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
	// A client never holds more allocations of a provider than it plans for
	// plus one to replace a path with: sessions come and go, the relay keeps
	// 10 per address.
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

func (v *turnV2) openPathSlot(ctx context.Context, e *turnV2Entry) (*turnPath, error) {
	var last error = errRelayUnreachable
	for attempt := 0; attempt < 2; attempt++ {
		creds, gen, err := e.creds.Get(ctx)
		if err != nil {
			return nil, err
		}
		w, err := v.allocate(ctx, e, creds)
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
		cloak, err := newCloak(v.p.Cloak, wssKey(v.p.Key, nil, "turn-v2 cloak"))
		if err != nil {
			w.close()
			return nil, err
		}
		p := &turnPath{wire: w, cloak: cloak, gen: gen, e: e, v: v}
		p.out = newPaceSender(e.rateKB, func(b []byte, _ net.Addr) error { return w.send(b) })
		return p, nil
	}
	return nil, last
}

func (v *turnV2) allocate(ctx context.Context, e *turnV2Entry, creds Credentials) (*turnWire, error) {
	e.mu.Lock()
	start := e.next
	e.next++
	var order []string
	for i := range creds.Relays {
		r := creds.Relays[(start+i)%len(creds.Relays)]
		if time.Now().After(e.cooldown[r]) {
			order = append(order, r)
		}
	}
	e.mu.Unlock()
	if len(order) == 0 {
		return nil, errRelayUnreachable
	}
	var last error
	for _, relay := range order {
		w, err := openTURNTarget(ctx, turnTarget{Relay: relay, Exit: v.p.Exit, Username: creds.Username, Credential: creds.Credential, DialIP: e.dialIP, SNI: e.sni, MaxData: turnV2MaxData})
		if err == nil {
			return w, nil
		}
		err = relayError(err)
		if errors.Is(err, errTURNAuth) || ctx.Err() != nil {
			return nil, err
		}
		e.mu.Lock()
		e.cooldown[relay] = time.Now().Add(relayCooldown)
		e.mu.Unlock()
		last = err
	}
	return nil, last
}

// turnMux sends a session's packets over its live paths, from every
// provider, and feeds what they receive to the session's ARQ.
type turnMux struct {
	v      *turnV2
	arq    *turnARQ
	agg    *countingConn // bytes received on any path, for the route's receive count
	ctx    context.Context
	cancel context.CancelFunc
	mu     sync.Mutex
	paths  []*turnPath
	chg    chan struct{} // closed and replaced when the path set changes
}

func newTurnMux(v *turnV2, life context.Context) *turnMux {
	m := &turnMux{v: v, agg: &countingConn{}, chg: make(chan struct{})}
	m.ctx, m.cancel = context.WithCancel(life)
	return m
}

func (m *turnMux) changed() <-chan struct{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.chg
}

func (m *turnMux) notifyLocked() {
	close(m.chg)
	m.chg = make(chan struct{})
}

// send puts b on the live path with the shortest queue, leaving paths that
// are being replaced for last.
func (m *turnMux) send(b []byte) error {
	m.mu.Lock()
	var best *turnPath
	for _, p := range m.paths {
		if best == nil || p.retiring.Load() == best.retiring.Load() && p.out.pending() <= best.out.pending() || best.retiring.Load() && !p.retiring.Load() {
			best = p
		}
	}
	m.mu.Unlock()
	if best == nil {
		return net.ErrClosed
	}
	err := best.send(b)
	if errors.Is(err, errPaceFull) {
		return nil // dropped like a lost packet; the ARQ resends
	}
	return err
}

func (m *turnMux) add(p *turnPath) {
	m.mu.Lock()
	if m.ctx.Err() != nil { // the session ended while the allocation was opening
		m.mu.Unlock()
		p.close()
		return
	}
	m.paths = append(m.paths, p)
	m.notifyLocked()
	m.mu.Unlock()
	m.v.live.Add(1)
	p.e.live.Add(1)
	go m.read(p)
}

// drop takes p out of the set once; it reports whether p was in it.
func (m *turnMux) drop(p *turnPath) bool {
	m.mu.Lock()
	i := slices.Index(m.paths, p)
	if i >= 0 {
		m.paths = slices.Delete(m.paths, i, i+1)
		m.notifyLocked()
	}
	m.mu.Unlock()
	if i >= 0 {
		m.v.live.Add(-1)
		p.e.live.Add(-1)
	}
	return i >= 0
}

func (m *turnMux) remove(p *turnPath) { m.drop(p); p.close() }

func (m *turnMux) read(p *turnPath) {
	defer m.remove(p)
	for {
		select {
		case b := <-p.wire.data:
			inner, ok := p.cloak.Unwrap(b)
			if !ok {
				continue
			}
			p.v.bytes.Add(int64(len(b)))
			m.agg.n.Add(int64(len(b)))
			m.arq.receive(inner)
		case <-p.wire.done:
			return
		case <-m.ctx.Done():
			return
		}
	}
}

func (m *turnMux) list() []*turnPath {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.paths)
}

// count is how many paths of e the session holds, those being replaced included.
func (m *turnMux) count(e *turnV2Entry) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, p := range m.paths {
		if p.e == e {
			n++
		}
	}
	return n
}

func (m *turnMux) close() {
	m.cancel()
	for _, p := range m.list() {
		m.remove(p)
	}
}

// retryDelay is how long to leave provider e alone after a failure.
func (m *turnMux) retryDelay(e *turnV2Entry) time.Duration {
	d := m.v.retryEvery << min(e.authFails.Load(), 6) // credentials the relay keeps rejecting are not retried every few seconds
	return min(max(d, e.creds.Backoff()), turnV2RetryMax)
}

// keep holds provider e at its path count for the life of the session: it
// opens paths one at a time, and again whenever one goes. A provider that
// refuses or fails waits out its backoff while the others carry on. first
// gets the result of the first attempt, once.
func (m *turnMux) keep(e *turnV2Entry, first chan<- error) {
	reported := false
	report := func(err error) {
		if !reported {
			reported = true
			first <- err
		}
	}
	for {
		if m.ctx.Err() != nil {
			report(m.ctx.Err())
			return
		}
		changed := m.changed()
		if m.count(e) >= e.want {
			select {
			case <-changed:
			case <-m.ctx.Done():
			}
			continue
		}
		octx, cancel := context.WithTimeout(m.ctx, 30*time.Second)
		p, err := m.v.openPath(octx, e)
		cancel()
		if err != nil {
			report(err)
			sleepContext(m.ctx, m.retryDelay(e))
			continue
		}
		m.add(p)
		m.arq.ping()
		report(nil)
		sleepContext(m.ctx, pathOpenSpacing)
	}
}

// replace opens a new path of the same provider next to old and retires old
// after a short overlap.
func (m *turnMux) replace(old *turnPath, broken bool) {
	if !old.retiring.CompareAndSwap(false, true) {
		return
	}
	octx, cancel := context.WithTimeout(m.ctx, 30*time.Second)
	defer cancel()
	np, err := m.v.openPath(octx, old.e)
	if err != nil {
		if broken {
			m.remove(old) // keep refills the slot
		} else {
			old.retiring.Store(false) // still fine: try again at the next check
		}
		return
	}
	m.add(np)
	m.arq.ping()
	time.AfterFunc(pathDrain, func() { m.remove(old) })
}

func (m *turnMux) maintain() {
	refresh := time.NewTicker(m.v.refreshEvery)
	defer refresh.Stop()
	age := time.NewTicker(m.v.ageEvery)
	defer age.Stop()
	for {
		select {
		case <-refresh.C:
			for _, p := range m.list() {
				rctx, cancel := context.WithTimeout(m.ctx, 10*time.Second)
				err := p.refresh(rctx)
				cancel()
				if err == nil {
					continue
				}
				if errors.Is(err, errTURNAuth) {
					p.e.creds.Invalidate(p.gen)
				}
				go m.replace(p, true)
			}
		case <-age.C:
			// Proactive refresh: new credentials, then new paths, then the old ones go.
			for _, e := range m.v.entries {
				_, gen, err := e.creds.Get(m.ctx)
				if err != nil {
					continue
				}
				for _, p := range m.list() {
					if p.e == e && p.gen < gen {
						go m.replace(p, false)
					}
				}
			}
		case <-m.ctx.Done():
			return
		}
	}
}

func (c *WSSClient) dialTURNV2Session(ctx context.Context) (*wssSession, error) {
	v := c.turnV2
	ctx, cancel := context.WithCancel(ctx)
	stopClient := context.AfterFunc(c.life, cancel)
	defer func() { stopClient(); cancel() }()
	token, nonce := wssToken(c.params.Key, time.Now())
	raw, _ := base64.RawURLEncoding.DecodeString(token)
	m := newTurnMux(v, c.life)
	v.mux.Store(m)
	a := newTurnARQ(c.params.Key, nonce, raw, true, m.send)
	a.hello, a.data, a.stats = 3, 4, &v.stats
	m.arq = a
	a.cleanup = m.close
	// Every provider opens its paths at once; the first path that comes up
	// starts the session, so a slow or refusing provider does not hold it.
	first := make(chan error, len(v.entries))
	for _, e := range v.entries {
		go m.keep(e, first)
	}
	var firstErr error
	for up, failed := false, 0; !up; {
		select {
		case err := <-first:
			if err == nil {
				up = true
				break
			}
			if firstErr == nil {
				firstErr = err
			}
			if failed++; failed == len(v.entries) {
				m.close()
				return nil, firstErr
			}
		case <-ctx.Done():
			m.close()
			return nil, ctx.Err()
		}
	}
	s := newWSSSession(c.life, nil, &wssRecords{conn: a.conn, seal: wssAEAD(wssKey(c.params.Key, nonce, "c2s"))}, 1, nil, c.forget)
	s.wire = m.agg
	stop := context.AfterFunc(s.life, a.close)
	go func() {
		defer stop()
		m.maintain()
	}()
	go a.run()
	go s.run(func() error {
		salt := make([]byte, 16)
		if _, err := io.ReadFull(a.conn, salt); err != nil {
			return err
		}
		s.rec.open = wssAEAD(wssKey(c.params.Key, slices.Concat(nonce, salt), "s2c"))
		return nil
	})
	select {
	case <-s.ready:
		return s, nil
	case <-s.done:
		return nil, errors.New("TURN session refused")
	case <-ctx.Done():
		s.fail(ctx.Err())
		return nil, ctx.Err()
	}
}

// turnExitOut frames and paces what the exit sends down one cloaked session.
type turnExitOut struct {
	cloak Cloak
	seq   atomic.Uint32
	ps    *paceSender
}

func (e *TURNExit) newOut() *turnExitOut {
	o := &turnExitOut{cloak: newSRTPCloak(e.cloakKey)}
	o.ps = newPaceSender(cmp.Or(e.rateKB, turnV2DefaultRateKB), func(b []byte, to net.Addr) error {
		_, err := e.conn.WriteTo(b, to)
		return err
	})
	return o
}
func (o *turnExitOut) send(data []byte, to net.Addr) error {
	err := o.ps.enqueue(o.cloak.Wrap(o.seq.Add(1)-1, data), to)
	if errors.Is(err, errPaceFull) {
		return nil
	}
	return err
}
func (o *turnExitOut) close() { o.ps.close() }

// SetV2RateKB sets the downstream pace of a cloaked turn-v2 session, in KB/s.
// Call it before Serve.
func (e *TURNExit) SetV2RateKB(kb int) { e.rateKB = kb }

// TURNProviderStats is one provider of a turn-v2 route.
type TURNProviderStats struct {
	Kind     string `json:"kind"` // static, secret or service-guest
	Up       int    `json:"up"`
	Total    int    `json:"total"`
	RateKB   int    `json:"rate_kb"`
	Creds    string `json:"credentials"`
	Provider string `json:"provider"`
}

// TURNPathStats describes a turn-v2 route for status and reports. It holds
// counts, rates and age buckets only: no addresses, names or credentials.
type TURNPathStats struct {
	Up        int                 `json:"up"`
	Total     int                 `json:"total"`
	KBps      int                 `json:"kbps"`
	ResentPct float64             `json:"resent_pct"`
	RTTms     []int               `json:"rtt_ms,omitempty"`
	Creds     string              `json:"credentials"` // age bucket of the oldest in use, or "none"
	Provider  string              `json:"provider"`    // last outcome, one word per provider: none, ok, refused, error, paced
	Providers []TURNProviderStats `json:"providers"`
	Line      string              `json:"line"` // "relay route <id>: 4/4 paths, 780 KB/s, 0.2% resent, credentials 5-15 min, provider ok"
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
	cur := v.mux.Load() // the newest session: paths of older ones still closing do not count
	var oldest time.Duration
	haveAny := false
	var outcomes []string
	for _, e := range v.entries {
		age, have, outcome := e.creds.Snapshot()
		if have {
			haveAny = true
			oldest = max(oldest, age)
		}
		up := 0
		if cur != nil {
			up = cur.count(e)
		}
		s.Up += up
		s.Total += e.want
		outcomes = append(outcomes, outcome)
		s.Providers = append(s.Providers, TURNProviderStats{Kind: e.kind, Up: up, Total: e.want, RateKB: e.rateKB, Creds: credAgeBucket(age, have), Provider: outcome})
	}
	s.Creds, s.Provider = credAgeBucket(oldest, haveAny), strings.Join(outcomes, ",")
	if tx := v.stats.tx.Load(); tx > 0 {
		s.ResentPct = float64(v.stats.resent.Load()) * 100 / float64(tx)
		s.ResentPct = float64(int(s.ResentPct*10+0.5)) / 10
	}
	if rtt := time.Duration(v.stats.srtt.Load()); rtt > 0 && s.Up > 0 {
		s.RTTms = []int{int(rtt / time.Millisecond)}
	}
	word := "provider"
	if len(v.entries) > 1 {
		word = "providers"
	}
	s.Line = fmt.Sprintf("relay route %s: %d/%d paths, %d KB/s, %.1f%% resent, credentials %s, %s %s", id, s.Up, s.Total, s.KBps, s.ResentPct, s.Creds, word, s.Provider)
	return s
}
