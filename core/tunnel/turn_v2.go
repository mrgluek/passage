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
	"sync"
	"sync/atomic"
	"time"

	links "github.com/mrgluek/passage-link/link"
)

// turn-v2 carries the same sealed record stream as turn-v1 over relay
// allocations, with a provider for the credentials, a cloak that gives each
// packet the shape the relay lets through, and a pacer that keeps each
// allocation under the rate the relay shapes at. A path is one allocation;
// the session's sequence space is shared by all of its paths, so more paths
// change only which allocation a packet leaves on.

const (
	turnV2DefaultRateKB = 200
	turnV2MaxData       = 1300 // largest ChannelData payload: an ARQ packet plus the cloak
	// turnV2ActivePaths is how many paths one session keeps open. The send
	// side already spreads over several; opening more comes with multipath.
	turnV2ActivePaths = 1
	relayCooldown     = 30 * time.Second
	pathDrain         = time.Second // an old path stays this long after its replacement is up
)

// How often a path's allocation is refreshed and the credentials' age is checked.
const (
	turnV2RefreshEvery = 4 * time.Minute
	turnV2AgeEvery     = time.Minute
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

type turnV2 struct {
	p                      links.TURNV2Params
	rateKB                 int
	paths                  int // configured; turnV2ActivePaths are opened
	creds                  *credManager
	log                    func(string)
	stats                  turnV2Stats
	live                   atomic.Int64 // paths up now, over all sessions
	bytes                  atomic.Int64 // framed bytes sent and received
	refreshEvery, ageEvery time.Duration

	mu       sync.Mutex
	next     int
	cooldown map[string]time.Time
	rate     float64 // KB/s
	rateAt   time.Time
	rateB    int64
}

// NewTURNV2Client returns a client for a turn-v2 route.
func NewTURNV2Client(p links.TURNV2Params, opt TURNV2Options) (*WSSClient, error) {
	r := links.Route{ID: "turn", Type: "turn", Wire: "turn-v2", Params: map[string]any{
		"exit": p.Exit, "key": p.Key, "provider": map[string]any{"kind": p.Provider.Kind, "cfg": cfgAny(p.Provider.Cfg)},
		"relays": anyStrings(p.Relays), "paths": int(p.Paths), "rate_kb": int(p.RateKB), "cloak": p.Cloak, "dial_ip": p.DialIP, "sni": p.SNI}}
	if ok, err := links.ValidateRoute(r); err != nil || !ok {
		return nil, errors.New("invalid TURN route")
	}
	if _, err := newCloak(p.Cloak, nil); err != nil {
		return nil, err
	}
	provider, err := newTURNProvider(p, opt)
	if err != nil {
		return nil, err
	}
	c, err := NewWSSClient(links.WSSParams{Endpoint: "wss://example.org/", Key: p.Key})
	if err != nil {
		return nil, err
	}
	c.params.Key = wssKey(p.Key, nil, "turn-v2")
	c.turnV2 = &turnV2{p: p, rateKB: cmp.Or(int(p.RateKB), turnV2DefaultRateKB), paths: cmp.Or(int(p.Paths), links.TURNV2DefaultPaths),
		creds: newCredManager(provider, opt.Log), log: opt.Log, cooldown: map[string]time.Time{}, refreshEvery: turnV2RefreshEvery, ageEvery: turnV2AgeEvery}
	return c, nil
}

func cfgAny(m map[string]string) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}
func anyStrings(s []string) []any {
	out := make([]any, len(s))
	for i, v := range s {
		out[i] = v
	}
	return out
}

func (v *turnV2) say(s string) {
	if v.log != nil {
		v.log(s)
	}
}

// turnPath is one allocation: a relay wire, a cloak, and a pacer.
type turnPath struct {
	wire     *turnWire
	cloak    Cloak
	out      *paceSender
	seq      atomic.Uint32
	gen      int         // credential generation it was opened with
	retiring atomic.Bool // a replacement is being opened or is up; do not replace again
	v        *turnV2
}

func (p *turnPath) send(b []byte) error {
	framed := p.cloak.Wrap(p.seq.Add(1)-1, b)
	p.v.bytes.Add(int64(len(framed)))
	return p.out.enqueue(framed, nil)
}
func (p *turnPath) close() { p.out.close(); p.wire.close() }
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

// openPath gets credentials and opens one allocation. A relay that rejects
// the credentials makes one new fetch; a relay that does not answer is put
// aside for a while and the next address is tried.
func (v *turnV2) openPath(ctx context.Context) (*turnPath, error) {
	var last error = errRelayUnreachable
	for attempt := 0; attempt < 2; attempt++ {
		creds, gen, err := v.creds.Get(ctx)
		if err != nil {
			return nil, err
		}
		w, err := v.allocate(ctx, creds)
		if errors.Is(err, errTURNAuth) {
			v.creds.Invalidate()
			last = err
			continue
		}
		if err != nil {
			return nil, err
		}
		cloak, err := newCloak(v.p.Cloak, wssKey(v.p.Key, nil, "turn-v2 cloak"))
		if err != nil {
			w.close()
			return nil, err
		}
		p := &turnPath{wire: w, cloak: cloak, gen: gen, v: v}
		p.out = newPaceSender(v.rateKB, func(b []byte, _ net.Addr) error { return w.send(b) })
		return p, nil
	}
	return nil, last
}

func (v *turnV2) allocate(ctx context.Context, creds Credentials) (*turnWire, error) {
	v.mu.Lock()
	start := v.next
	v.next++
	var order []string
	for i := range creds.Relays {
		r := creds.Relays[(start+i)%len(creds.Relays)]
		if time.Now().After(v.cooldown[r]) {
			order = append(order, r)
		}
	}
	v.mu.Unlock()
	if len(order) == 0 {
		return nil, errRelayUnreachable
	}
	var last error
	for _, relay := range order {
		w, err := openTURNTarget(ctx, turnTarget{Relay: relay, Exit: v.p.Exit, Username: creds.Username, Credential: creds.Credential, DialIP: v.p.DialIP, SNI: v.p.SNI, MaxData: turnV2MaxData})
		if err == nil {
			return w, nil
		}
		err = relayError(err)
		if errors.Is(err, errTURNAuth) || ctx.Err() != nil {
			return nil, err
		}
		v.mu.Lock()
		v.cooldown[relay] = time.Now().Add(relayCooldown)
		v.mu.Unlock()
		last = err
	}
	return nil, last
}

// turnMux sends a session's packets over its live paths and feeds what they
// receive to the session's ARQ.
type turnMux struct {
	v     *turnV2
	arq   *turnARQ
	agg   *countingConn // bytes received on any path, for the route's receive count
	mu    sync.Mutex
	paths []*turnPath
	event chan struct{} // a path ended
}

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
	m.paths = append(m.paths, p)
	m.mu.Unlock()
	m.v.live.Add(1)
	go m.read(p)
}

// drop takes p out of the set once; it reports whether p was in it.
func (m *turnMux) drop(p *turnPath) bool {
	m.mu.Lock()
	i := slices.Index(m.paths, p)
	if i >= 0 {
		m.paths = slices.Delete(m.paths, i, i+1)
	}
	m.mu.Unlock()
	if i >= 0 {
		m.v.live.Add(-1)
	}
	return i >= 0
}

func (m *turnMux) remove(p *turnPath) { m.drop(p); p.close() }

func (m *turnMux) read(p *turnPath) {
	defer func() {
		m.drop(p)
		select {
		case m.event <- struct{}{}:
		default:
		}
	}()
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
		case <-m.arq.done:
			return
		}
	}
}

func (m *turnMux) list() []*turnPath {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.paths)
}

func (m *turnMux) close() {
	for _, p := range m.list() {
		m.remove(p)
	}
}

// replace opens a new path next to old and retires old after a short overlap.
// It reports whether the session still has a path.
func (m *turnMux) replace(ctx context.Context, old *turnPath, broken bool) bool {
	if !old.retiring.CompareAndSwap(false, true) {
		return true
	}
	octx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	np, err := m.v.openPath(octx)
	if err != nil {
		if broken {
			m.remove(old)
		} else {
			old.retiring.Store(false) // still fine: try again at the next check
		}
		return len(m.list()) > 0
	}
	m.add(np)
	m.arq.ping()
	time.AfterFunc(pathDrain, func() { m.remove(old) })
	return true
}

func (m *turnMux) maintain(ctx context.Context) {
	refresh := time.NewTicker(m.v.refreshEvery)
	defer refresh.Stop()
	age := time.NewTicker(m.v.ageEvery)
	defer age.Stop()
	for {
		select {
		case <-refresh.C:
			for _, p := range m.list() {
				rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
				err := p.refresh(rctx)
				cancel()
				if err == nil {
					continue
				}
				if errors.Is(err, errTURNAuth) {
					m.v.creds.Invalidate()
				}
				if !m.replace(ctx, p, true) {
					m.arq.close()
					return
				}
			}
		case <-age.C:
			// Proactive refresh: new credentials, then a new path, then the old one goes.
			_, gen, err := m.v.creds.Get(ctx)
			if err != nil {
				continue
			}
			for _, p := range m.list() {
				if p.gen < gen && !m.replace(ctx, p, false) {
					m.arq.close()
					return
				}
			}
		case <-m.event:
			if len(m.list()) == 0 && !m.rebuild(ctx) {
				m.arq.close()
				return
			}
		case <-ctx.Done():
			return
		case <-m.arq.done:
			return
		}
	}
}

// rebuild opens a path after every path has gone: new credentials if the
// relay rejected them, and the same session carries on.
func (m *turnMux) rebuild(ctx context.Context) bool {
	octx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	p, err := m.v.openPath(octx)
	if err != nil {
		return false
	}
	m.add(p)
	m.arq.ping()
	return true
}

func (c *WSSClient) dialTURNV2Session(ctx context.Context) (*wssSession, error) {
	v := c.turnV2
	ctx, cancel := context.WithCancel(ctx)
	stopClient := context.AfterFunc(c.life, cancel)
	defer func() { stopClient(); cancel() }()
	path, err := v.openPath(ctx)
	if err != nil {
		return nil, err
	}
	token, nonce := wssToken(c.params.Key, time.Now())
	raw, _ := base64.RawURLEncoding.DecodeString(token)
	m := &turnMux{v: v, agg: &countingConn{}, event: make(chan struct{}, 1)}
	a := newTurnARQ(c.params.Key, nonce, raw, true, m.send)
	a.hello, a.data, a.stats = 3, 4, &v.stats
	m.arq = a
	a.cleanup = m.close
	m.add(path)
	s := newWSSSession(c.life, nil, &wssRecords{conn: a.conn, seal: wssAEAD(wssKey(c.params.Key, nonce, "c2s"))}, 1, nil, c.forget)
	s.wire = m.agg
	stop := context.AfterFunc(s.life, a.close)
	go func() {
		defer stop()
		m.maintain(s.life)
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

// TURNPathStats describes a turn-v2 route for status and reports. It holds
// counts, rates and age buckets only: no addresses, names or credentials.
type TURNPathStats struct {
	Up        int     `json:"up"`
	Total     int     `json:"total"`
	KBps      int     `json:"kbps"`
	ResentPct float64 `json:"resent_pct"`
	RTTms     []int   `json:"rtt_ms,omitempty"`
	Creds     string  `json:"credentials"` // age bucket, or "none"
	Provider  string  `json:"provider"`    // last outcome: none, ok, refused, error, paced
	Line      string  `json:"line"`        // "relay route <id>: 4/4 paths, 780 KB/s, 0.2% resent, credentials 5-15 min, provider ok"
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
	age, have, outcome := v.creds.Snapshot()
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
	s := &TURNPathStats{Up: int(v.live.Load()), Total: min(v.paths, turnV2ActivePaths), KBps: int(rate + 0.5), Creds: credAgeBucket(age, have), Provider: outcome}
	if tx := v.stats.tx.Load(); tx > 0 {
		s.ResentPct = float64(v.stats.resent.Load()) * 100 / float64(tx)
		s.ResentPct = float64(int(s.ResentPct*10+0.5)) / 10
	}
	if rtt := time.Duration(v.stats.srtt.Load()); rtt > 0 && s.Up > 0 {
		s.RTTms = []int{int(rtt / time.Millisecond)}
	}
	s.Line = fmt.Sprintf("relay route %s: %d/%d paths, %d KB/s, %.1f%% resent, credentials %s, provider %s", id, s.Up, s.Total, s.KBps, s.ResentPct, s.Creds, s.Provider)
	return s
}
