package mpath

import (
	"cmp"
	"errors"
	"net"
	"sync"
	"time"
)

// ServerConfig configures the exit side.
type ServerConfig struct {
	Config
	// MaxSessions, MaxPathsPerSession, MaxPaths: defaults 128, 48, 1024.
	MaxSessions, MaxPathsPerSession, MaxPaths int
	// SessionRate caps one session's egress and ingress in bytes per second (default 4 MB/s).
	SessionRate int
	// EgressRate caps all sessions together; zero means no global cap.
	EgressRate int
	// HelloSkew bounds the clock difference accepted on a new session (default 5 min).
	HelloSkew time.Duration
	// MaxPathRate caps the pacing rate a path may announce (default 2 MB/s).
	MaxPathRate int
}

// Server accepts sessions from many source addresses. A session owns a set
// of source addresses (its paths): a hello with a valid tag adds one, packets
// from unknown addresses without a hello are ignored, and downstream data
// goes only to addresses of that session, paced per address.
type Server struct {
	cfg ServerConfig
	pc  net.PacketConn

	mu        sync.Mutex
	sessions  map[[16]byte]*srvSession
	used      map[[16]byte]time.Time
	total     int
	closed    bool
	accept    chan *Conn
	done      chan struct{}
	global    *sharedPacer
	resets    dropper
	lastPrune time.Time
	clock     func() time.Time // time.Now unless a test sets it
	dist      PathDist         // folded totals of the path-count accounting
}

type srvSession struct {
	conn  *Conn
	paths map[string]*path
	ids   map[[8]byte]string
	idAt  map[[8]byte]int64 // hello time of each remembered id
	floor int64             // hellos at or before this time belong to forgotten ids
	cnt   int               // path count since the last accounting step
	since time.Time         // when cnt began
}

// PathDist is the time sessions spent with a given number of paths, as the
// exit sees it. Secs holds seconds for 1-2, 3-4, 5-8 and 9+ paths, summed over
// sessions that have ended and the open stretch of live ones.
type PathDist struct {
	Sessions int        // sessions started
	Peak     int        // most paths one session held at once
	Secs     [4]float64 // see PathBuckets
}

// PathBuckets names the buckets of PathDist.Secs.
var PathBuckets = [4]string{"1-2", "3-4", "5-8", "9+"}

func pathBucket(n int) int {
	switch {
	case n <= 2:
		return 0
	case n <= 4:
		return 1
	case n <= 8:
		return 2
	}
	return 3
}

// noteLocked folds the stretch since the last change into the totals and
// starts a new one at the current path count. Called under s.mu at each join,
// leave and session end; there is no per-packet work.
func (s *Server) noteLocked(e *srvSession, now time.Time) {
	if e.cnt > 0 {
		s.dist.Secs[pathBucket(e.cnt)] += max(now.Sub(e.since), 0).Seconds()
	}
	e.cnt, e.since = len(e.paths), now
	s.dist.Peak = max(s.dist.Peak, e.cnt)
}

// PathDist returns the totals, including the open stretch of live sessions.
func (s *Server) PathDist() PathDist {
	now := s.clock()
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.dist
	for _, e := range s.sessions {
		if e.cnt > 0 {
			d.Secs[pathBucket(e.cnt)] += max(now.Sub(e.since), 0).Seconds()
		}
	}
	return d
}

// defaultMaxPathsPerSession leaves room for a full route and the paths of a
// rotation that the exit has not yet forgotten.
const defaultMaxPathsPerSession = 48

func NewServer(cfg ServerConfig) (*Server, error) {
	if len(cfg.Key) != 32 {
		return nil, errors.New("mpath: key must be 32 bytes")
	}
	if cfg.MaxSessions <= 0 {
		cfg.MaxSessions = 128
	}
	if cfg.MaxPathsPerSession <= 0 {
		cfg.MaxPathsPerSession = defaultMaxPathsPerSession
	}
	if cfg.MaxPaths <= 0 {
		cfg.MaxPaths = 1024
	}
	if cfg.SessionRate <= 0 {
		cfg.SessionRate = 4 << 20
	}
	if cfg.MaxPathRate <= 0 {
		cfg.MaxPathRate = 2 << 20
	}
	if cfg.Paths <= 0 {
		cfg.Paths = maxPaths // sizes the default windows
	}
	if cfg.HelloSkew <= 0 {
		cfg.HelloSkew = 5 * time.Minute
	}
	return &Server{cfg: cfg, sessions: map[[16]byte]*srvSession{}, used: map[[16]byte]time.Time{}, accept: make(chan *Conn, 16), done: make(chan struct{}), clock: time.Now, global: newSharedPacer(cfg.EgressRate), resets: dropper{rate: 50, burst: 50}}, nil
}

// Accept returns the next new session.
func (s *Server) Accept() (*Conn, error) {
	select {
	case c := <-s.accept:
		return c, nil
	case <-s.done:
		return nil, net.ErrClosed
	}
}

// Close ends all sessions.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	close(s.done)
	var all []*Conn
	for _, e := range s.sessions {
		all = append(all, e.conn)
	}
	pc := s.pc
	s.mu.Unlock()
	if pc != nil {
		pc.Close()
	}
	for _, c := range all {
		c.fail(ErrClosed)
	}
	return nil
}

// Sessions and Paths report the current table sizes.
func (s *Server) Sessions() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.sessions) }
func (s *Server) Paths() int    { s.mu.Lock(); defer s.mu.Unlock(); return s.total }

// Serve reads packets until pc fails.
func (s *Server) Serve(pc net.PacketConn) error {
	s.mu.Lock()
	if s.closed || s.pc != nil {
		s.mu.Unlock()
		return net.ErrClosed
	}
	s.pc = pc
	s.mu.Unlock()
	defer s.Close()
	buf := make([]byte, maxPacketBytes+1)
	for {
		n, a, err := pc.ReadFrom(buf)
		if err != nil {
			return err
		}
		b := make([]byte, n)
		copy(b, buf)
		s.Input(b, a, func(p []byte) error { _, err := pc.WriteTo(p, a); return err })
	}
}

// Input handles one packet from addr; send writes a packet back to addr.
// Serve calls it; tests may call it directly.
func (s *Server) Input(b []byte, a net.Addr, send func([]byte) error) {
	typ, id, ok := peek(b)
	if !ok {
		return
	}
	now := s.clock()
	key := a.String()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	e := s.sessions[id]
	if typ == typeHello && b[1]&flagClosing != 0 {
		// A close notice names the path it closes; one for a path this
		// address no longer holds must not start a new path.
		if e == nil || e.paths[key] == nil || helloPathID(b) != e.paths[key].pathID {
			s.mu.Unlock()
			return
		}
	}
	var stale *path // the entry this address still holds when a hello brings a new path id
	if e != nil {
		if p := e.paths[key]; p != nil {
			if typ != typeHello || helloPathID(b) == p.pathID {
				c := e.conn
				s.mu.Unlock()
				c.receive(p, b) // verifies the tag, then charges the ingress cap
				return
			}
			stale = p
		}
	}
	if e == nil && typ != typeHello {
		// Data for a session this exit does not hold (restart, grace expiry):
		// tell an authentic sender, so it fails fast instead of waiting.
		s.resetLocked(b, id, now, send)
		s.mu.Unlock()
		return
	}
	if typ != typeHello {
		s.mu.Unlock()
		return
	}
	// Hello from an unknown address: verify before touching any state.
	pk, ok := parse(b, newMac(s.cfg.Key, "c2s", id))
	if !ok || pk.session != id {
		s.mu.Unlock()
		return
	}
	skew := now.Sub(time.Unix(pk.unix, 0))
	if skew > s.cfg.HelloSkew || -skew > s.cfg.HelloSkew {
		s.mu.Unlock()
		return
	}
	if e == nil {
		s.prune(now)
		if _, spent := s.used[id]; spent || pk.flags&flagRejoin != 0 {
			// Never start a new session from a rejoin or a spent id.
			s.resetLocked(b, id, now, send)
			s.mu.Unlock()
			return
		}
		if s.cfg.MaxSessions <= len(s.sessions) || len(s.used) >= maxUsed || s.total >= s.cfg.MaxPaths {
			s.mu.Unlock()
			return
		}
		c := newConn(s.cfg.Config, id, false)
		c.keyed = pk.flags&flagKeyed != 0
		c.global = s.global
		c.capPacer = &pacer{rate: float64(s.cfg.SessionRate)}
		c.ingress = &dropper{rate: float64(s.cfg.SessionRate), burst: float64(s.cfg.SessionRate) / 4}
		e = &srvSession{conn: c, paths: map[string]*path{}, ids: map[[8]byte]string{}, idAt: map[[8]byte]int64{}}
		c.onClose = func() { s.drop(id, e) }
		select {
		case s.accept <- c:
		default:
			// Nobody accepts: refuse rather than hold state.
			s.mu.Unlock()
			c.fail(ErrClosed)
			return
		}
		s.sessions[id] = e
		s.dist.Sessions++
		s.used[id] = now.Add(s.cfg.HelloSkew * 2)
		go c.pump()
	}
	// A path id is bound to the first address that used it, for good: a
	// replayed hello cannot take a path over or bring a closed one back.
	if bound, ok := e.ids[pk.pathID]; ok && (bound != key || e.paths[key] == nil || stale != nil) {
		s.mu.Unlock()
		return
	}
	if stale != nil && pk.unix < e.idAt[stale.pathID] {
		s.mu.Unlock()
		return
	}
	// A replacement of the path this address holds adds none.
	if stale == nil && (len(e.paths) >= s.cfg.MaxPathsPerSession || s.total >= s.cfg.MaxPaths) {
		s.mu.Unlock()
		return
	}
	if pk.unix <= e.floor {
		s.mu.Unlock()
		return // an old hello of an id that was forgotten: never a new path
	}
	if len(e.ids) >= 4*s.cfg.MaxPathsPerSession {
		for id, k := range e.ids {
			if cur := e.paths[k]; cur == nil || cur.pathID != id {
				e.floor = max(e.floor, e.idAt[id])
				delete(e.ids, id)
				delete(e.idAt, id)
			}
			if len(e.ids) < 2*s.cfg.MaxPathsPerSession {
				break
			}
		}
	}
	c := e.conn
	if stale != nil {
		// The client took this address again for a new path: the old entry is gone.
		delete(e.paths, key)
		s.total--
	}
	rate := int(pk.rate)
	if rate <= 0 {
		rate = cmp.Or(s.cfg.Rate, defaultRate)
	}
	rate = min(max(rate, minPathRate), s.cfg.MaxPathRate)
	p := &path{sendFn: send, addr: a, pathID: pk.pathID, confirmed: true, lastRecv: now}
	e.paths[key] = p
	e.ids[pk.pathID] = key
	e.idAt[pk.pathID] = pk.unix
	s.total++
	s.noteLocked(e, now)
	p.closeFn = func() {
		s.mu.Lock()
		if e.paths[key] == p {
			delete(e.paths, key)
			s.total--
			s.noteLocked(e, s.clock())
		}
		s.mu.Unlock()
	}
	s.mu.Unlock()
	c.mu.Lock()
	if stale != nil {
		c.closePathLocked(stale)
	}
	if c.err != nil || p.dead {
		c.mu.Unlock()
		return
	}
	c.attach(p, rate)
	c.nextID++
	p.id = c.nextID
	c.paths = append(c.paths, p)
	c.mu.Unlock()
	c.receive(p, b)
}

const (
	maxUsed     = 4096
	minPathRate = 10000
)

// prune forgets spent session ids whose time is up. At most once a second
// unless the table is full.
func (s *Server) prune(now time.Time) {
	if len(s.used) < maxUsed && now.Sub(s.lastPrune) < time.Second {
		return
	}
	s.lastPrune = now
	for k, t := range s.used {
		if now.After(t) {
			delete(s.used, k)
		}
	}
}

// resetLocked answers an authentic packet of an unknown session with an
// authenticated reset. Tag checks cost a key derivation, so the whole thing
// is rate limited; an unauthentic packet gets no answer.
func (s *Server) resetLocked(b []byte, id [16]byte, now time.Time, send func([]byte) error) {
	if !s.resets.allow(1, now) {
		return
	}
	if _, ok := parse(b, newMac(s.cfg.Key, "c2s", id)); !ok {
		return
	}
	pk := packet{typ: typeData, flags: flagReset, session: id, pseq: 1, seq: noSeq}
	send(pk.marshal(nil, newMac(s.cfg.Key, "s2c", id)))
}

func (s *Server) drop(id [16]byte, e *srvSession) {
	s.mu.Lock()
	if s.sessions[id] == e {
		delete(s.sessions, id)
	}
	s.total -= len(e.paths)
	e.paths = map[string]*path{}
	s.noteLocked(e, s.clock())
	s.mu.Unlock()
}

// ServerDefaultMaxPathsPerSession is the default cap of paths one session may
// hold on a server (for tests of callers that size routes against it).
func ServerDefaultMaxPathsPerSession() int { return defaultMaxPathsPerSession }

// helloPathID reads the path id of a hello without checking its tag; the
// caller verifies the packet before it acts on the value.
func helloPathID(b []byte) (id [8]byte) {
	if len(b) <= fixedLen {
		return
	}
	off := fixedLen + int(b[fixedLen-1])*8
	if off+8 <= len(b) {
		copy(id[:], b[off:])
	}
	return
}
