package mpath

import (
	"errors"
	"net"
	"sync"
	"time"
)

// ServerConfig configures the exit side.
type ServerConfig struct {
	Config
	// MaxSessions, MaxPathsPerSession, MaxPaths: defaults 128, 24, 512.
	MaxSessions, MaxPathsPerSession, MaxPaths int
	// SessionRate caps one session's egress and ingress in bytes per second (default 4 MB/s).
	SessionRate int
	// EgressRate caps all sessions together; zero means no global cap.
	EgressRate int
	// HelloSkew bounds the clock difference accepted on a new session (default 5 min).
	HelloSkew time.Duration
}

// Server accepts sessions from many source addresses. A session owns a set
// of source addresses (its paths): a hello with a valid tag adds one, packets
// from unknown addresses without a hello are ignored, and downstream data
// goes only to addresses of that session, paced per address.
type Server struct {
	cfg ServerConfig
	pc  net.PacketConn

	mu       sync.Mutex
	sessions map[[16]byte]*srvSession
	used     map[[16]byte]time.Time
	total    int
	closed   bool
	accept   chan *Conn
	done     chan struct{}
	global   *sharedPacer
}

type srvSession struct {
	conn  *Conn
	paths map[string]*path
	ids   map[[8]byte]string
	in    dropper
}

func NewServer(cfg ServerConfig) (*Server, error) {
	if len(cfg.Key) != 32 {
		return nil, errors.New("mpath: key must be 32 bytes")
	}
	if cfg.MaxSessions <= 0 {
		cfg.MaxSessions = 128
	}
	if cfg.MaxPathsPerSession <= 0 {
		cfg.MaxPathsPerSession = 24
	}
	if cfg.MaxPaths <= 0 {
		cfg.MaxPaths = 512
	}
	if cfg.SessionRate <= 0 {
		cfg.SessionRate = 4 << 20
	}
	if cfg.HelloSkew <= 0 {
		cfg.HelloSkew = 5 * time.Minute
	}
	return &Server{cfg: cfg, sessions: map[[16]byte]*srvSession{}, used: map[[16]byte]time.Time{}, accept: make(chan *Conn, 16), done: make(chan struct{}), global: newSharedPacer(cfg.EgressRate)}, nil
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
	now := time.Now()
	key := a.String()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	e := s.sessions[id]
	if e != nil {
		if p := e.paths[key]; p != nil {
			if !e.in.allow(len(b), now) {
				s.mu.Unlock()
				return
			}
			c := e.conn
			s.mu.Unlock()
			c.receive(p, b)
			return
		}
	}
	if typ != typeHello {
		s.mu.Unlock()
		return
	}
	// Hello from an unknown address: verify before touching any state.
	mac := newMac(s.cfg.Key, "c2s", id)
	pk, ok := parse(b, mac)
	if !ok || pk.session != id {
		s.mu.Unlock()
		return
	}
	if e == nil {
		if s.cfg.MaxSessions <= len(s.sessions) || len(s.used) >= 4096 {
			s.mu.Unlock()
			return
		}
		for k, t := range s.used {
			if now.After(t) {
				delete(s.used, k)
			}
		}
		skew := now.Sub(time.Unix(pk.unix, 0))
		if _, spent := s.used[id]; spent || skew > s.cfg.HelloSkew || -skew > s.cfg.HelloSkew {
			s.mu.Unlock()
			return
		}
		c := newConn(s.cfg.Config, id, false)
		c.global = s.global
		c.capPacer = &pacer{rate: float64(s.cfg.SessionRate)}
		e = &srvSession{conn: c, paths: map[string]*path{}, ids: map[[8]byte]string{}, in: dropper{rate: float64(s.cfg.SessionRate), burst: float64(s.cfg.SessionRate) / 4}}
		c.onClose = func() { s.drop(id, e) }
		s.sessions[id] = e
		s.used[id] = now.Add(s.cfg.HelloSkew * 2)
		go c.pump()
		select {
		case s.accept <- c:
		default:
			// Nobody accepts: refuse rather than hold state.
			delete(s.sessions, id)
			s.mu.Unlock()
			c.fail(ErrClosed)
			return
		}
	}
	// A path id is bound to the first address that used it: a replayed hello
	// from another address cannot take over a path.
	if bound, ok := e.ids[pk.pathID]; ok && bound != key {
		s.mu.Unlock()
		return
	}
	if len(e.paths) >= s.cfg.MaxPathsPerSession || s.total >= s.cfg.MaxPaths {
		s.mu.Unlock()
		return
	}
	c := e.conn
	p := &path{sendFn: send, addr: a, pathID: pk.pathID, confirmed: true, lastRecv: now}
	e.paths[key] = p
	e.ids[pk.pathID] = key
	s.total++
	p.closeFn = func() {
		s.mu.Lock()
		if e.paths[key] == p {
			delete(e.paths, key)
			s.total--
		}
		s.mu.Unlock()
	}
	s.mu.Unlock()
	c.mu.Lock()
	if c.err != nil {
		c.mu.Unlock()
		return
	}
	c.attach(p, 0)
	c.nextID++
	p.id = c.nextID
	c.paths = append(c.paths, p)
	c.noPathSince = time.Time{}
	c.mu.Unlock()
	c.receive(p, b)
}

func (s *Server) drop(id [16]byte, e *srvSession) {
	s.mu.Lock()
	if s.sessions[id] == e {
		delete(s.sessions, id)
	}
	s.total -= len(e.paths)
	e.paths = map[string]*path{}
	s.mu.Unlock()
}
