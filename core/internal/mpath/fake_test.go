package mpath

import (
	"errors"
	"math/rand"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// shaper models one direction of a path: a fixed delay, random loss and a
// rate limit that drops what exceeds it.
type shaper struct {
	rate  float64 // bytes/s, 0 = none
	burst float64
	loss  float64
	dly   atomic.Int64

	mu     sync.Mutex
	tokens float64
	last   time.Time
	rng    *rand.Rand
	drops  atomic.Int64
	passed atomic.Int64
}

func (s *shaper) pass(n int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if s.rng == nil {
		s.rng = rand.New(rand.NewSource(now.UnixNano()))
	}
	if s.rate > 0 {
		if s.last.IsZero() {
			s.tokens = s.burst
		} else {
			s.tokens = min(s.burst, s.tokens+now.Sub(s.last).Seconds()*s.rate)
		}
		s.last = now
		if s.tokens < float64(n) {
			s.drops.Add(1)
			return false
		}
		s.tokens -= float64(n)
	}
	if s.loss > 0 && s.rng.Float64() < s.loss {
		s.drops.Add(1)
		return false
	}
	s.passed.Add(1)
	return true
}

type delayed struct {
	at time.Time
	b  []byte
}

type fakeEnd struct {
	in      chan []byte
	peer    *fakeEnd
	sh      *shaper
	q       chan delayed
	done    chan struct{}
	once    sync.Once
	holed   *atomic.Bool // silent blackhole
	broken  *atomic.Bool // writes fail
	written atomic.Int64
}

func newFakePair(rate, loss float64, delay time.Duration) (a, b *fakeEnd) {
	holed, broken := &atomic.Bool{}, &atomic.Bool{}
	mk := func() *fakeEnd {
		return &fakeEnd{in: make(chan []byte, 8192), q: make(chan delayed, 8192), done: make(chan struct{}), holed: holed, broken: broken,
			sh: &shaper{rate: rate, burst: max(rate/10, 3000), loss: loss}}
	}
	a, b = mk(), mk()
	a.sh.dly.Store(int64(delay))
	b.sh.dly.Store(int64(delay))
	a.peer, b.peer = b, a
	go a.run()
	go b.run()
	return
}

func (e *fakeEnd) run() {
	for {
		select {
		case d := <-e.q:
			if w := time.Until(d.at); w > 0 {
				time.Sleep(w)
			}
			if e.holed.Load() {
				continue
			}
			select {
			case e.peer.in <- d.b:
			default:
			}
		case <-e.done:
			return
		}
	}
}

func (e *fakeEnd) Write(b []byte) (int, error) {
	select {
	case <-e.done:
		return 0, net.ErrClosed
	default:
	}
	if e.broken.Load() {
		return 0, errors.New("broken")
	}
	e.written.Add(1)
	if e.holed.Load() || !e.sh.pass(len(b)) {
		return len(b), nil
	}
	at := time.Now().Add(time.Duration(e.sh.dly.Load()))
	select {
	case e.q <- delayed{at, append([]byte(nil), b...)}:
	default:
	}
	return len(b), nil
}

func (e *fakeEnd) Read(b []byte) (int, error) {
	select {
	case p := <-e.in:
		return copy(b, p), nil
	case <-e.done:
		return 0, net.ErrClosed
	case <-e.peer.done:
		return 0, net.ErrClosed
	}
}

func (e *fakeEnd) Close() error { e.once.Do(func() { close(e.done) }); return nil }

type fakeAddr string

func (a fakeAddr) Network() string { return "fake" }
func (a fakeAddr) String() string  { return string(a) }

// testNet wires clients to one Server over fake paths.
type testNet struct {
	t      *testing.T
	srv    *Server
	key    []byte
	rate   float64 // rate limit of every path
	loss   float64
	delay  time.Duration
	outage atomic.Bool
	mu     sync.Mutex
	pairs  []*fakeEnd // client ends, in dial order
	dials  atomic.Int64
	nameFn func(dial int64) string // server-side address of a dialled path; default is unique
}

func newTestNet(t *testing.T, scfg ServerConfig) *testNet {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	scfg.Key = key
	srv, err := NewServer(scfg)
	if err != nil {
		t.Fatal(err)
	}
	n := &testNet{t: t, srv: srv, key: key, rate: 260000, delay: 25 * time.Millisecond}
	t.Cleanup(func() { srv.Close() })
	return n
}

func (n *testNet) dial() (Path, error) {
	n.dials.Add(1)
	if n.outage.Load() {
		return nil, errors.New("outage")
	}
	a, b := newFakePair(n.rate, n.loss, n.delay)
	id := n.dials.Load()
	name := fakeAddr("path-" + string(rune('A'+id%26)) + "-" + time.Now().Format("150405.000000"))
	if n.nameFn != nil {
		name = fakeAddr(n.nameFn(id))
	}
	go func() {
		buf := make([]byte, 2048)
		for {
			k, err := b.Read(buf)
			if err != nil {
				return
			}
			n.srv.Input(append([]byte(nil), buf[:k]...), name, func(p []byte) error { _, err := b.Write(p); return err })
		}
	}()
	n.mu.Lock()
	n.pairs = append(n.pairs, a)
	n.mu.Unlock()
	n.t.Cleanup(func() { a.Close(); b.Close() })
	return a, nil
}

func (n *testNet) cfg(paths int) Config {
	return Config{Key: n.key, Dial: n.dial, Paths: paths}
}

func (n *testNet) client(cfg Config) (*Conn, *Conn) {
	n.t.Helper()
	c, err := Dial(cfg)
	if err != nil {
		n.t.Fatal(err)
	}
	n.t.Cleanup(func() { c.fail(ErrClosed) })
	if _, err := c.Write([]byte("hi")); err != nil {
		n.t.Fatal(err)
	}
	s, err := n.srv.Accept()
	if err != nil {
		n.t.Fatal(err)
	}
	n.t.Cleanup(func() { s.fail(ErrClosed) })
	return c, s
}

func (n *testNet) live() []*fakeEnd {
	n.mu.Lock()
	defer n.mu.Unlock()
	var out []*fakeEnd
	for _, p := range n.pairs {
		select {
		case <-p.done:
		default:
			if !p.holed.Load() && !p.broken.Load() {
				out = append(out, p)
			}
		}
	}
	return out
}
