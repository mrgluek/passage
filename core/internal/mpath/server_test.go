package mpath

import (
	"bytes"
	"testing"
	"time"
)

type probe struct {
	addr fakeAddr
	got  chan []byte
}

func (p *probe) send(b []byte) error { p.got <- bytes.Clone(b); return nil }

func newProbe(a string) *probe { return &probe{addr: fakeAddr(a), got: make(chan []byte, 64)} }

// hello builds a client hello with an optional payload.
func hello(key []byte, id [16]byte, pathID [8]byte, unix int64, pseq uint32, seq uint32, payload []byte) []byte {
	pk := packet{typ: typeHello, session: id, pseq: pseq, seq: seq, wnd: 512, pathID: pathID, unix: unix, payload: payload}
	return pk.marshal(nil, newMac(key, "c2s", id))
}

func TestServerRulesForNewPathsAndSessions(t *testing.T) {
	n := newTestNet(t, ServerConfig{MaxPathsPerSession: 3, MaxSessions: 2})
	key := n.key
	id := [16]byte{1}
	now := time.Now().Unix()

	// Wrong key, stale clock and unknown-type packets create nothing.
	bad := hello(bytes.Repeat([]byte{9}, 32), id, [8]byte{1}, now, 1, 0, []byte("x"))
	n.srv.Input(bad, fakeAddr("a"), newProbe("a").send)
	n.srv.Input(hello(key, id, [8]byte{1}, now-3600, 1, 0, []byte("x")), fakeAddr("a"), newProbe("a").send)
	if n.srv.Sessions() != 0 {
		t.Fatal("invalid hello created a session")
	}

	a := newProbe("a")
	n.srv.Input(hello(key, id, [8]byte{1}, now, 1, 0, []byte("x")), a.addr, a.send)
	if n.srv.Sessions() != 1 || n.srv.Paths() != 1 {
		t.Fatalf("sessions %d paths %d", n.srv.Sessions(), n.srv.Paths())
	}
	select {
	case <-a.got:
	case <-time.After(2 * time.Second):
		t.Fatal("no ack for the first hello")
	}

	// A replayed hello from another address cannot take over path id 1.
	b := newProbe("b")
	n.srv.Input(hello(key, id, [8]byte{1}, now, 1, 0, []byte("x")), b.addr, b.send)
	if n.srv.Paths() != 1 {
		t.Fatal("replayed hello from a new address added a path")
	}
	// A fresh path id from a new address joins the same session.
	n.srv.Input(hello(key, id, [8]byte{2}, now, 1, noSeq, nil), b.addr, b.send)
	if n.srv.Sessions() != 1 || n.srv.Paths() != 2 {
		t.Fatalf("sessions %d paths %d", n.srv.Sessions(), n.srv.Paths())
	}
	// Data without a hello from an unknown address is ignored.
	d := packet{typ: typeData, session: id, pseq: 1, seq: noSeq, wnd: 512}
	n.srv.Input(d.marshal(nil, newMac(key, "c2s", id)), fakeAddr("z"), newProbe("z").send)
	if n.srv.Paths() != 2 {
		t.Fatal("unknown address joined without hello")
	}
	// Per-session path cap.
	for i, name := range []string{"c", "d", "e"} {
		p := newProbe(name)
		n.srv.Input(hello(key, id, [8]byte{byte(10 + i)}, now, 1, noSeq, nil), p.addr, p.send)
	}
	if n.srv.Paths() != 3 {
		t.Fatalf("path cap: %d paths, want 3", n.srv.Paths())
	}
	// Session cap.
	for i := byte(2); i < 5; i++ {
		p := newProbe("s" + string(rune('0'+i)))
		n.srv.Input(hello(key, [16]byte{i}, [8]byte{1}, now, 1, noSeq, nil), p.addr, p.send)
	}
	if n.srv.Sessions() > 2 {
		t.Fatalf("session cap: %d sessions, want 2", n.srv.Sessions())
	}
}

func TestServerSpentNonceStaysSpent(t *testing.T) {
	n := newTestNet(t, ServerConfig{})
	id := [16]byte{7}
	now := time.Now().Unix()
	p := newProbe("a")
	n.srv.Input(hello(n.key, id, [8]byte{1}, now, 1, 0, []byte("x")), p.addr, p.send)
	s, err := n.srv.Accept()
	if err != nil {
		t.Fatal(err)
	}
	s.fail(ErrClosed)
	deadline := time.Now().Add(2 * time.Second)
	for n.srv.Sessions() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	q := newProbe("b")
	n.srv.Input(hello(n.key, id, [8]byte{2}, now, 1, 0, []byte("x")), q.addr, q.send)
	if n.srv.Sessions() != 0 {
		t.Fatal("a finished session id was reused as a new session")
	}
}

func TestServerEgressStaysPerPathPaced(t *testing.T) {
	// Downstream over a 2-address session never exceeds the per-path rate.
	n := newTestNet(t, ServerConfig{Config: Config{Rate: 100000}})
	cfg := n.cfg(2)
	cfg.Rate = 100000
	c, s := n.client(cfg)
	readN(t, s, 2, 5*time.Second)
	c.Write(pattern(600<<10, 12)) // a backlog makes the client open its second path
	readN(t, s, 600<<10, 20*time.Second)
	if len(s.Stats().Paths) < 2 {
		t.Fatalf("exit knows %d paths", len(s.Stats().Paths))
	}
	go s.Write(pattern(2<<20, 11))
	start := time.Now()
	got := 0
	buf := make([]byte, 64<<10)
	c.SetReadDeadline(time.Now().Add(20 * time.Second))
	for time.Since(start) < 4*time.Second {
		k, err := c.Read(buf)
		got += k
		if err != nil {
			t.Fatal(err)
		}
	}
	rate := float64(got) / time.Since(start).Seconds()
	t.Logf("downstream %.0f KB/s over %d exit paths at 100 KB/s each", rate/1000, len(s.Stats().Paths))
	if rate > 2*100000*1.15 {
		t.Errorf("downstream %.0f B/s exceeds 2 paths x 100 KB/s", rate)
	}
}

// helloWith builds a hello with an announced rate and flags.
func helloWith(key []byte, id [16]byte, pathID [8]byte, unix int64, rate uint32, flags byte) []byte {
	pk := packet{typ: typeHello, flags: flags, session: id, pseq: 1, seq: noSeq, wnd: 512, pathID: pathID, unix: unix, rate: rate}
	return pk.marshal(nil, newMac(key, "c2s", id))
}

func TestServerPrunesSpentIDsBeforeCap(t *testing.T) {
	n := newTestNet(t, ServerConfig{})
	n.srv.mu.Lock()
	for i := 0; i < maxUsed; i++ {
		var id [16]byte
		id[0], id[1] = byte(i), byte(i>>8)
		id[15] = 0xee
		n.srv.used[id] = time.Now().Add(-time.Minute)
	}
	n.srv.mu.Unlock()
	p := newProbe("a")
	n.srv.Input(hello(n.key, [16]byte{42}, [8]byte{1}, time.Now().Unix(), 1, 0, []byte("x")), p.addr, p.send)
	if n.srv.Sessions() != 1 {
		t.Fatal("a full table of expired ids locks out new sessions")
	}
	n.srv.mu.Lock()
	left := len(n.srv.used)
	n.srv.mu.Unlock()
	if left > 1 {
		t.Fatalf("%d expired ids kept", left)
	}
}

func TestExitAnswersLostSessionWithReset(t *testing.T) {
	n := newTestNet(t, ServerConfig{})
	cfg := n.cfg(2)
	c, s := n.client(cfg)
	readN(t, s, 2, 5*time.Second)
	s.Write([]byte("x"))
	readN(t, c, 1, 5*time.Second)
	s.fail(ErrClosed) // the exit forgets the session
	time.Sleep(50 * time.Millisecond)
	c.Write([]byte("more"))
	select {
	case <-c.Done():
	case <-time.After(time.Second): // well under the dead-path timeout: the reset is not held back by the replay window
		t.Fatal("client was never told the exit lost its session")
	}
	if c.Err() != ErrReset {
		t.Fatalf("client error %v, want reset", c.Err())
	}
}

func TestRejoinHelloNeverCreatesSession(t *testing.T) {
	n := newTestNet(t, ServerConfig{})
	id := [16]byte{5}
	p := newProbe("a")
	n.srv.Input(helloWith(n.key, id, [8]byte{1}, time.Now().Unix(), 100000, flagRejoin), p.addr, p.send)
	if n.srv.Sessions() != 0 {
		t.Fatal("a rejoin hello created a session")
	}
	select {
	case b := <-p.got:
		pk, ok := parse(b, newMac(n.key, "s2c", id))
		if !ok || pk.flags&flagReset == 0 {
			t.Fatalf("answer is not an authentic reset: %v", ok)
		}
	case <-time.After(time.Second):
		t.Fatal("no reset for an unknown session")
	}
	// Garbage gets no answer.
	q := newProbe("b")
	n.srv.Input(helloWith(bytes.Repeat([]byte{1}, 32), id, [8]byte{1}, time.Now().Unix(), 1, flagRejoin), q.addr, q.send)
	select {
	case <-q.got:
		t.Fatal("unauthentic packet was answered")
	default:
	}
}

func TestSpoofedGarbageDoesNotBurnIngressCap(t *testing.T) {
	n := newTestNet(t, ServerConfig{SessionRate: 20000})
	id := [16]byte{6}
	a := newProbe("a")
	n.srv.Input(hello(n.key, id, [8]byte{1}, time.Now().Unix(), 1, 0, []byte("first")), a.addr, a.send)
	s, _ := n.srv.Accept()
	readN(t, s, 5, 5*time.Second)
	junk := make([]byte, 1100)
	junk[0] = typeData
	copy(junk[2:], id[:])
	for i := 0; i < 200; i++ {
		n.srv.Input(junk, a.addr, a.send)
	}
	time.Sleep(200 * time.Millisecond)
	d := packet{typ: typeData, session: id, pseq: 2, seq: 1, wnd: 512, payload: []byte("real")}
	n.srv.Input(d.marshal(nil, newMac(n.key, "c2s", id)), a.addr, a.send)
	if got := readN(t, s, 4, 3*time.Second); string(got) != "real" {
		t.Fatalf("got %q", got)
	}
}

func TestExitHonoursAnnouncedRateWithinCaps(t *testing.T) {
	n := newTestNet(t, ServerConfig{MaxPathRate: 500000})
	rateOf := func(id byte, announced uint32) float64 {
		p := newProbe("r" + string(rune('a'+id)))
		sid := [16]byte{id}
		n.srv.Input(helloWith(n.key, sid, [8]byte{1}, time.Now().Unix(), announced, 0), p.addr, p.send)
		s, _ := n.srv.Accept()
		return s.Stats().Paths[0].Rate
	}
	if r := rateOf(1, 50000); r != 50000 {
		t.Errorf("announced 50000, exit paces %.0f", r)
	}
	if r := rateOf(2, 100<<20); r != 500000 {
		t.Errorf("announced 100 MB/s, exit paces %.0f, want the cap 500000", r)
	}
	if r := rateOf(3, 0); r != defaultRate {
		t.Errorf("no rate announced, exit paces %.0f", r)
	}
	if r := rateOf(4, 10); r != minPathRate {
		t.Errorf("tiny rate gives %.0f", r)
	}
}

func TestReplayedHelloCannotReopenClosedPath(t *testing.T) {
	n := newTestNet(t, ServerConfig{MaxPathsPerSession: 3})
	id := [16]byte{8}
	a := newProbe("a")
	h := helloWith(n.key, id, [8]byte{1}, time.Now().Unix(), 100000, 0)
	n.srv.Input(h, a.addr, a.send)
	s, _ := n.srv.Accept()
	s.DropPath(s.Stats().Paths[0].ID)
	time.Sleep(100 * time.Millisecond)
	if n.srv.Paths() != 0 {
		t.Fatalf("%d paths after drop", n.srv.Paths())
	}
	n.srv.Input(h, a.addr, a.send)
	if n.srv.Paths() != 0 {
		t.Fatal("replayed hello brought a closed path back")
	}
	// Tombstones stay bounded.
	for i := 0; i < 100; i++ {
		q := newProbe("q" + string(rune(i)))
		n.srv.Input(helloWith(n.key, id, [8]byte{2, byte(i)}, time.Now().Unix(), 100000, 0), q.addr, q.send)
		for _, st := range s.Stats().Paths {
			s.DropPath(st.ID)
		}
		time.Sleep(time.Millisecond)
	}
	n.srv.mu.Lock()
	ids := len(n.srv.sessions[id].ids)
	n.srv.mu.Unlock()
	if ids > 4*3+1 {
		t.Fatalf("%d path ids remembered", ids)
	}
}

// waitServerPaths polls until the server holds want paths; the path close
// callbacks run on their own goroutines.
func waitServerPaths(t *testing.T, srv *Server, want int) {
	t.Helper()
	end := time.Now().Add(20 * time.Second)
	for srv.Paths() != want {
		if time.Now().After(end) {
			t.Fatalf("server holds %d paths, want %d", srv.Paths(), want)
		}
		time.Sleep(time.Millisecond)
	}
}

// Once a path id has been forgotten to keep the table small, an old hello of
// it must not start a path from another address.
func TestForgottenPathIDsCannotBeReplayed(t *testing.T) {
	n := newTestNet(t, ServerConfig{MaxPathsPerSession: 3})
	id := [16]byte{9}
	base := time.Now().Unix() - 60
	first := helloWith(n.key, id, [8]byte{3, 0}, base, 100000, 0)
	a := newProbe("first")
	n.srv.Input(first, a.addr, a.send)
	s, _ := n.srv.Accept()
	// More ids than the table keeps, each dropped at once. Which ids a pruning
	// pass forgets is random, so go on until the oldest one is gone.
	known := func() bool {
		n.srv.mu.Lock()
		defer n.srv.mu.Unlock()
		_, ok := n.srv.sessions[id].ids[[8]byte{3, 0}]
		return ok
	}
	for i := 1; i < 2000 && known(); i++ {
		q := newProbe("q" + string(rune('a'+i)))
		n.srv.Input(helloWith(n.key, id, [8]byte{3, byte(i), byte(i >> 8)}, base+int64(i), 100000, 0), q.addr, q.send)
		for _, st := range s.Stats().Paths {
			s.DropPath(st.ID)
		}
		waitServerPaths(t, n.srv, 0)
	}
	if known() {
		t.Fatal("the oldest id was never forgotten; the test does not reach the case")
	}
	r := newProbe("replay")
	n.srv.Input(first, r.addr, r.send)
	if n.srv.Paths() != 0 {
		t.Fatal("a replayed hello of a forgotten id opened a path")
	}
	// A new id still joins.
	f := newProbe("fresh")
	n.srv.Input(helloWith(n.key, id, [8]byte{4, 0}, time.Now().Unix()+1, 100000, 0), f.addr, f.send)
	if n.srv.Paths() != 1 {
		t.Fatalf("%d paths after a fresh hello", n.srv.Paths())
	}
}

// Whether a session starts with a handshake is what its first hello says, and
// the tag covers it.
func TestServerKeyedSession(t *testing.T) {
	n := newTestNet(t, ServerConfig{})
	for i, flags := range []byte{0, flagKeyed} {
		id := [16]byte{byte(i + 1)}
		pk := packet{typ: typeHello, flags: flags, session: id, pseq: 1, seq: noSeq, wnd: 512, pathID: [8]byte{1}, unix: time.Now().Unix()}
		raw := pk.marshal(nil, newMac(n.key, "c2s", id))
		p := newProbe(string(rune('a' + i)))
		changed := bytes.Clone(raw)
		changed[1] ^= flagKeyed
		n.srv.Input(changed, p.addr, p.send)
		if n.srv.Sessions() != i {
			t.Fatal("a changed flag was accepted")
		}
		n.srv.Input(raw, p.addr, p.send)
		c, err := n.srv.Accept()
		if err != nil {
			t.Fatal(err)
		}
		if c.Keyed() != (flags == flagKeyed) {
			t.Errorf("flags %d: keyed %v", flags, c.Keyed())
		}
	}
}
