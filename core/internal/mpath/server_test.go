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
	c, s := n.client(n.cfg(2))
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
