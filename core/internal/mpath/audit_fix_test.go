package mpath

import (
	"testing"
	"time"
)

// A burst of received data that lands while a shrink step is draining a path
// puts the path back into use. The idle shrink then has to take it out again.
func TestIdleShrinkContinuesAfterDrainedPathReturns(t *testing.T) {
	n := newTestNet(t, ServerConfig{})
	cfg := shrinkCfg(n)
	cfg.ShrinkAfter = 3 * time.Second
	c, s := n.client(cfg)
	readN(t, s, 2, 5*time.Second)
	growTo4(t, c, s)
	// A packet counted as in flight on every path keeps a drain open until
	// DeadAfter, so the moment to inject the burst is not a few milliseconds wide.
	c.mu.Lock()
	for _, p := range c.paths {
		p.inflight++
	}
	c.mu.Unlock()
	injected := false
	end := time.Now().Add(60 * time.Second)
	for time.Now().Before(end) {
		c.mu.Lock()
		draining := false
		for _, p := range c.paths {
			draining = draining || (p.draining && !p.closing())
		}
		if draining && !injected && c.target == 1 {
			// Data arriving at a pace that counts as activity.
			c.rxAcc, c.rxAt = float64(c.cfg.Rate)*10, time.Now()
			injected = true
		}
		c.mu.Unlock()
		if injected && len(c.Stats().Paths) == 1 {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("injected=%v paths=%d target=%d, want one path", injected, len(c.Stats().Paths), c.Stats().Target)
}

// A full exit does not start a session it cannot give a path.
func TestServerFullOfPathsStartsNoSession(t *testing.T) {
	n := newTestNet(t, ServerConfig{MaxPaths: 1, MaxPathsPerSession: 4})
	now := time.Now().Unix()
	a := newProbe("a")
	n.srv.Input(hello(n.key, [16]byte{1}, [8]byte{1}, now, 1, 0, []byte("x")), a.addr, a.send)
	if n.srv.Sessions() != 1 || n.srv.Paths() != 1 {
		t.Fatalf("sessions %d paths %d", n.srv.Sessions(), n.srv.Paths())
	}
	b := newProbe("b")
	n.srv.Input(hello(n.key, [16]byte{2}, [8]byte{1}, now, 1, 0, []byte("x")), b.addr, b.send)
	if n.srv.Sessions() != 1 {
		t.Fatalf("%d sessions, want 1: a session without a path was started", n.srv.Sessions())
	}
}

// A new path id from an address that already holds a path replaces it, so it
// is not held back by the path limits.
func TestServerReplacementPassesFullLimits(t *testing.T) {
	for _, cfg := range []ServerConfig{{MaxPaths: 1, MaxPathsPerSession: 4}, {MaxPaths: 8, MaxPathsPerSession: 1}} {
		n := newTestNet(t, cfg)
		id := [16]byte{3}
		now := time.Now().Unix()
		a := newProbe("a")
		n.srv.Input(hello(n.key, id, [8]byte{1}, now, 1, 0, []byte("x")), a.addr, a.send)
		n.srv.Input(hello(n.key, id, [8]byte{2}, now+1, 1, noSeq, nil), a.addr, a.send)
		n.srv.mu.Lock()
		p := n.srv.sessions[id].paths["a"]
		n.srv.mu.Unlock()
		if p == nil || p.pathID != [8]byte{2} || n.srv.Paths() != 1 {
			t.Fatalf("%+v: replacement refused (paths %d)", cfg, n.srv.Paths())
		}
	}
}

// Path ids replaced on a live address are forgotten like the ones of closed paths.
func TestServerSupersededPathIDsAreForgotten(t *testing.T) {
	n := newTestNet(t, ServerConfig{MaxPathsPerSession: 3})
	id := [16]byte{4}
	now := time.Now().Unix()
	a := newProbe("a")
	for i := 0; i < 200; i++ {
		n.srv.Input(hello(n.key, id, [8]byte{1, byte(i)}, now+int64(i), 1, 0, []byte("x")), a.addr, a.send)
	}
	n.srv.mu.Lock()
	ids, at := len(n.srv.sessions[id].ids), len(n.srv.sessions[id].idAt)
	n.srv.mu.Unlock()
	if ids > 4*3+1 || at > 4*3+1 {
		t.Fatalf("%d path ids and %d times remembered", ids, at)
	}
}

// A packet for a path that is published but not yet attached is dropped.
func TestReceiveIgnoresUnattachedPath(t *testing.T) {
	n := newTestNet(t, ServerConfig{})
	id := [16]byte{5}
	a := newProbe("a")
	n.srv.Input(hello(n.key, id, [8]byte{1}, time.Now().Unix(), 1, 0, []byte("x")), a.addr, a.send)
	s, err := n.srv.Accept()
	if err != nil {
		t.Fatal(err)
	}
	p := &path{sendFn: a.send, addr: a.addr, pathID: [8]byte{9}, confirmed: true}
	s.receive(p, hello(n.key, id, [8]byte{9}, time.Now().Unix(), 2, noSeq, nil))
	s.mu.Lock()
	heard := !p.lastRecv.IsZero()
	s.mu.Unlock()
	if heard {
		t.Fatal("a packet was processed on a path that was not attached")
	}
}
