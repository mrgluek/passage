package mpath

import (
	"bytes"
	"sync"
	"testing"
	"time"
)

// growTo4 sends a burst so the client opens all four paths.
func growTo4(t *testing.T, c, s *Conn) {
	t.Helper()
	data := pattern(3<<20, 41)
	done := sendAll(c, data)
	got := make(chan []byte, 1)
	go func() { got <- readQuiet(s, len(data), 40*time.Second) }()
	if k, ok := waitPaths(c, func(k int) bool { return k >= 4 }, 20*time.Second); !ok {
		t.Fatalf("paths grew to %d, want 4", k)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(<-got, data) {
		t.Fatal("upload differs")
	}
}

// A download keeps every path: the client sends almost nothing, but what it
// receives counts as activity.
func TestNoShrinkWhileDownloading(t *testing.T) {
	n := newTestNet(t, ServerConfig{})
	c, s := n.client(shrinkCfg(n))
	readN(t, s, 2, 5*time.Second)
	growTo4(t, c, s)
	data := pattern(4<<20, 42)
	done := sendAll(s, data)
	got := make(chan []byte, 1)
	go func() { got <- readQuiet(c, len(data), 40*time.Second) }()
	minPaths := 4
	var out []byte
loop:
	for {
		select {
		case out = <-got:
			break loop
		case <-time.After(20 * time.Millisecond):
			minPaths = min(minPaths, len(c.Stats().Paths))
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, data) {
		t.Fatal("download differs")
	}
	if minPaths < 4 {
		t.Fatalf("client went down to %d paths during a download", minPaths)
	}
	st := s.Stats()
	if st.Resent*50 > st.Sent {
		t.Fatalf("exit resent %d of %d packets", st.Resent, st.Sent)
	}
}

// A path closed by the shrink is dropped by the exit at once, not after its
// own dead-path timer.
func TestShrinkTellsTheExit(t *testing.T) {
	n := newTestNet(t, ServerConfig{})
	c, s := n.client(shrinkCfg(n))
	readN(t, s, 2, 5*time.Second)
	growTo4(t, c, s)
	if _, ok := waitPaths(c, func(k int) bool { return k == 1 }, 15*time.Second); !ok {
		t.Fatal("paths did not shrink")
	}
	end := time.Now().Add(2 * time.Second)
	for n.srv.Paths() != 1 && time.Now().Before(end) {
		time.Sleep(20 * time.Millisecond)
	}
	if k := n.srv.Paths(); k != 1 {
		t.Fatalf("exit still holds %d paths 2 s after the client closed all but one", k)
	}
	if k := len(s.Stats().Paths); k != 1 {
		t.Fatalf("exit session holds %d paths", k)
	}
}

// A download alone opens more paths: the exit marks packets while its own
// queue has a backlog.
func TestDownloadGrowsPaths(t *testing.T) {
	n := newTestNet(t, ServerConfig{})
	c, s := n.client(n.cfg(4))
	readN(t, s, 2, 5*time.Second)
	data := pattern(3<<20, 43)
	done := sendAll(s, data)
	got := make(chan []byte, 1)
	go func() { got <- readQuiet(c, len(data), 40*time.Second) }()
	if k, ok := waitPaths(c, func(k int) bool { return k >= 3 }, 15*time.Second); !ok {
		t.Fatalf("a download used %d paths", k)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(<-got, data) {
		t.Fatal("download differs")
	}
}

type namedRetire struct {
	Path
	name string
	set  func(string)
}

func (r namedRetire) Retire() { r.set(r.name) }

// The address of a retired path is dialled again right away (the first dial
// after the retire takes it): the exit must have dropped the old entry.
func TestRetiredAddressReusedAtOnce(t *testing.T) {
	n := newTestNet(t, ServerConfig{})
	var mu sync.Mutex
	var retiredName string
	// The first dial after a retire takes the retired address; any other dial
	// gets its own, so two live paths never share one.
	names := map[int64]string{}
	nameOf := func(id int64) string {
		mu.Lock()
		defer mu.Unlock()
		if name, ok := names[id]; ok {
			return name
		}
		name := "addr-" + string(rune('a'+id%26)) + "-" + time.Now().Format("150405.000000")
		if retiredName != "" {
			name, retiredName = retiredName, ""
		}
		names[id] = name
		return name
	}
	n.nameFn = nameOf
	cfg := shrinkCfg(n)
	cfg.Paths = 2
	cfg.Dial = func() (Path, error) {
		p, err := n.dial()
		if err != nil {
			return nil, err
		}
		name := nameOf(n.dials.Load())
		return namedRetire{Path: p, name: name, set: func(s string) { mu.Lock(); retiredName = s; mu.Unlock() }}, nil
	}
	c, s := n.client(cfg)
	readN(t, s, 2, 5*time.Second)
	for round := 0; round < 3; round++ {
		data := pattern(2<<20, int64(50+round))
		done := sendAll(c, data)
		got := make(chan []byte, 1)
		go func() { got <- readQuiet(s, len(data), 60*time.Second) }()
		if k, ok := waitPaths(c, func(k int) bool { return k >= 2 }, 20*time.Second); !ok {
			t.Fatalf("round %d: %d paths", round, k)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(<-got, data) {
			t.Fatalf("round %d: data differs", round)
		}
		if _, ok := waitPaths(c, func(k int) bool { return k == 1 }, 20*time.Second); !ok {
			t.Fatalf("round %d: no shrink", round)
		}
	}
	// Paths of this net are slow (260 kB/s each): the bound is on resends
	// and on the session surviving, not on speed.
	st := c.Stats()
	if st.Resent*10 > st.Sent {
		t.Fatalf("client resent %d of %d packets", st.Resent, st.Sent)
	}
	if err := c.Err(); err != nil {
		t.Fatal(err)
	}
}

// The last working path is never retired: a draining path comes back into
// use when the others are gone.
func TestLastWorkingPathIsNotRetired(t *testing.T) {
	cfg := Config{Key: make([]byte, 32), Dial: func() (Path, error) { return nil, nil }}
	c := newConn(cfg, [16]byte{1}, true)
	a := &path{id: 1, confirmed: true, draining: true, drainAt: time.Now()}
	c.paths = []*path{a}
	c.finishDrainLocked(time.Now())
	if a.dead {
		t.Fatal("the only path was closed")
	}
	if a.draining {
		t.Fatal("the only path kept draining")
	}
}

// A draining path takes a resend when no other path may.
func TestDrainingPathTakesResendWhenAlone(t *testing.T) {
	cfg := Config{Key: make([]byte, 32), Dial: func() (Path, error) { return nil, nil }}
	c := newConn(cfg, [16]byte{1}, true)
	a := &path{id: 1, confirmed: true, draining: true, baseRate: 1e6}
	b := &path{id: 2, confirmed: true, baseRate: 1e6}
	c.paths = []*path{a, b}
	p, _ := c.pick(time.Now(), b, false)
	if p != a {
		t.Fatal("no path for a resend although a draining one is open")
	}
}

// Data from the exit keeps arriving intact, in order, while the client's
// paths grow and shrink around a slow stream.
func TestDownstreamIntactAcrossGrowAndShrink(t *testing.T) {
	n := newTestNet(t, ServerConfig{})
	c, s := n.client(shrinkCfg(n))
	readN(t, s, 2, 5*time.Second)
	var want []byte
	rd := make(chan []byte, 1)
	go func() { rd <- readQuiet(c, 3<<20+40*1024, 60*time.Second) }()
	for round := 0; round < 2; round++ {
		burst := pattern(1<<20, int64(70+round))
		want = append(want, burst...)
		if _, err := s.Write(burst); err != nil {
			t.Fatal(err)
		}
		if _, ok := waitPaths(c, func(k int) bool { return k >= 3 }, 20*time.Second); !ok {
			t.Fatalf("round %d: paths did not grow for a download", round)
		}
		// A slow stream while the paths shrink.
		for i := 0; i < 25; i++ {
			chunk := pattern(1024, int64(200+round*100+i))
			want = append(want, chunk...)
			if _, err := s.Write(chunk); err != nil {
				t.Fatal(err)
			}
			time.Sleep(40 * time.Millisecond)
		}
		if _, ok := waitPaths(c, func(k int) bool { return k == 1 }, 20*time.Second); !ok {
			t.Fatalf("round %d: paths did not shrink", round)
		}
	}
	tail := pattern(1<<20, 99)
	want = append(want, tail...)
	s.Write(tail)
	got := <-rd
	if !bytes.Equal(got, want[:len(got)]) || len(got) < len(want)-1<<20 {
		t.Fatalf("downstream differs: got %d bytes of %d", len(got), len(want))
	}
	if err := c.Err(); err != nil {
		t.Fatal(err)
	}
}

// The session target is reported: it falls with the shrink.
func TestStatsReportTarget(t *testing.T) {
	n := newTestNet(t, ServerConfig{})
	c, s := n.client(shrinkCfg(n))
	readN(t, s, 2, 5*time.Second)
	growTo4(t, c, s)
	if _, ok := waitPaths(c, func(k int) bool { return k == 1 }, 15*time.Second); !ok {
		t.Fatal("paths did not shrink")
	}
	if got := c.Stats().Target; got != 1 {
		t.Fatalf("target %d after the shrink", got)
	}
}

// A shrink step waits for the path it asked to drain: the target does not
// fall twice for one path. An unanswered path blocks the drain, so the step
// stays open while the target is watched.
func TestShrinkTargetFollowsDrainedPaths(t *testing.T) {
	n := newTestNet(t, ServerConfig{})
	cfg := shrinkCfg(n)
	c, s := n.client(cfg)
	readN(t, s, 2, 5*time.Second)
	growTo4(t, c, s)
	a, b := newFakePair(n.rate, 0, n.delay)
	a.holed.Store(true) // never answered
	t.Cleanup(func() { a.Close(); b.Close() })
	id, err := c.AddPath(a, 0)
	if err != nil {
		t.Fatal(err)
	}
	present := func() bool {
		for _, p := range c.Stats().Paths {
			if p.ID == id {
				return true
			}
		}
		return false
	}
	// The first step lowers the target by one; it then waits for the drain.
	deadline := time.Now().Add(10 * time.Second)
	for c.Stats().Target >= 4 {
		if time.Now().After(deadline) || !present() {
			t.Fatal("the shrink did not start while the unanswered path was held")
		}
		time.Sleep(5 * time.Millisecond)
	}
	// Several steps long, well inside the unanswered path's lifetime.
	hold := time.Now().Add(4 * cfg.ShrinkStep)
	for time.Now().Before(hold) {
		st := c.Stats()
		if !present() {
			t.Fatal("the unanswered path was dropped before the check ended")
		}
		if st.Target < 3 {
			t.Fatalf("target fell to %d while one path waited to drain", st.Target)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, ok := waitPaths(c, func(k int) bool { return k == 1 }, 20*time.Second); !ok {
		t.Fatal("paths did not shrink")
	}
	end := time.Now().Add(5 * time.Second)
	for {
		st := c.Stats()
		if st.Target == len(st.Paths) {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("target %d with %d paths", st.Target, len(st.Paths))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A new path that arrives from an address the exit still holds (the old
// entry was not announced as closed) replaces the old entry at once.
func TestNewPathFromAHeldAddressReplacesTheOldEntry(t *testing.T) {
	n := newTestNet(t, ServerConfig{})
	n.nameFn = func(int64) string { return "same-addr" }
	c, s := n.client(n.cfg(1))
	readN(t, s, 2, 5*time.Second)
	old := c.Stats().Paths[0].ID
	c.DropPath(old) // closed without a notice
	p, err := n.dial()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.AddPath(p, 0); err != nil {
		t.Fatal(err)
	}
	if _, ok := waitConfirmed(c, 3*time.Second); !ok {
		t.Fatal("the new path was not answered although the old entry was gone from the client")
	}
	data := pattern(256<<10, 90)
	done := sendAll(c, data)
	if got := readQuiet(s, len(data), 10*time.Second); !bytes.Equal(got, data) {
		t.Fatalf("got %d of %d bytes", len(got), len(data))
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if k := n.srv.Paths(); k != 1 {
		t.Fatalf("exit holds %d paths", k)
	}
}

func waitConfirmed(c *Conn, d time.Duration) (int, bool) {
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		for _, p := range c.Stats().Paths {
			if p.Confirmed {
				return p.ID, true
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	return 0, false
}
