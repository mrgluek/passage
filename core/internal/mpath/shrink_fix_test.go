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
	nameOf := func(id int64) string {
		mu.Lock()
		defer mu.Unlock()
		if id >= 3 && retiredName != "" {
			return retiredName
		}
		return "addr-" + string(rune('a'+id))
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
		go func() { got <- readQuiet(s, len(data), 40*time.Second) }()
		if k, ok := waitPaths(c, func(k int) bool { return k >= 2 }, 20*time.Second); !ok {
			t.Fatalf("round %d: %d paths", round, k)
		}
		start := time.Now()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(<-got, data) {
			t.Fatalf("round %d: data differs", round)
		}
		if d := time.Since(start); d > 15*time.Second {
			t.Fatalf("round %d took %v", round, d)
		}
		if _, ok := waitPaths(c, func(k int) bool { return k == 1 }, 15*time.Second); !ok {
			t.Fatalf("round %d: no shrink", round)
		}
		t.Logf("round %d: sent %d resent %d took %v", round, c.Stats().Sent, c.Stats().Resent, time.Since(start))
	}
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
// fall twice for one path.
func TestShrinkTargetFollowsDrainedPaths(t *testing.T) {
	n := newTestNet(t, ServerConfig{})
	cfg := shrinkCfg(n)
	c, s := n.client(cfg)
	readN(t, s, 2, 5*time.Second)
	growTo4(t, c, s)
	waitPaths(c, func(k int) bool { return k == 1 }, 15*time.Second)
	time.Sleep(time.Second)
	if got, k := c.Stats().Target, len(c.Stats().Paths); got != k {
		t.Fatalf("target %d with %d paths", got, k)
	}
}
