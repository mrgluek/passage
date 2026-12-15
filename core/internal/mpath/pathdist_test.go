package mpath

import (
	"sync"
	"testing"
	"time"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func TestPathDistAccounting(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	n := newTestNet(t, ServerConfig{})
	n.srv.clock = clk.now
	id := [16]byte{3}
	join := func(i int) {
		p := newProbe(string(rune('a' + i)))
		n.srv.Input(hello(n.key, id, [8]byte{byte(i + 1)}, clk.now().Unix(), 1, noSeq, nil), p.addr, p.send)
	}
	leave := func(i int) {
		key := newProbe(string(rune('a' + i))).addr.String()
		n.srv.mu.Lock()
		p := n.srv.sessions[id].paths[key]
		n.srv.mu.Unlock()
		p.closeFn()
	}
	want := func(d PathDist) {
		t.Helper()
		got := n.srv.PathDist()
		if got != d {
			t.Fatalf("got %+v, want %+v", got, d)
		}
	}
	sec := time.Second

	want(PathDist{})
	join(0)
	n.srv.Accept()
	clk.add(10 * sec) // 1 path
	join(1)
	clk.add(10 * sec) // 2 paths: same bucket as 1
	want(PathDist{Sessions: 1, Peak: 2, Secs: [4]float64{20}})
	join(2)
	clk.add(5 * sec) // 3 paths: bucket boundary
	join(3)
	clk.add(5 * sec) // 4 paths
	want(PathDist{Sessions: 1, Peak: 4, Secs: [4]float64{20, 10}})
	for i := 4; i < 8; i++ {
		join(i)
	}
	clk.add(7 * sec) // 8 paths
	join(8)
	clk.add(3 * sec) // 9 paths
	want(PathDist{Sessions: 1, Peak: 9, Secs: [4]float64{20, 10, 7, 3}})
	leave(8)
	clk.add(2 * sec) // back to 8
	leave(7)
	leave(6)
	leave(5)
	leave(4)
	clk.add(4 * sec) // 4 paths
	leave(3)
	leave(2)
	leave(1)
	clk.add(6 * sec) // 1 path
	want(PathDist{Sessions: 1, Peak: 9, Secs: [4]float64{26, 14, 9, 3}})
	// Rejoin with a new path id.
	join(9)
	clk.add(1 * sec) // 2 paths
	// Session end folds the open stretch once and keeps the peak.
	s := n.srv.sessions[id].conn
	s.fail(ErrClosed)
	deadline := time.Now().Add(2 * time.Second)
	for n.srv.Sessions() != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	clk.add(100 * sec) // nothing is counted after the end
	want(PathDist{Sessions: 1, Peak: 9, Secs: [4]float64{27, 14, 9, 3}})
}
