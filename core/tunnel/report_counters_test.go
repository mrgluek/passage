package tunnel

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func statsTunnel(t *testing.T) *Tunnel {
	t.Helper()
	dial := func(context.Context, string, string) (net.Conn, error) { return nil, io.EOF }
	return newTestTunnel(t, ModeAuto, dial, dial)
}

func TestLateStallNotCountedAsFail(t *testing.T) {
	for _, r := range []Route{RouteDirect, RouteTunnel} {
		tt := statsTunnel(t)
		g := tt.testGroup("relay.example.org:993")
		tt.connectionFeedbackOpts(g, r, "relay.example.org:993", "", "", true, false, false)
		tt.connectionFeedbackOpts(g, r, "relay.example.org:993", "", "", true, false, false)
		st := tt.Status(0).Stats[r.String()]
		if st.Fails != 0 || st.Later != 2 || st.Stalls != 2 {
			t.Errorf("%v: fails %d later %d stalls %d, want 0, 2, 2", r, st.Fails, st.Later, st.Stalls)
		}
		tt.Close()
	}
}

func TestFirstStallCountedAsFail(t *testing.T) {
	for _, r := range []Route{RouteDirect, RouteTunnel} {
		tt := statsTunnel(t)
		g := tt.testGroup("relay.example.org:993")
		tt.connectionFeedbackOpts(g, r, "relay.example.org:993", "", "", true, false)
		tt.connectionFeedbackOpts(g, r, "relay.example.org:993", "", "", true, false, true)
		st := tt.Status(0).Stats[r.String()]
		if st.Fails != 2 || st.Later != 0 || st.Stalls != 2 {
			t.Errorf("%v: fails %d later %d stalls %d, want 2, 0, 2", r, st.Fails, st.Later, st.Stalls)
		}
		tt.Close()
	}
}

func TestHealthLaterOnlyNotWaitingApp(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	s := Status{Started: now.Add(-time.Hour), State: "ok",
		Stats: map[string]routeStats{"tunnel": {Conns: 5, Stalls: 3, Later: 3}}}
	if h := health(s, now); h.Reason == "waiting_app" {
		t.Fatalf("a session with connections is not waiting: %+v", h)
	}
}

func TestLateNoteHasLastWriteSize(t *testing.T) {
	a, closeAll := quietFixture(t)
	defer closeAll()
	c := watchResponses(a, nil, func(bool) {}).(*responseWatch)
	if _, _, ok := c.lastWriteInfo(); ok {
		t.Fatal("no write yet")
	}
	if _, err := io.ReadFull(c, make([]byte, 5)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)
	if _, err := c.Write([]byte("0123456789")); err != nil {
		t.Fatal(err)
	}
	size, gap, ok := c.lastWriteInfo()
	if !ok || size != 10 || gap < 30*time.Millisecond {
		t.Fatalf("size %d gap %v ok %v", size, gap, ok)
	}
}

func lateReopenPool(now *time.Time) *routePool {
	return &routePool{log: newEventLog(20), now: func() time.Time { return *now },
		clients: make([]soarClient, 2), ids: []string{"route-a", "route-b"}}
}

func lateClose1(p *routePool, i int, address string) {
	c := &poolConn{Conn: nil, pool: p, index: i, address: address, recordStats: true}
	c.feedback(true, false)
}

func laterReopen(p *routePool, i int) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if i >= len(p.recent) {
		return 0
	}
	return p.recent[i].laterReopen
}

func TestLateReopenCounted(t *testing.T) {
	now := time.Unix(1000, 0)
	p := lateReopenPool(&now)
	lateClose1(p, 1, "example.org:443")
	now = now.Add(3 * time.Second)
	p.mu.Lock()
	p.noteOpenLocked("other.example.org:443", now)
	p.noteOpenLocked("example.org:443", now)
	p.noteOpenLocked("example.org:443", now) // once per close
	p.mu.Unlock()
	if laterReopen(p, 1) != 1 || laterReopen(p, 0) != 0 {
		t.Fatalf("reopens %d %d, want 0 1", laterReopen(p, 0), laterReopen(p, 1))
	}
	if r := p.snapshotRecentForTest(1); r == nil || r.LaterReopen != 1 || r.Later != 1 {
		t.Fatalf("recent %+v", r)
	}
}

func TestLateReopenWindow(t *testing.T) {
	now := time.Unix(1000, 0)
	p := lateReopenPool(&now)
	lateClose1(p, 0, "example.org:443")
	now = now.Add(lateReopenWithin + time.Second)
	p.mu.Lock()
	p.noteOpenLocked("example.org:443", now)
	p.mu.Unlock()
	if laterReopen(p, 0) != 0 {
		t.Fatal("a reopen after the window was counted")
	}
	// A first-reply stop is not a late close.
	c := &poolConn{pool: p, index: 0, address: "stop.example.org:443", recordStats: true}
	c.feedback(true, true)
	p.mu.Lock()
	p.noteOpenLocked("stop.example.org:443", now)
	p.mu.Unlock()
	if laterReopen(p, 0) != 0 {
		t.Fatal("a first-reply stop counted as a late close")
	}
}

func TestLateCloseMapIsBounded(t *testing.T) {
	now := time.Unix(1000, 0)
	p := lateReopenPool(&now)
	p.mu.Lock()
	for i := 0; i < 3*lateCloseLimit; i++ {
		p.noteLateCloseLocked(0, "h"+strings.Repeat("x", i%7)+string(rune('a'+i%26))+time.Duration(i).String(), now)
	}
	n := len(p.lateCloses)
	p.mu.Unlock()
	if n > lateCloseLimit {
		t.Fatalf("%d entries", n)
	}
}

// A full table drops new closes only while its entries are inside the window;
// after that the expired ones are pruned and new closes are recorded.
func TestLateCloseTablePrunesExpiredEntries(t *testing.T) {
	now := time.Unix(1000, 0)
	p := lateReopenPool(&now)
	p.mu.Lock()
	defer p.mu.Unlock()
	for i := 0; i < lateCloseLimit; i++ {
		p.noteLateCloseLocked(0, fmt.Sprintf("old%d.example.org:443", i), now)
	}
	p.noteLateCloseLocked(0, "new.example.org:443", now)
	if _, ok := p.lateCloses["new.example.org:443"]; ok {
		t.Fatal("a full table of recent entries accepted another")
	}
	later := now.Add(lateReopenWithin + time.Second)
	p.noteLateCloseLocked(0, "new.example.org:443", later)
	if _, ok := p.lateCloses["new.example.org:443"]; !ok || len(p.lateCloses) != 1 {
		t.Fatalf("%d entries after the window, new one kept: %v", len(p.lateCloses), ok)
	}
}

// snapshotRecentForTest returns the recent stats of route i.
func (p *routePool) snapshotRecentForTest(i int) *RouteRecentStats {
	p.mu.Lock()
	defer p.mu.Unlock()
	if i >= len(p.recent) {
		return nil
	}
	return p.recent[i].snapshot()
}

func TestLateStatsSkipRoutesWithoutID(t *testing.T) {
	now := time.Unix(1000, 0)
	p := lateReopenPool(&now)
	p.ids[0] = ""
	for i := 0; i < lateBurstCount; i++ {
		lateClose1(p, 0, "example.org:443")
	}
	p.mu.Lock()
	p.noteOpenLocked("example.org:443", now)
	p.mu.Unlock()
	if r := p.snapshotRecentForTest(0); r != nil {
		t.Fatalf("route without id has stats %+v", r)
	}
	if burstLog(p) != 0 {
		t.Fatal("late burst logged for a route without id")
	}
}

func TestLastWriteGapNeverNegative(t *testing.T) {
	a, closeAll := quietFixture(t)
	defer closeAll()
	c := watchResponses(a, nil, func(bool) {}).(*responseWatch)
	if _, err := io.ReadFull(c, make([]byte, 5)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte("abc")); err != nil {
		t.Fatal(err)
	}
	c.lastRead.Store(c.lastWrite.Load() + int64(time.Second)) // a read after the write
	size, gap, ok := c.lastWriteInfo()
	if !ok || size != 3 || gap != 0 {
		t.Fatalf("size %d gap %v ok %v, want gap 0 after a later read", size, gap, ok)
	}
}
