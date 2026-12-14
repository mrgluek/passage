package tunnel

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"
)

type demoteRig struct {
	pool   *routePool
	now    time.Time
	mu     sync.Mutex
	silent bool // the first route holds until cancelled
	order  []int
}

func newDemoteRig(t *testing.T) *demoteRig {
	staggerFor(t, 150*time.Millisecond)
	r := &demoteRig{now: time.Unix(1000, 0), silent: true}
	first := &poolFixture{dial: func(c context.Context, _, _ string) (net.Conn, error) {
		r.mu.Lock()
		silent := r.silent
		r.mu.Unlock()
		if silent {
			<-c.Done()
			return nil, c.Err()
		}
		a, b := net.Pipe()
		t.Cleanup(func() { b.Close() })
		return a, nil
	}}
	second := &poolFixture{dial: func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		t.Cleanup(func() { b.Close() })
		return a, nil
	}}
	r.pool = &routePool{clients: []soarClient{first, second}, ipv6: []bool{false, false}, kinds: []string{"wss", "wss"}, ids: []string{"a", "b"},
		now: func() time.Time { r.mu.Lock(); defer r.mu.Unlock(); return r.now }}
	return r
}

func (r *demoteRig) advance(d time.Duration) { r.mu.Lock(); r.now = r.now.Add(d); r.mu.Unlock() }

// dial returns how long a connection took and the route that carried it.
func (r *demoteRig) dial(t *testing.T) (time.Duration, string) {
	t.Helper()
	start := time.Now()
	conn, err := r.pool.DialContext(context.Background(), "tcp", "example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	d := time.Since(start)
	id := r.pool.ids[conn.(viaConn).Conn.(*poolConn).index]
	conn.Close()
	return d, id
}

func TestRoutePoolDemotesRouteThatKeepsLosing(t *testing.T) {
	r := newDemoteRig(t)
	for n := 0; n < routeLossesToDemote; n++ {
		if d, id := r.dial(t); id != "b" || d < 100*time.Millisecond {
			t.Fatalf("dial %d: %v via %s, want the stagger wait before b", n, d, id)
		}
	}
	for n := 0; n < 5; n++ {
		if d, id := r.dial(t); id != "b" || d > 75*time.Millisecond {
			t.Fatalf("after demotion: %v via %s, want b without the wait", d, id)
		}
	}
}

func TestRoutePoolDemotionIsBounded(t *testing.T) {
	r := newDemoteRig(t)
	for n := 0; n < routeLossesToDemote; n++ {
		r.dial(t)
	}
	if got := r.pool.order(nil); got[0] != 1 {
		t.Fatalf("order %v, want the losing route last", got)
	}
	r.advance(routeDemoteDelays[0] + time.Second)
	if got := r.pool.order(nil); got[0] != 0 {
		t.Fatalf("order %v, want the route back first after the period", got)
	}
	// One loss after the period demotes it again, for longer.
	r.dial(t)
	if got := r.pool.order(nil); got[0] != 1 {
		t.Fatalf("order %v, want it demoted again", got)
	}
	r.advance(routeDemoteDelays[0] + time.Second)
	if got := r.pool.order(nil); got[0] != 1 {
		t.Fatalf("order %v, want the second period longer than the first", got)
	}
}

func TestRoutePoolSingleLossesAreForgotten(t *testing.T) {
	r := newDemoteRig(t)
	for n := 0; n < routeLossesToDemote-1; n++ {
		r.dial(t)
	}
	r.advance(routeLossMemory + time.Second)
	r.dial(t)
	if got := r.pool.order(nil); got[0] != 0 {
		t.Fatalf("order %v: old losses demoted the route", got)
	}
}

func TestRoutePoolDemotedRouteWinsBackWhenOthersFail(t *testing.T) {
	r := newDemoteRig(t)
	for n := 0; n < routeLossesToDemote; n++ {
		r.dial(t)
	}
	r.mu.Lock()
	r.silent = false
	r.mu.Unlock()
	// The better route answers again: a win restores it at once.
	r.pool.mark(1, true) // the other route is down, so the demoted one is tried
	if _, id := r.dial(t); id != "a" {
		t.Fatalf("carried by %s, want a", id)
	}
	r.pool.mark(1, false)
	if got := r.pool.order(nil); got[0] != 0 {
		t.Fatalf("order %v, want the route restored after a win", got)
	}
}

func TestRoutePoolNetworkChangeClearsDemotion(t *testing.T) {
	r := newDemoteRig(t)
	for n := 0; n < routeLossesToDemote; n++ {
		r.dial(t)
	}
	r.pool.mu.Lock()
	r.pool.network = "other"
	r.pool.mu.Unlock()
	if got := r.pool.order(nil); got[0] != 0 {
		t.Fatalf("order %v, want the demotion gone after a network change", got)
	}
}

func TestRoutePoolReserveRouteIsNotDemoted(t *testing.T) {
	r := newDemoteRig(t)
	r.pool.uses = []string{"", "reserve"}
	r.pool.mu.Lock()
	r.pool.noteRaceLocked([]int{1, 0}, map[int]bool{}, 0)
	r.pool.noteRaceLocked([]int{1, 0}, map[int]bool{}, 0)
	r.pool.noteRaceLocked([]int{1, 0}, map[int]bool{}, 0)
	defer r.pool.mu.Unlock()
	if r.pool.demotedLocked(1, r.now) {
		t.Fatal("a reserve route was demoted")
	}
}
