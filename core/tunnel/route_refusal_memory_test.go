package tunnel

import (
	"context"
	"net"
	"slices"
	"sync"
	"testing"
	"time"
)

func TestRefusalMemoryLastsTenMinutes(t *testing.T) {
	const addr = "example.org:443"
	for _, c := range []struct {
		after time.Duration
		skip  bool
	}{{9 * time.Minute, true}, {11 * time.Minute, false}} {
		now := time.Unix(1000, 0)
		p := &routePool{clients: []soarClient{&poolFixture{}, &poolFixture{}}, ipv6: []bool{false, false}, now: func() time.Time { return now }}
		p.markRefused(0, addr, false)
		now = now.Add(c.after)
		got := p.withoutRefused([]int{0, 1}, addr)
		if skipped := len(got) == 1; skipped != c.skip {
			t.Fatalf("after %v: routes %v, skipped %v, want %v", c.after, got, skipped, c.skip)
		}
		if len(p.failedUntil) != 0 {
			t.Fatal("a refusal marked the route failed")
		}
		if c.skip {
			// Another address is not affected, and a network change forgets it.
			if got := p.withoutRefused([]int{0, 1}, "example.net:443"); len(got) != 2 {
				t.Fatalf("other address: %v", got)
			}
			p.resetIPv6()
			if got := p.withoutRefused([]int{0, 1}, addr); len(got) != 2 {
				t.Fatalf("after a network change: %v", got)
			}
		}
	}
}

func TestRefusalMemoryEndsWhenTheRouteCarriesTheAddress(t *testing.T) {
	now := time.Unix(1000, 0)
	p := &routePool{clients: []soarClient{&poolFixture{dial: func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		b.Close()
		return a, nil
	}}}, ipv6: []bool{false}, now: func() time.Time { return now }}
	p.markRefusedFor(0, "example.org:443", time.Second) // short: expired by the dial below
	now = now.Add(2 * time.Second)
	conn, err := p.DialContext(context.Background(), "tcp", "example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if len(p.refused) != 0 {
		t.Fatalf("mark kept after a success: %v", p.refused)
	}
}

func TestRefusalMarksStayBounded(t *testing.T) {
	now := time.Unix(1000, 0)
	p := &routePool{now: func() time.Time { return now }}
	for i := 0; i < 3000; i++ {
		p.markRefused(0, net.JoinHostPort("h"+time.Duration(i).String(), "443"), false)
	}
	if len(p.refused) > 1024 {
		t.Fatalf("%d marks", len(p.refused))
	}
}

// A connection that only dropped is skipped for droppedFor: 29 s yes, 31 s no.
func TestDroppedRouteIsSkippedForHalfAMinute(t *testing.T) {
	const addr = "example.org:443"
	pipe := func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		t.Cleanup(func() { a.Close(); b.Close() })
		return a, nil
	}
	for _, c := range []struct {
		after time.Duration
		skip  bool
	}{{29 * time.Second, true}, {31 * time.Second, false}} {
		now := time.Unix(1000, 0)
		p := &routePool{clients: []soarClient{&poolFixture{dial: pipe}, &poolFixture{dial: pipe}}, ipv6: []bool{false, false},
			kinds: []string{"iroh", "iroh"}, ids: []string{"a", "b"}, now: func() time.Time { return now }}
		conn, err := p.siteDialContext(context.Background(), "tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		if !markConnRefusedIfAlternative(conn, addr) {
			t.Fatal("not marked although another route exists")
		}
		first := slices.Index(p.ids, routeIDOf(conn))
		now = now.Add(c.after)
		got := p.withoutRefused([]int{0, 1}, addr)
		if skipped := !slices.Contains(got, first); skipped != c.skip {
			t.Fatalf("after %v: routes %v, skipped %v, want %v", c.after, got, skipped, c.skip)
		}
	}
}

func TestDropOnTheOnlyRouteIsNotMarked(t *testing.T) {
	p := &routePool{clients: []soarClient{&poolFixture{dial: func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		t.Cleanup(func() { a.Close(); b.Close() })
		return a, nil
	}}}, ipv6: []bool{false}, kinds: []string{"iroh"}, ids: []string{"a"}}
	conn, err := p.siteDialContext(context.Background(), "tcp", "example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	if markConnRefusedIfAlternative(conn, "example.org:443") || len(p.refused) != 0 {
		t.Fatalf("the only route was marked: %v", p.refused)
	}
}

func dialedPoolConn(t *testing.T, p *routePool, addr string) net.Conn {
	t.Helper()
	conn, err := p.siteDialContext(context.Background(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func pipeFixture(t *testing.T) *poolFixture {
	return &poolFixture{dial: func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		t.Cleanup(func() { a.Close(); b.Close() })
		return a, nil
	}}
}

// A reserve route is no alternative while the regular one is merely up: the
// pool would not start it, and the mark would lock the address out.
func TestReserveRouteIsNoAlternativeUnlessARegularOneIsDown(t *testing.T) {
	now := time.Unix(1000, 0)
	p := &routePool{clients: []soarClient{pipeFixture(t), pipeFixture(t)}, ipv6: []bool{false, false},
		kinds: []string{"iroh", "iroh"}, ids: []string{"a", "b"}, uses: []string{"", "reserve"}, now: func() time.Time { return now }}
	conn := dialedPoolConn(t, p, "example.org:443")
	if markConnRefusedIfAlternative(conn, "example.org:443") || len(p.refused) != 0 {
		t.Fatalf("marked with only a reserve route left: %v", p.refused)
	}
	p.failedUntil = map[int]time.Time{} // a second regular route that is down makes the reserve usable
	p.clients = append(p.clients, pipeFixture(t))
	p.ipv6, p.kinds, p.ids, p.uses = append(p.ipv6, false), append(p.kinds, "iroh"), append(p.ids, "c"), append(p.uses, "")
	p.failedUntil[2] = now.Add(time.Minute)
	p.markRefused(2, "example.org:443", false) // the down route cannot carry it: only the reserve is left
	if !markConnRefusedIfAlternative(conn, "example.org:443") {
		t.Fatal("not marked although a regular route is down and the reserve can start")
	}
}

// Two drops at once must not leave every route marked.
func TestSimultaneousDropsDoNotMarkEveryRoute(t *testing.T) {
	for range 200 {
		p := &routePool{clients: []soarClient{pipeFixture(t), pipeFixture(t)}, ipv6: []bool{false, false}}
		var wg sync.WaitGroup
		for i := 0; i < 2; i++ {
			wg.Add(1)
			go func() { defer wg.Done(); p.markDroppedIfAlternative(i, "example.org:443") }()
		}
		wg.Wait()
		p.mu.Lock()
		n := len(p.refused)
		p.mu.Unlock()
		if n != 1 {
			t.Fatalf("%d routes marked, want exactly 1", n)
		}
	}
}

// The dropping route being in its own cooldown does not make the reserve
// route an alternative: the mark would outlast the cooldown and lock out.
func TestDropOnARoutePastItsOwnCooldownDoesNotCountThatRouteDown(t *testing.T) {
	now := time.Unix(1000, 0)
	p := &routePool{clients: []soarClient{pipeFixture(t), pipeFixture(t)}, ipv6: []bool{false, false},
		kinds: []string{"iroh", "iroh"}, ids: []string{"a", "b"}, uses: []string{"", "reserve"}, now: func() time.Time { return now }}
	conn := dialedPoolConn(t, p, "example.org:443")
	p.failedUntil = map[int]time.Time{0: now.Add(5 * time.Second)} // the dropping route is cooling down
	if markConnRefusedIfAlternative(conn, "example.org:443") || len(p.refused) != 0 {
		t.Fatalf("marked: %v", p.refused)
	}
}

// A route that is cooling down is no alternative: marking the only working
// route would refuse the destination for the whole mark.
func TestDropWithOnlyACoolingAlternativeMarksNothing(t *testing.T) {
	now := time.Unix(1000, 0)
	p := &routePool{clients: []soarClient{pipeFixture(t), pipeFixture(t)}, ipv6: []bool{false, false},
		kinds: []string{"iroh", "iroh"}, ids: []string{"a", "b"}, uses: []string{"", ""}, now: func() time.Time { return now }}
	conn := dialedPoolConn(t, p, "example.org:443")
	p.failedUntil = map[int]time.Time{1: now.Add(time.Minute)}
	if markConnRefusedIfAlternative(conn, "example.org:443") || len(p.refused) != 0 {
		t.Fatalf("marked the only working route: %v", p.refused)
	}
	p.failedUntil = nil
	if !markConnRefusedIfAlternative(conn, "example.org:443") {
		t.Fatal("not marked although a healthy alternative exists")
	}
}
