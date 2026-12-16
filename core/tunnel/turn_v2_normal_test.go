package tunnel

import (
	"context"
	"errors"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	links "github.com/mrgluek/passage-link/link"
)

func normalV2Route(id string, normal bool, use string) links.Route {
	return links.Route{ID: id, Type: "turn", Wire: "turn-v2", Use: use, Normal: normal, Params: map[string]any{
		"exit": "198.51.100.1:34780", "key": make([]byte, 32), "cloak": "srtp",
		"providers": []any{map[string]any{"kind": "secret", "cfg": map[string]any{"secret": "s"}, "relays": []any{"turn:turn.example.com:3478"}}},
	}}
}

// A turn-v2 route with no use value is a reserve route unless the link marks
// it normal; an explicit use value is kept either way.
func TestTURNV2UseFollowsTheNormalMarker(t *testing.T) {
	routes := []links.Route{
		normalV2Route("plain", false, ""),
		normalV2Route("normal", true, ""),
		normalV2Route("explicit", false, "reserve"),
		normalV2Route("both", true, "reserve"),
	}
	client, err := newRoutePool(Config{PrivateDir: t.TempDir(), Routes: routes})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	p := client.(*routePool)
	want := map[string]string{"plain": "reserve", "normal": "", "explicit": "reserve", "both": "reserve"}
	if len(p.ids) != len(want) {
		t.Fatalf("routes %v", p.ids)
	}
	for i, id := range p.ids {
		if p.uses[i] != want[id] {
			t.Fatalf("use of %s: %q, want %q", id, p.uses[i], want[id])
		}
	}
	for _, s := range p.states() {
		if s.Use != want[s.ID] {
			t.Fatalf("status use of %s: %q, want %q", s.ID, s.Use, want[s.ID])
		}
	}
}

func TestNormalTURNV2SortsByPriorityAndReserveStaysLast(t *testing.T) {
	ok := &poolFixture{dial: poolSuccess}
	// Index order is priority order: the turn-v2 route first, a reserve one
	// before the others in the list, a DNS route and an iroh-like route.
	p := &routePool{
		clients: []soarClient{ok, ok, ok, ok},
		ipv6:    make([]bool, 4),
		uses:    []string{"reserve", "", "", "reserve"},
		ids:     []string{"reserve-first", "normal-v2", "dns", "reserve-last"},
	}
	if got := p.orderFor(nil, false); !slices.Equal(got, []int{1, 2, 0, 3}) {
		t.Fatalf("order %v: a normal route must sit among the normal ones and reserve routes follow", got)
	}
}

func TestNormalTURNV2FailureCoolsDownAndDoesNotBlockOthers(t *testing.T) {
	now := time.Unix(1000, 0)
	var calls []string
	v2 := &poolFixture{dial: func(context.Context, string, string) (net.Conn, error) {
		calls = append(calls, "v2")
		return nil, errors.New("provider failed")
	}}
	dns := &poolFixture{dial: func(c context.Context, n, a string) (net.Conn, error) {
		calls = append(calls, "dns")
		return poolSuccess(c, n, a)
	}}
	p := &routePool{clients: []soarClient{v2, dns}, ipv6: make([]bool, 2), uses: []string{"", ""}, now: func() time.Time { return now }}
	conn, err := p.DialContext(context.Background(), "tcp", "example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if !slices.Equal(calls, []string{"v2", "dns"}) {
		t.Fatalf("first dial: %v", calls)
	}
	if got := p.orderFor(nil, false); !slices.Equal(got, []int{1, 0}) {
		t.Fatalf("a failed normal route must cool down behind the others: %v", got)
	}
	calls = nil
	conn, err = p.DialContext(context.Background(), "tcp", "example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if !slices.Equal(calls, []string{"dns"}) {
		t.Fatalf("a cooling route was tried again: %v", calls)
	}
	now = now.Add(routeCooldown + time.Second)
	calls = nil
	conn, err = p.DialContext(context.Background(), "tcp", "example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if len(calls) == 0 || calls[0] != "v2" {
		t.Fatalf("the route is not tried again after the cooldown: %v", calls)
	}
}

type fetchCounter struct{ n int }

func (c *fetchCounter) Kind() string { return "count" }
func (c *fetchCounter) Fetch(context.Context) (Credentials, error) {
	c.n++
	return Credentials{}, errors.New("no credentials")
}

// lazyPool is a pool of a sleeping iroh-like route, a normal turn-v2-like
// route (lazy) and a reserve route, with a fake clock.
func lazyPool(now *time.Time, calls *[]string, first dialFunc) *routePool {
	var mu sync.Mutex
	rec := func(name string, f dialFunc) *poolFixture {
		return &poolFixture{dial: func(c context.Context, n, a string) (net.Conn, error) {
			mu.Lock()
			*calls = append(*calls, name)
			mu.Unlock()
			return f(c, n, a)
		}}
	}
	// A sleeping helper answers a probe at once, then fails the wake-up try.
	n := 0
	sleeping := func(context.Context, string, string) (net.Conn, error) {
		n++
		if n%2 == 1 {
			return nil, errIrohSleeping
		}
		return nil, errors.New("helper not running")
	}
	if first == nil {
		first = sleeping
	}
	return &routePool{
		clients: []soarClient{rec("iroh", first), rec("ring", poolSuccess), rec("res", poolSuccess)},
		ipv6:    make([]bool, 3),
		uses:    []string{"", "", "reserve"},
		lazy:    []bool{false, true, false},
		ids:     []string{"iroh", "ring", "res"},
		now:     func() time.Time { return *now },
	}
}

func TestLazyNormalRouteIsLeftOutOfProbes(t *testing.T) {
	now := time.Unix(1000, 0)
	var calls []string
	p := lazyPool(&now, &calls, nil)
	if _, err := p.probeDialContext(context.Background(), "tcp", "example.org:443"); err == nil {
		t.Fatal("probe should fail with only a sleeping route")
	}
	if slices.Contains(calls, "ring") || slices.Contains(calls, "res") {
		t.Fatalf("probe dialed %v", calls)
	}
}

func TestLazyNormalRouteJoinsProbesForAWindowAfterAWin(t *testing.T) {
	now := time.Unix(1000, 0)
	var calls []string
	p := lazyPool(&now, &calls, func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("down") })
	conn, err := p.DialContext(context.Background(), "tcp", "example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if !slices.Contains(calls, "ring") {
		t.Fatalf("real traffic did not reach ring: %v", calls)
	}
	now = now.Add(lazyProbeWindow - time.Minute)
	calls = nil
	p.probeDialContext(context.Background(), "tcp", "example.org:443")
	if !slices.Contains(calls, "ring") {
		t.Fatalf("ring left out of probes inside the window: %v", calls)
	}
	now = now.Add(2 * time.Minute)
	calls = nil
	p.probeDialContext(context.Background(), "tcp", "example.org:443")
	if slices.Contains(calls, "ring") {
		t.Fatalf("ring still probed after the window: %v", calls)
	}
}

func TestLazyNormalRouteStartsAtTheStaggerForTraffic(t *testing.T) {
	now := time.Unix(1000, 0)
	var calls []string
	release := make(chan struct{})
	slow := func(c context.Context, _, _ string) (net.Conn, error) {
		select {
		case <-release:
		case <-c.Done():
		}
		return nil, errors.New("slow")
	}
	p := lazyPool(&now, &calls, slow)
	conn, err := p.DialContext(context.Background(), "tcp", "example.org:443")
	close(release)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if !slices.Contains(calls, "ring") {
		t.Fatalf("ring did not start behind a slow first route: %v", calls)
	}
}

func TestLazyNormalRouteReachedAfterFailure(t *testing.T) {
	now := time.Unix(1000, 0)
	var calls []string
	p := lazyPool(&now, &calls, func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("down") })
	conn, err := p.DialContext(context.Background(), "tcp", "example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if !slices.Equal(calls, []string{"iroh", "ring"}) {
		t.Fatalf("calls %v", calls)
	}
}

func TestNonLazyRoutesAreProbedAsBefore(t *testing.T) {
	now := time.Unix(1000, 0)
	var calls []string
	p := lazyPool(&now, &calls, func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("down") })
	p.lazy = []bool{false, false, false} // a normal non-turn-v2 route
	conn, err := p.probeDialContext(context.Background(), "tcp", "example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if !slices.Equal(calls, []string{"iroh", "ring"}) {
		t.Fatalf("normal route not probed: %v", calls)
	}
	// A reserve route stays out of probes, lazy or not.
	calls = nil
	p.clients[1] = &poolFixture{dial: func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("down") }}
	p.probeDialContext(context.Background(), "tcp", "example.org:443")
	if slices.Contains(calls, "res") {
		t.Fatalf("reserve route probed: %v", calls)
	}
}

func TestNeverDialedLazyTURNV2MakesNoProviderCalls(t *testing.T) {
	routes := []links.Route{normalV2Route("ring", true, "")}
	client, err := newRoutePool(Config{PrivateDir: t.TempDir(), Routes: routes})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	p := client.(*routePool)
	if !p.lazy[0] {
		t.Fatal("a normal turn-v2 route must be lazy")
	}
	counter := &fetchCounter{}
	p.clients[0].(*WSSClient).turnV2.entries[0].creds.p = counter
	now := time.Unix(1000, 0)
	p.now = func() time.Time { return now }
	k := 0
	sleeping := &poolFixture{dial: func(context.Context, string, string) (net.Conn, error) {
		k++
		if k%2 == 1 {
			return nil, errIrohSleeping
		}
		return nil, errors.New("helper not running")
	}}
	p.clients = append([]soarClient{sleeping}, p.clients...)
	p.ipv6 = make([]bool, 2)
	p.uses = []string{"", ""}
	p.lazy = []bool{false, true}
	p.ids = []string{"iroh", "ring"}
	p.kinds = []string{"iroh", "turn"}
	p.exits = []string{"", ""}
	p.servers = make([]routeServer, 2)
	for end := now.Add(2 * time.Hour); now.Before(end); now = now.Add(30 * time.Second) {
		p.probeDialContext(context.Background(), "tcp", "example.org:443")
	}
	if counter.n != 0 {
		t.Fatalf("%d provider fetches without traffic", counter.n)
	}
	if got := p.states(); len(got) != 2 || got[1].ID != "ring" {
		t.Fatalf("status lost the route: %+v", got)
	}
}

// A pool whose only routes are a cold lazy one and a reserve one has nothing
// to check in the background: that is no failure of the pool.
func TestProbeWithNoRouteToCheckLeavesThePoolAlone(t *testing.T) {
	now := time.Unix(1000, 0)
	var calls []string
	p := lazyPool(&now, &calls, nil)
	p.clients, p.uses, p.lazy, p.ids = p.clients[1:], p.uses[1:], p.lazy[1:], p.ids[1:]
	p.ipv6 = []bool{true, true}
	failures := 0
	p.onFailure = func() { failures++ }
	p.established.Store(true)
	for _, address := range []string{"example.org:443", "[2001:db8::1]:443"} {
		if _, err := p.probeDialContext(context.Background(), "tcp", address); !errors.Is(err, errNoProbeRoute) {
			t.Fatalf("%s: %v", address, err)
		}
	}
	if !p.established.Load() || failures != 0 || len(calls) != 0 {
		t.Fatalf("established %v, failures %d, calls %v", p.established.Load(), failures, calls)
	}
}
