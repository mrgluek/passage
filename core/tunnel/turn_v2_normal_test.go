package tunnel

import (
	"context"
	"errors"
	"net"
	"slices"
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
