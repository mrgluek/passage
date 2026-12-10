package tunnel

import (
	"context"
	"net"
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
