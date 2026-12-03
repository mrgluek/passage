package tunnel

import (
	"context"
	"fmt"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func refuseDialer(calls *atomic.Int32) dialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		calls.Add(1)
		return nil, errDestinationRefused
	}
}

// After the listed host failed on direct, a subdomain that works direct still
// goes direct.
func TestSiteSubdomainKeepsItsOwnState(t *testing.T) {
	var d, tu atomic.Int32
	tt := newBrowserTunnel(t, tunnelOnlySites, echoDialer("d:", &d), echoDialer("t:", &tu))
	apex := tt.sites.match("example.net")
	apex.useTunnelOnly(time.Now())
	apex.remember(RouteTunnel, "", time.Now())
	c, rep := browserSocks(t, tt, "s.example.net", nil)
	if got := roundTrip(t, c); rep != 0 || got != "d:hi" {
		t.Fatalf("subdomain: reply %d %q", rep, got)
	}
	c, rep = browserSocks(t, tt, "example.net", nil)
	if got := roundTrip(t, c); rep != 0 || got != "t:hi" {
		t.Fatalf("listed host: reply %d %q", rep, got)
	}
}

// An exit that refuses the destination is not a failure of the tunnel: the
// connection goes direct and the host does not turn tunnel-only.
func TestTunnelSiteFallsBackWhenExitRefuses(t *testing.T) {
	var d, tu atomic.Int32
	tt := newBrowserTunnel(t, tunnelOnlySites, echoDialer("d:", &d), refuseDialer(&tu))
	apex := tt.sites.match("example.net")
	apex.useTunnelOnly(time.Now())
	for _, h := range []string{"example.net", "chat.example.net"} {
		c, rep := browserSocks(t, tt, h, nil)
		if got := roundTrip(t, c); rep != 0 || got != "d:hi" {
			t.Fatalf("%s: reply %d %q", h, rep, got)
		}
	}
	if sub := apex.forHost("chat.example.net", time.Now()); sub.tunnelOnlyNow(time.Now()) || sub.badUntil(RouteTunnel).After(time.Now()) {
		t.Fatal("subdomain marked")
	}
}

// A tunnel-only host never goes direct, even when the exit refuses.
func TestTunnelOnlyRefusedStaysOffDirect(t *testing.T) {
	var d, tu atomic.Int32
	tt := newBrowserTunnel(t, tunnelOnlySites, echoDialer("d:", &d), refuseDialer(&tu))
	if _, rep := browserSocks(t, tt, "x.only.example.com", nil); rep != repHostUnreachable {
		t.Fatalf("reply %d", rep)
	}
	if d.Load() != 0 || tu.Load() == 0 {
		t.Fatalf("direct %d tunnel %d", d.Load(), tu.Load())
	}
}

func TestSiteHostMemoryIsBoundedAndExpires(t *testing.T) {
	e := &siteEntry{name: "example.net", tunnel: true, num: 3, group: 1}
	now := time.Now()
	if e.forHost("example.net", now) != e || e.forHost("EXAMPLE.net.", now) != e {
		t.Fatal("listed host has its own entry")
	}
	a := e.forHost("a.example.net", now)
	if a == e || a.num != 3 || a.group != 1 || !a.tunnel || a.label() != e.label() {
		t.Fatal("child differs from the entry")
	}
	if e.forHost("a.example.net", now) != a {
		t.Fatal("child not kept")
	}
	a.markBad(RouteDirect, now.Add(time.Hour))
	if e.badUntil(RouteDirect).After(now) || e.forHost("b.example.net", now).badUntil(RouteDirect).After(now) {
		t.Fatal("state leaked between hosts")
	}
	for i := 0; i < 2*siteHostsMax; i++ {
		now = now.Add(time.Second)
		e.forHost(fmt.Sprintf("h%d.example.net", i), now)
	}
	if len(e.hosts) > siteHostsMax {
		t.Fatalf("%d hosts", len(e.hosts))
	}
	if e.hosts["a.example.net"] != nil {
		t.Fatal("least recently used host kept")
	}
	if e.hosts["h511.example.net"] == nil {
		t.Fatal("newest host dropped")
	}
	old := e.forHost("h511.example.net", now)
	old.markBad(RouteDirect, now.Add(time.Hour))
	if e.forHost("h511.example.net", now.Add(siteHostIdle+time.Second)) == old {
		t.Fatal("idle host kept")
	}
	set := &siteSet{entries: map[string]*siteEntry{e.name: e}}
	set.resetMemory()
	if len(e.hosts) != 0 {
		t.Fatal("reset kept hosts")
	}
}
