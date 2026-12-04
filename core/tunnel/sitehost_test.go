package tunnel

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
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
// connection goes direct and neither the host nor the listed site gets a mark.
func TestTunnelSiteFallsBackWhenExitRefuses(t *testing.T) {
	var d, tu atomic.Int32
	tt := newBrowserTunnel(t, tunnelOnlySites, echoDialer("d:", &d), refuseDialer(&tu))
	apex := tt.sites.match("example.net")
	sub := apex.forHost("chat.example.net", time.Now())
	apex.useTunnelOnly(time.Now())
	sub.useTunnelOnly(time.Now())
	for i, h := range []string{"example.net", "chat.example.net"} {
		c, rep := browserSocks(t, tt, h, nil)
		if got := roundTrip(t, c); rep != 0 || got != "d:hi" {
			t.Fatalf("%s: reply %d %q", h, rep, got)
		}
		if tu.Load() != int32(i+1) {
			t.Fatalf("%s: the exit was dialed %d times", h, tu.Load())
		}
	}
	now := time.Now()
	for _, e := range []*siteEntry{apex, sub} {
		if !e.tunnelOnlyNow(now) || e.badUntil(RouteTunnel).After(now) || e.badUntil(RouteDirect).After(now) {
			t.Fatalf("%s: marks changed", e.name)
		}
	}
}

// The fallback does not dial again what the attempt has just tried.
func TestRefusalFallbackSkipsTriedRoutes(t *testing.T) {
	var d, tu atomic.Int32
	tt := newBrowserTunnel(t, tunnelOnlySites, failDialer(&d), refuseDialer(&tu))
	if _, rep := browserSocks(t, tt, "x.example.net", nil); rep != repHostUnreachable {
		t.Fatalf("reply %d", rep)
	}
	if d.Load() != 1 || tu.Load() != 1 {
		t.Fatalf("direct %d tunnel %d", d.Load(), tu.Load())
	}
}

// The fallback leaves a route marked bad for the last place.
func TestRefusalFallbackHonoursBadMarks(t *testing.T) {
	var d, s, tu atomic.Int32
	tt := newBrowserTunnel(t, tunnelOnlySites, failDialer(&d), refuseDialer(&tu))
	tt.strategies = []strategy{{"smart", echoDialer("s:", &s)}}
	sub := tt.sites.match("example.net").forHost("x.example.net", time.Now())
	sub.useTunnelOnly(time.Now())
	sub.markBad(RouteDirect, time.Now().Add(time.Hour))
	c, rep := browserSocks(t, tt, "x.example.net", nil)
	if got := roundTrip(t, c); rep != 0 || got != "s:hi" {
		t.Fatalf("reply %d %q", rep, got)
	}
	if d.Load() != 0 {
		t.Fatalf("direct, marked bad, was dialed %d times", d.Load())
	}
}

// Subdomains that turn tunnel-only log it once a minute for the site, not
// once each.
func TestTunnelOnlyLineIsLimitedAcrossSubdomains(t *testing.T) {
	stallWait(t, 50*time.Millisecond)
	tt := newBrowserTunnel(t, testSites, failDialer(new(atomic.Int32)), echoDialer("t:", new(atomic.Int32)))
	tt.strategies = []strategy{{"tlsfrag:1", answerN(20 << 10)}}
	apex := tt.sites.match("example.net")
	stall := func(h string) {
		c, rep := browserSocks(t, tt, h, nil)
		if rep != 0 {
			t.Fatal(rep)
		}
		t.Cleanup(func() { c.Close() })
		c.Write([]byte("GET / first"))
		if _, err := io.ReadFull(c, make([]byte, 20<<10)); err != nil {
			t.Fatal(err)
		}
		c.Write(make([]byte, 200))
	}
	for _, h := range []string{"a.example.net", "b.example.net", "c.example.net"} {
		sub := apex.forHost(h, time.Now())
		stall(h)
		waitFor(t, func() bool { return sub.strategyBadUntil("tlsfrag:1").After(time.Now()) })
		sub.mu.Lock()
		sub.badStrategy = nil
		sub.mu.Unlock()
		stall(h)
		waitFor(t, func() bool { return sub.tunnelOnlyNow(time.Now()) })
	}
	time.Sleep(200 * time.Millisecond)
	n := 0
	for _, e := range tt.log.last(100) {
		if strings.Contains(e.Msg, "uses the tunnel for 24 h") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d lines", n)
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
