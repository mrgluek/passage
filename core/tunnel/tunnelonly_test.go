package tunnel

import (
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var tunnelOnlySites = []SiteGroup{
	{Via: "tunnel-only", Hosts: []string{"only.example.com"}},
	{Via: "smart", Hosts: []string{"example.org"}},
	{Via: "tunnel", Hosts: []string{"example.net"}},
}

// A direct or smart way that would answer is never used for a tunnel-only host.
func TestTunnelOnlySiteNeverGoesDirect(t *testing.T) {
	var d, s, tu atomic.Int32
	tt := newBrowserTunnel(t, tunnelOnlySites, echoDialer("d:", &d), echoDialer("t:", &tu))
	tt.ways[RouteSmart] = way{echoDialer("s:", &s), time.Second}
	for i := 0; i < 2; i++ {
		c, rep := browserSocks(t, tt, "only.example.com", nil)
		if rep != 0 || roundTrip(t, c) != "t:hi" {
			t.Fatalf("round %d: reply %d", i, rep)
		}
	}
	if d.Load() != 0 || s.Load() != 0 || tu.Load() != 2 {
		t.Fatalf("direct %d smart %d tunnel %d", d.Load(), s.Load(), tu.Load())
	}
	e := tt.sites.match("only.example.com")
	if win, ok := e.winner(time.Now()); !ok || win.route != RouteTunnel {
		t.Fatalf("winner not remembered: %+v", win)
	}
	if e.label() != "site #1 (tunnel-only)" {
		t.Fatal(e.label())
	}
	// A plain tunnel site still starts direct and smart first.
	c, rep := browserSocks(t, tt, "example.net", nil)
	if got := roundTrip(t, c); rep != 0 || got == "t:hi" {
		t.Fatalf("tunnel site: reply %d %q", rep, got)
	}
}

// With the tunnel off or without routes the site fails and nothing goes direct.
func TestTunnelOnlySiteFailsWithoutTunnel(t *testing.T) {
	var d, s atomic.Int32
	tt := newBrowserTunnel(t, tunnelOnlySites, echoDialer("d:", &d), nil)
	tt.ways[RouteSmart] = way{echoDialer("s:", &s), time.Second}
	tt.ways[RouteTunnel] = way{}
	if _, rep := browserSocks(t, tt, "only.example.com", nil); rep != repHostUnreachable {
		t.Fatalf("no routes: reply %d", rep)
	}
	var tu atomic.Int32
	tt.ways[RouteTunnel] = way{echoDialer("t:", &tu), time.Second}
	tt.mode = ModeOff
	if _, rep := browserSocks(t, tt, "only.example.com", nil); rep != repHostUnreachable {
		t.Fatalf("mode off: reply %d", rep)
	}
	if d.Load() != 0 || s.Load() != 0 || tu.Load() != 0 {
		t.Fatalf("direct %d smart %d tunnel %d", d.Load(), s.Load(), tu.Load())
	}
	found := false
	for _, e := range tt.Status(50).Events {
		found = found || strings.Contains(e.Msg, "site #1 (tunnel-only)") && strings.Contains(e.Msg, "tunnel off")
	}
	if !found {
		t.Fatalf("no site line: %+v", tt.Status(50).Events)
	}
}

// A failing tunnel does not send the host direct either.
func TestTunnelOnlySiteDoesNotFallBack(t *testing.T) {
	var d, tu atomic.Int32
	tt := newBrowserTunnel(t, tunnelOnlySites, echoDialer("d:", &d), failDialer(&tu))
	if _, rep := browserSocks(t, tt, "only.example.com", nil); rep != repHostUnreachable {
		t.Fatalf("reply %d", rep)
	}
	if d.Load() != 0 || tu.Load() == 0 {
		t.Fatalf("direct %d tunnel %d", d.Load(), tu.Load())
	}
}

func TestTunnelOnlyGroupsSortAndWin(t *testing.T) {
	got := cleanSites([]SiteGroup{
		{Via: "tunnel-only", Hosts: []string{"b.example.com", "Both.example.com", "c.example.com"}},
		{Via: "smart", Hosts: []string{"a.example.org", "b.example.com"}},
		{Via: "tunnel", Hosts: []string{"both.example.com", "c.example.com", "t.example.net"}},
		{Via: "future", Hosts: []string{"f.example.org"}},
	})
	want := []SiteGroup{
		{Via: "smart", Hosts: []string{"a.example.org"}},
		{Via: "tunnel", Hosts: []string{"t.example.net"}},
		{Via: "tunnel-only", Hosts: []string{"b.example.com", "both.example.com", "c.example.com"}},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %v want %v", got, want)
	}
	cfg := Config{Sites: tunnelOnlySites}
	if cfg.SiteCount() != 3 {
		t.Fatal(cfg.SiteCount())
	}
}

func TestTunnelOnlyHostIsInPAC(t *testing.T) {
	var calls atomic.Int32
	tt := newBrowserTunnel(t, tunnelOnlySites, echoDialer("d:", &calls), echoDialer("t:", &calls))
	_, body := httpGet(t, tt, "GET", "/proxy.pac", tt.BrowserAddr())
	if !strings.Contains(body, `"only.example.com":1`) {
		t.Fatalf("PAC lacks the host:\n%s", body)
	}
}
