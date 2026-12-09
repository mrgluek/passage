package tunnel

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// newMainPortTunnel has a site list and no browser listener: the main port
// alone applies it.
func newMainPortTunnel(t *testing.T, mode string, groups []SiteGroup, direct, tun dialFunc) *Tunnel {
	t.Helper()
	tt := newTestTunnel(t, mode, direct, tun)
	tt.siteDNS = fakeSiteDNS(nil, nil)
	tt.cfg.Sites = groups
	tt.startBrowser()
	if tt.browserLn != nil {
		t.Fatal("a listener started")
	}
	return tt
}

func mainPort(t *testing.T, tt *Tunnel, target string) (string, byte) {
	t.Helper()
	c, rep := socksConnect(t, tt.Addr(), "u", "p", target)
	defer c.Close()
	if rep != 0 {
		return "", rep
	}
	return roundTrip(t, c), rep
}

func mainRelayCount(tt *Tunnel) int {
	tt.mu.Lock()
	defer tt.mu.Unlock()
	return len(tt.relays)
}

func TestMainPortListedNameGoesToTheSitePath(t *testing.T) {
	var d, tu atomic.Int32
	tt := newMainPortTunnel(t, ModeAuto, testSites, echoDialer("d:", &d), echoDialer("t:", &tu))
	for _, target := range []string{"example.org:443", "a.b.example.org:80", "EXAMPLE.org.:443"} {
		if got, rep := mainPort(t, tt, target); rep != 0 || got != "d:hi" {
			t.Fatalf("%s: reply %d %q", target, rep, got)
		}
	}
	if mainRelayCount(tt) != 0 || tt.siteTotal.Load() != 3 || tt.stats[RouteDirect].Conns != 0 {
		t.Fatalf("relays %d, site total %d, group conns %d", mainRelayCount(tt), tt.siteTotal.Load(), tt.stats[RouteDirect].Conns)
	}
	if st := tt.Status(0).Browser; st == nil || st.Total != 3 || st.Addr != "" || st.PAC != "" || st.Hosts != 2 || st.LastOK.IsZero() {
		t.Fatalf("status %+v", st)
	}
	// The kind is the site's: a smart site never reaches the tunnel.
	if tu.Load() != 0 {
		t.Fatal("a smart site used the tunnel")
	}
}

func TestMainPortOtherDestinationsKeepTheirGroups(t *testing.T) {
	var d, tu atomic.Int32
	tt := newMainPortTunnel(t, ModeAuto, testSites, echoDialer("d:", &d), echoDialer("t:", &tu))
	for _, target := range []string{"example.org:993", "other.example.com:443", "198.51.100.7:443"} {
		if _, rep := mainPort(t, tt, target); rep != 0 {
			t.Fatalf("%s: reply %d", target, rep)
		}
	}
	if tt.siteTotal.Load() != 0 {
		t.Fatalf("%d connections took the site path", tt.siteTotal.Load())
	}
	tt.mu.Lock()
	defer tt.mu.Unlock()
	for _, h := range []string{"example.org", "other.example.com"} {
		if tt.relays[h] == nil {
			t.Errorf("no relay group for %s", h)
		}
	}
	if len(tt.relays) != 2 {
		t.Fatalf("relays %d", len(tt.relays))
	}
}

func TestMainPortAppGroupsComeBeforeTheList(t *testing.T) {
	var d, tu atomic.Int32
	tt := newMainPortTunnel(t, ModeAuto, testSites, echoDialer("d:", &d), echoDialer("t:", &tu))
	tt.mu.Lock()
	tt.apps = newAppSet([]AppGroup{{Label: "x", Via: "tunnel", Targets: []string{"example.org:443"}}})
	tt.appGroups = map[string]*group{}
	tt.mu.Unlock()
	if _, rep := mainPort(t, tt, "example.org:443"); rep != 0 {
		t.Fatal(rep)
	}
	if tt.siteTotal.Load() != 0 || mainRelayCount(tt) != 0 {
		t.Fatal("an app group's host took the site path")
	}
	tt.mu.Lock()
	defer tt.mu.Unlock()
	if tt.appGroups["x"] == nil {
		t.Fatal("no app group")
	}
}

func TestMainPortSiteModes(t *testing.T) {
	for _, c := range []struct {
		mode, target, want string
	}{
		{ModeOff, "example.net:443", "d:hi"},    // no tunnel: direct
		{ModeAlways, "example.net:443", "t:hi"}, // a tunnel site: the tunnel only
		{ModeAlways, "example.org:443", "d:hi"}, // a smart site never takes the tunnel
		{ModeAuto, "example.net:443", "d:hi"},   // direct first
	} {
		var d, tu atomic.Int32
		tt := newMainPortTunnel(t, c.mode, testSites, echoDialer("d:", &d), echoDialer("t:", &tu))
		if got, rep := mainPort(t, tt, c.target); rep != 0 || got != c.want {
			t.Errorf("%s %s: reply %d %q, want %q", c.mode, c.target, rep, got, c.want)
		}
		if mainRelayCount(tt) != 0 {
			t.Errorf("%s %s: a relay group was made", c.mode, c.target)
		}
	}
}

// A tunnel site on the main port resolves over DoT only, as on the browser
// port; a smart site may use the system resolver.
func TestMainPortTunnelSiteResolvesOverDoTOnly(t *testing.T) {
	var mu sync.Mutex
	var direct []string
	tt := newMainPortTunnel(t, ModeAuto, testSites, addrDialer(&mu, &direct), echoDialer("t:", new(atomic.Int32)))
	sys := &countedLookup{fn: func(context.Context, string) ([]string, error) { return []string{"198.51.100.1"}, nil }}
	tt.siteDNS = fakeSiteDNS(dotDown, sys.lookup)
	useFakeSiteTimer(tt) // the tunnel's head start never ends
	c, rep := socksConnect(t, tt.Addr(), "u", "p", "example.net:443")
	c.Close()
	mu.Lock()
	defer mu.Unlock()
	if rep != 0 && rep != repHostUnreachable {
		t.Fatalf("reply %d", rep)
	}
	if sys.calls.Load() != 0 {
		t.Fatalf("a tunnel site used the system resolver %d times", sys.calls.Load())
	}
	for _, a := range direct {
		if strings.HasPrefix(a, "198.51.100.1") {
			t.Fatalf("dialed a system-resolved address %v", direct)
		}
	}
}

func TestMainPortSmartSiteMayUseTheSystemResolver(t *testing.T) {
	var mu sync.Mutex
	var direct []string
	tt := newMainPortTunnel(t, ModeAuto, testSites, addrDialer(&mu, &direct), echoDialer("t:", new(atomic.Int32)))
	sys := &countedLookup{fn: func(context.Context, string) ([]string, error) { return []string{"198.51.100.1"}, nil }}
	tt.siteDNS = fakeSiteDNS(dotDown, sys.lookup)
	c, rep := socksConnect(t, tt.Addr(), "u", "p", "example.org:443")
	c.Close()
	mu.Lock()
	defer mu.Unlock()
	if rep != 0 || len(direct) != 1 || direct[0] != "198.51.100.1:443" || sys.calls.Load() != 1 {
		t.Fatalf("reply %d, dialed %v, system lookups %d", rep, direct, sys.calls.Load())
	}
}

// An exit that refuses the destination is not a failure of the tunnel route.
func TestMainPortRefusalByTheExitIsNotARouteFailure(t *testing.T) {
	var d, tu atomic.Int32
	tt := newMainPortTunnel(t, ModeAuto, tunnelOnlySites, echoDialer("d:", &d), refuseDialer(&tu))
	tt.sites.match("example.net").useTunnelOnly(time.Now())
	if got, rep := mainPort(t, tt, "example.net:443"); rep != 0 || got != "d:hi" {
		t.Fatalf("reply %d %q", rep, got)
	}
	e := tt.sites.match("example.net")
	if e.badUntil(RouteTunnel).After(time.Now()) || tt.stats[RouteTunnel].Fails != 0 || mainRelayCount(tt) != 0 {
		t.Fatal("the refusal counted against the route")
	}
}

func TestSiteChildInheritsTheFreshRouteOfItsKin(t *testing.T) {
	tt := newMainPortTunnel(t, ModeAuto, testSites, failDialer(new(atomic.Int32)), failDialer(new(atomic.Int32)))
	parent := tt.sites.match("example.net")
	now := time.Now()
	first := parent.forHost("rr1.example.net", now)
	if _, ok := first.winner(now); ok {
		t.Fatal("a child inherited nothing yet")
	}
	first.remember(RouteSmart, "", now, "frag")
	second := parent.forHost("rr2.example.net", now.Add(time.Minute))
	win, ok := second.winner(now.Add(time.Minute))
	if !ok || win.route != RouteSmart || win.strategy != "frag" {
		t.Fatalf("no inheritance: %+v %v", win, ok)
	}
	// Stale (over siteWinFor) is not inherited; the parent's own route counts too.
	late := now.Add(siteWinFor + time.Second)
	if _, ok := parent.forHost("rr3.example.net", late).winner(late); ok {
		t.Fatal("a stale route was inherited")
	}
	parent.remember(RouteDirect, "", late)
	if win, ok := parent.forHost("rr4.example.net", late).winner(late); !ok || win.route != RouteDirect {
		t.Fatalf("parent route not inherited: %+v", win)
	}
	// What failed for one child stays with it.
	second.markBad(RouteSmart, late.Add(time.Minute))
	if parent.forHost("rr5.example.net", late).badUntil(RouteSmart).After(late) {
		t.Fatal("a failure was inherited")
	}
	tt.sites.resetMemory()
	if _, ok := parent.forHost("rr6.example.net", late).winner(late); ok {
		t.Fatal("memory survived a network change")
	}
}

// 60 listed names and 10 mail names through one router: the relay groups grow
// from the mail names only, and site names cause no probe.
func TestMainPortSiteNamesNeverMakeGroupsOrProbes(t *testing.T) {
	var d, tu atomic.Int32
	tt := newMainPortTunnel(t, ModeAuto, testSites, echoDialer("d:", &d), echoDialer("t:", &tu))
	var mu sync.Mutex
	var probed []string
	tt.probeTLS = func(_ context.Context, _, host string) error {
		mu.Lock()
		probed = append(probed, host)
		mu.Unlock()
		return errors.New("no probes in tests")
	}
	var wg sync.WaitGroup
	slots := make(chan struct{}, 16) // the router takes 32 handshakes at a time
	for i := range 60 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			if _, rep := mainPort(t, tt, fmt.Sprintf("rr%d---sn-x.googlevideo.example.org:443", i)); rep != 0 {
				t.Errorf("site %d: reply %d", i, rep)
			}
		}()
	}
	for i := range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			if _, rep := mainPort(t, tt, fmt.Sprintf("mail%d.example.com:993", i)); rep != 0 {
				t.Errorf("mail %d: reply %d", i, rep)
			}
		}()
	}
	wg.Wait()
	tt.mu.Lock()
	for h := range tt.relays {
		if !strings.HasPrefix(h, "mail") {
			t.Errorf("relay group %q", h)
		}
	}
	n := len(tt.relays)
	tt.mu.Unlock()
	if n != 10 || tt.siteTotal.Load() != 60 {
		t.Fatalf("relay groups %d, site connections %d", n, tt.siteTotal.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	for _, h := range probed {
		if strings.Contains(h, "googlevideo") {
			t.Fatalf("a probe for a site name: %s", h)
		}
	}
	if st := tt.Status(0).Browser; st == nil || st.Total != 60 {
		t.Fatalf("status %+v", st)
	}
}

func TestSiteSummaryRunsWithoutTheListener(t *testing.T) {
	old := siteSummaryEvery
	siteSummaryEvery = 20 * time.Millisecond
	t.Cleanup(func() { siteSummaryEvery = old })
	var d, tu atomic.Int32
	tt := newMainPortTunnel(t, ModeAuto, testSites, echoDialer("d:", &d), echoDialer("t:", &tu))
	if _, rep := mainPort(t, tt, "example.org:443"); rep != 0 {
		t.Fatal(rep)
	}
	// Only the summary loop can write the line: flushSiteSummary is not called here.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for _, e := range tt.log.last(50) {
			if strings.Contains(e.Msg, "example") {
				t.Fatalf("a log line names a site: %s", e.Msg)
			}
			if strings.Contains(e.Msg, "site list, last") {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("no site summary line")
}

// The summary also runs for a browser listener with an empty site list: it
// counts the connections the listener refuses.
func TestSiteSummaryRunsForAnEmptyListWithListener(t *testing.T) {
	old := siteSummaryEvery
	siteSummaryEvery = 20 * time.Millisecond
	t.Cleanup(func() { siteSummaryEvery = old })
	var d, tu atomic.Int32
	tt := newBrowserTunnel(t, nil, echoDialer("d:", &d), echoDialer("t:", &tu))
	tt.siteSocksError(repNotAllowed, "not allowed")
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for _, e := range tt.log.last(50) {
			if strings.Contains(e.Msg, "site list, last") {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("no site summary line")
}
