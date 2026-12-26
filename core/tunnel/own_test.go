package tunnel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestNormalizeOwnSite(t *testing.T) {
	for in, want := range map[string]string{
		"example.org":                               "example.org",
		"  Example.ORG.  ":                          "example.org",
		"https://www.example.org/path?q=1#x":        "example.org",
		"HTTP://user:pw@video.example.org:8443/a b": "",
		"http://user:pw@video.example.org:8443/a":   "video.example.org",
		"//cdn.example.org/x":                       "cdn.example.org",
		"example.org:443":                           "example.org",
		"*.example.org":                             "example.org",
		".example.org":                              "example.org",
		"пример.рф":                                 "xn--e1afmkfd.xn--p1ai",
		"ПРИМЕР.РФ":                                 "xn--e1afmkfd.xn--p1ai",
		"https://пример.рф/страница":                "xn--e1afmkfd.xn--p1ai",
		"ｅxample。org":                               "example.org",
		"xn--e1afmkfd.xn--p1ai":                     "xn--e1afmkfd.xn--p1ai",
		"www.co.uk":                                 "www.co.uk",
		"a.b.example.co.uk":                         "a.b.example.co.uk",
	} {
		got, err := NormalizeOwnSite(in)
		if want == "" {
			if err == nil {
				t.Errorf("%q: accepted as %q", in, got)
			}
			continue
		}
		if err != nil || got != want {
			t.Errorf("%q: %q %v, want %q", in, got, err, want)
		}
	}
	for in, code := range map[string]string{
		"":                               OwnSiteEmpty,
		"   ":                            OwnSiteEmpty,
		"exa mple.org":                   OwnSiteSpaces,
		"example.org\nx.org":             OwnSiteSpaces,
		"192.0.2.1":                      OwnSiteIP,
		"http://192.0.2.1/x":             OwnSiteIP,
		"192.0.2.1:443":                  OwnSiteIP,
		"::1":                            OwnSiteIP,
		"[2001:db8::1]:443":              OwnSiteIP,
		"127.1":                          OwnSiteIP,
		"１９２．０．２．１":                      OwnSiteIP,
		"com":                            OwnSiteZone,
		".com":                           OwnSiteZone,
		"*.com":                          OwnSiteZone,
		"рф":                             OwnSiteZone,
		"co.uk":                          OwnSiteZone,
		"https://co.uk/":                 OwnSiteZone,
		"github.io":                      OwnSiteZone,
		"localhost":                      OwnSiteLocal,
		"router.local":                   OwnSiteLocal,
		"abcdef.onion":                   OwnSiteLocal,
		"ftp://example.org":              OwnSiteInvalid,
		"user@example.org":               OwnSiteInvalid,
		"mailto:a@b.org":                 OwnSiteInvalid,
		"exa_mple.org":                   OwnSiteInvalid,
		"-a.example.org":                 OwnSiteInvalid,
		"example..org":                   OwnSiteInvalid,
		"example.org:notport":            OwnSiteInvalid,
		"example.org:99999":              OwnSiteInvalid,
		"https://":                       OwnSiteInvalid,
		"xn--zz.example.org":             OwnSiteInvalid,
		strings.Repeat("a", 64) + ".org": OwnSiteInvalid,
		strings.Repeat("a.", 2000):       OwnSiteInvalid,
	} {
		got, err := NormalizeOwnSite(in)
		var oe *OwnSiteError
		if !errors.As(err, &oe) || oe.Code != code {
			t.Errorf("%.40q: %q %v, want %s", in, got, err, code)
		}
	}
}

func ownCode(err error) string {
	var oe *OwnSiteError
	if errors.As(err, &oe) {
		return oe.Code
	}
	return ""
}

func TestAddAndRemoveOwnSite(t *testing.T) {
	list, host, err := AddOwnSite(nil, "https://www.example.org/")
	if err != nil || host != "example.org" || len(list) != 1 {
		t.Fatal(list, host, err)
	}
	if _, _, err := AddOwnSite(list, "EXAMPLE.org"); ownCode(err) != OwnSiteDuplicate {
		t.Fatal(err)
	}
	_, _, err = AddOwnSite(list, "a.example.org")
	var oe *OwnSiteError
	if !errors.As(err, &oe) || oe.Code != OwnSiteCovered || oe.Host != "example.org" {
		t.Fatal(err)
	}
	for i := len(list); i < MaxOwnSites; i++ {
		if list, _, err = AddOwnSite(list, fmt.Sprintf("s%d.example.net", i)); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := AddOwnSite(list, "one-more.example.net"); ownCode(err) != OwnSiteLimit {
		t.Fatal(err)
	}
	list = RemoveOwnSite(list, "example.org")
	if len(list) != MaxOwnSites-1 || list[0] != "s1.example.net" {
		t.Fatal(len(list), list[0])
	}
	stored := append([]string{"Example.org.", "example.org", "192.0.2.1", "com", "bad host"}, list...)
	stored = append(stored, "x.example.com", "y.example.com")
	if got := CleanOwnSites(stored); len(got) != MaxOwnSites || got[0] != "example.org" {
		t.Fatal(len(got), got[:2])
	}
	n, err := Config{OwnSites: stored}.Normalize()
	if err != nil || len(n.OwnSites) != MaxOwnSites {
		t.Fatal(len(n.OwnSites), err)
	}
}

// The list and a subscription are separate: an update replaces the
// subscription's sites and keeps the user's, and the list wins where both
// have a host.
func TestOwnSitesBesideTheSubscription(t *testing.T) {
	cfg := Config{
		OwnSites:      []string{"mine.example.com", "example.net", "deep.only.example.com", "example.edu", "a.example.org"},
		Subscriptions: []Subscription{{ID: "s", Sites: tunnelOnlySites}},
	}
	var got []string
	for _, r := range cfg.OwnSiteRows() {
		got = append(got, fmt.Sprintf("%d %s %t", r.Num, r.Host, r.Listed))
	}
	if want := "1 mine.example.com false,2 example.net true,3 deep.only.example.com true,4 example.edu false,5 a.example.org true"; strings.Join(got, ",") != want {
		t.Fatal(got)
	}
	if name := OwnSiteName("xn--e1afmkfd.xn--p1ai"); name != "пример.рф" {
		t.Fatal(name)
	}
	if n := cfg.SiteCount(); n != 3+2 {
		t.Fatal(n)
	}
	groups := cfg.NumberedSites()
	last := groups[len(groups)-1]
	if last.Via != SiteViaOwn || fmt.Sprint(last.Sites) != "[{1 mine.example.com} {4 example.edu}]" {
		t.Fatal(groups)
	}
	// The subscription changes: the user's list stays as it is.
	cfg.Subscriptions[0].Sites = []SiteGroup{{Via: "tunnel", Hosts: []string{"example.edu"}}}
	rows := cfg.OwnSiteRows()
	if len(rows) != 5 || !rows[3].Listed || rows[1].Listed {
		t.Fatal(rows)
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var back Config
	if err := json.Unmarshal(b, &back); err != nil || len(back.OwnSites) != 5 {
		t.Fatal(back.OwnSites, err)
	}
}

func ownTunnel(t *testing.T, own []string, direct, tun dialFunc) *Tunnel {
	t.Helper()
	tt := newTestTunnel(t, ModeAuto, direct, tun)
	tt.siteDNS = fakeSiteDNS(nil, nil)
	tt.cfg.Sites = tunnelOnlySites
	tt.cfg.OwnSites = own
	tt.cfg.BrowserListen = "127.0.0.1:0"
	tt.startBrowser()
	if tt.browserLn == nil {
		t.Fatal("browser listener did not start")
	}
	return tt
}

func TestOwnSiteGoesDirectOrSmartNeverThroughARoute(t *testing.T) {
	var d, s, tu atomic.Int32
	tt := ownTunnel(t, []string{"example.edu", "a.only.example.com", "example.net"}, echoDialer("d:", &d), echoDialer("t:", &tu))
	tt.ways[RouteSmart] = way{echoDialer("s:", &s), time.Second}
	if err := tt.SetMode(ModeAlways); err != nil {
		t.Fatal(err)
	}
	c, rep := browserSocks(t, tt, "x.example.edu", nil)
	if rep != 0 || roundTrip(t, c) != "d:hi" {
		t.Fatalf("own site: reply %d", rep)
	}
	if tu.Load() != 0 {
		t.Fatalf("the route was dialed %d times", tu.Load())
	}
	// What the subscription lists stays as it says.
	for _, h := range []string{"a.only.example.com", "example.net"} {
		c, rep := browserSocks(t, tt, h, nil)
		if rep != 0 || roundTrip(t, c) != "t:hi" {
			t.Fatalf("%s: reply %d", h, rep)
		}
	}
	// The PAC lists own sites as smart ones, with DIRECT as the fallback.
	if pac := string(tt.pac); !strings.Contains(pac, `"example.edu":1`) || strings.Contains(pac, `"a.only.example.com"`) {
		t.Fatal(pac)
	}
}

// Nothing that fails sends an own site to a route: not a failed dial, not a
// name that does not resolve, not a silent site.
func TestOwnSiteFailureStaysOffTheRoutes(t *testing.T) {
	var d, tu atomic.Int32
	tt := ownTunnel(t, []string{"example.edu"}, failDialer(&d), echoDialer("t:", &tu))
	tt.strategies = []strategy{{"tlsfrag:1", failDialer(&d)}}
	if _, rep := browserSocks(t, tt, "example.edu", nil); rep != repHostUnreachable {
		t.Fatalf("reply %d", rep)
	}
	tt.siteDNS = fakeSiteDNS(dotDown, func(context.Context, string) ([]string, error) {
		return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
	})
	if _, rep := browserSocks(t, tt, "gone.example.edu", nil); rep != repHostUnreachable {
		t.Fatalf("unresolved: reply %d", rep)
	}
	if tu.Load() != 0 {
		t.Fatalf("the route was dialed %d times", tu.Load())
	}
	entry := tt.sites.match("example.edu")
	if ways := tt.siteNextWays(entry, siteWay{route: RouteDirect}); len(ways) != 1 || ways[0].route != RouteSmart {
		t.Fatal(ways)
	}
}

// Logs, status and statistics name an own site by number only, and the
// status says how its last connection went.
func TestOwnSiteIsNamedByNumberOnly(t *testing.T) {
	stallWait(t, 50*time.Millisecond)
	var d atomic.Int32
	const secret, broken = "secret-shop.example", "broken-shop.example"
	tt := ownTunnel(t, []string{secret, broken, "example.net"}, echoDialer("d:", &d), echoDialer("t:", &d))
	want := func(num int, last string) {
		t.Helper()
		waitFor(t, func() bool {
			s := tt.Status(0).OwnSites
			return len(s) == 3 && s[num-1].Num == num && s[num-1].Last == last
		})
	}
	if s := tt.Status(0).OwnSites; len(s) != 3 || s[0].Last != "" || !s[2].Listed {
		t.Fatal(s)
	}
	c, rep := browserSocks(t, tt, "www."+secret, nil)
	if rep != 0 || roundTrip(t, c) != "d:hi" {
		t.Fatalf("reply %d", rep)
	}
	want(1, "direct")
	tt.ways[RouteDirect] = way{failDialer(&d), time.Second}
	if _, rep := browserSocks(t, tt, broken, nil); rep != repHostUnreachable {
		t.Fatalf("reply %d", rep)
	}
	want(2, "failed")
	// Answered, then stopped.
	tt.strategies = []strategy{{"tlsfrag:1", answerN(20 << 10)}}
	c, rep = browserSocks(t, tt, secret, nil)
	if rep != 0 {
		t.Fatal(rep)
	}
	c.Write([]byte("GET / first"))
	if _, err := io.ReadFull(c, make([]byte, 20<<10)); err != nil {
		t.Fatal(err)
	}
	want(1, "smart")
	c.Write(make([]byte, 200))
	want(1, "stalled")

	tt.flushSiteSummary(true)
	st := tt.Status(500)
	b, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"secret-shop", "broken-shop"} {
		if strings.Contains(string(b), name) {
			t.Fatalf("the status names %s: %s", name, b)
		}
	}
	text := string(b)
	for _, line := range []string{"own site #1 (smart)", "own site #2 (smart)", `"via":"own"`} {
		if !strings.Contains(text, line) {
			t.Fatalf("no %q in %s", line, text)
		}
	}
	tt.sites.resetMemory()
	if s := tt.Status(0).OwnSites; s[0].Last != "" {
		t.Fatal("kept across a network change: ", s)
	}
}

func TestOwnSiteDiagnosisRows(t *testing.T) {
	var d atomic.Int32
	tt := ownTunnel(t, []string{"example.edu"}, echoDialer("d:", &d), echoDialer("t:", &d))
	rows := tt.diagSitesLocked()
	last := rows[len(rows)-1]
	if len(rows) != 4 || !last.own || last.label() != "own site #1 (smart)" {
		t.Fatal(len(rows), last.label())
	}
	order := diagSiteOrder(rows)
	if len(order) != 4 || order[0].own {
		t.Fatal(order[0].label())
	}
}

// The subscription's own DNS servers are not asked about the user's sites.
func TestOwnSiteNamesSkipThePublishersDNS(t *testing.T) {
	var own, public atomic.Int32
	d := newSiteDNS(Config{OwnSites: []string{"example.edu", "example.net"}, Sites: testSites}, time.Now)
	d.ownDot = func(context.Context, string) ([]string, error) { own.Add(1); return []string{"192.0.2.1"}, nil }
	d.ownDoH = nil
	d.dot = func(context.Context, string) ([]string, error) { public.Add(1); return []string{"192.0.2.2"}, nil }
	d.doh = nil
	for host, want := range map[string]string{
		"example.edu":     "192.0.2.2",
		"www.example.edu": "192.0.2.2",
		"example.org":     "192.0.2.1", // listed by the subscription
		"example.net":     "192.0.2.1", // in both: the subscription's
	} {
		a, err := d.lookup(context.Background(), host, false)
		if err != nil || len(a) != 1 || a[0] != want {
			t.Fatal(host, a, err)
		}
	}
	if own.Load() != 2 || public.Load() != 2 {
		t.Fatal(own.Load(), public.Load())
	}
}

// With the list full and a large subscription, a match stays one map lookup
// per label and the status reads at most MaxOwnSites entries.
func TestOwnSitesAtTheLimit(t *testing.T) {
	var own []string
	for i := range 10 * MaxOwnSites {
		own = append(own, fmt.Sprintf("own%d.example.edu", i))
	}
	var d atomic.Int32
	tt := ownTunnel(t, own, echoDialer("d:", &d), echoDialer("t:", &d))
	if n := len(tt.Status(0).OwnSites); n != MaxOwnSites {
		t.Fatal(n)
	}
	if n := len(tt.sites.hosts); n != MaxOwnSites+3 {
		t.Fatal(n)
	}
}
