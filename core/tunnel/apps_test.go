package tunnel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	links "github.com/mrgluek/passage-link/link"
)

var testApps = []AppGroup{
	{Label: "chat", Via: "tunnel-only", Targets: []string{"192.0.2.0/24:443,5222", "[2001:db8::/32]:443", "example.net:443"}},
	{Label: "calls", Via: "tunnel", Targets: []string{"198.51.100.0/24:3478", "calls.example.org:443"}},
}

func TestAppSetMatch(t *testing.T) {
	s := newAppSet(testApps)
	for addr, want := range map[string]string{
		"192.0.2.77:443":            "chat",
		"192.0.2.77:5222":           "chat",
		"[2001:db8::5]:443":         "chat",
		"::ffff:192.0.2.77:443":     "",
		"192.0.2.77:80":             "",
		"192.0.3.1:443":             "",
		"[2001:db9::5]:443":         "",
		"198.51.100.9:3478":         "calls",
		"198.51.100.9:443":          "",
		"x.example.net:443":         "chat",
		"example.net:443":           "chat",
		"EXAMPLE.net.:443":          "chat",
		"example.net:80":            "",
		"notexample.net:443":        "",
		"sub.calls.example.org:443": "calls",
		"example.org:443":           "",
		"192.0.2.77":                "",
	} {
		r := s.match(addr)
		got := ""
		if r != nil {
			got = r.label
		}
		if got != want {
			t.Errorf("%s: %q, want %q", addr, got, want)
		}
	}
	if newAppSet(nil).match("192.0.2.77:443") != nil || (*appSet)(nil).match("192.0.2.77:443") != nil {
		t.Fatal("empty set matched")
	}
}

func TestAppSetTunnelOnlyBeatsTunnel(t *testing.T) {
	s := newAppSet([]AppGroup{
		{Label: "a-race", Via: "tunnel", Targets: []string{"192.0.2.0/24:443"}},
		{Label: "b-only", Via: "tunnel-only", Targets: []string{"192.0.2.0/25:443"}},
	})
	if r := s.match("192.0.2.5:443"); r == nil || !r.only {
		t.Fatal("tunnel-only must win")
	}
	if r := s.match("192.0.2.200:443"); r == nil || r.only {
		t.Fatal("outside the narrow range the race group applies")
	}
}

func TestAppSetTunnelOnlyParentBeatsDirectFirstChild(t *testing.T) {
	s := newAppSet([]AppGroup{
		{Label: "a-race", Via: "tunnel", Targets: []string{"chat.example.org:443"}},
		{Label: "b-only", Via: "tunnel-only", Targets: []string{"example.org:443"}},
		{Label: "c-race", Via: "tunnel", Targets: []string{"other.example.com:443"}},
	})
	for addr, want := range map[string]string{
		"chat.example.org:443":    "b-only",
		"x.chat.example.org:443":  "b-only",
		"other.example.com:443":   "c-race",
		"x.other.example.com:443": "c-race",
		"chat.example.org:80":     "",
	} {
		got := ""
		if r := s.match(addr); r != nil {
			got = r.label
		}
		if got != want {
			t.Errorf("%s: %q, want %q", addr, got, want)
		}
	}
}

func TestCleanAppsLimitsAndMerge(t *testing.T) {
	var targets []string
	for i := 0; i < maxAppTargets+50; i++ {
		targets = append(targets, fmt.Sprintf("h%d.example.org:443", i))
	}
	got := cleanApps([]AppGroup{
		{Label: "x", Via: "future", Targets: []string{"192.0.2.0/24:443"}},
		{Label: "Bad Label", Via: "tunnel", Targets: []string{"192.0.2.0/24:443"}},
		{Label: "chat", Via: "tunnel", Targets: []string{"192.0.2.0/24:443", "junk", "192.0.2.0/24:443"}},
		{Label: "chat", Via: "tunnel-only", Targets: []string{"198.51.100.0/24:443"}},
		{Label: "big", Via: "tunnel", Targets: targets},
	})
	total := 0
	for _, g := range got {
		total += len(g.Targets)
	}
	if len(got) != 2 || got[1].Label != "chat" || got[1].Via != "tunnel-only" || len(got[1].Targets) != 2 || total > maxAppTargets+2 {
		t.Fatalf("%+v", got)
	}
}

func appTunnel(t *testing.T, mode string, direct, tun dialFunc) *Tunnel {
	t.Helper()
	tt := newTestTunnel(t, mode, direct, tun)
	tt.mu.Lock()
	tt.apps = newAppSet(testApps)
	tt.appGroups = map[string]*group{}
	tt.mu.Unlock()
	return tt
}

func TestAppGroupTunnelOnlyNeverDirect(t *testing.T) {
	var direct, tun atomic.Int32
	tt := appTunnel(t, ModeAuto, echoDialer("D:", &direct), echoDialer("T:", &tun))
	c, code := socksConnect(t, tt.Addr(), "u", "p", "192.0.2.77:443")
	if code != repSucceeded {
		t.Fatalf("code %d", code)
	}
	if got := roundTrip(t, c); got != "T:hi" || direct.Load() != 0 {
		t.Fatalf("got %q, direct dials %d", got, direct.Load())
	}
	c.Close()
	// A failing tunnel does not fall back to direct.
	var failed atomic.Int32
	tt = appTunnel(t, ModeAuto, echoDialer("D:", &direct), failDialer(&failed))
	c, code = socksConnect(t, tt.Addr(), "u", "p", "192.0.2.77:443")
	defer c.Close()
	if code != repHostUnreachable || direct.Load() != 0 || failed.Load() == 0 {
		t.Fatalf("code %d, direct %d, tunnel %d", code, direct.Load(), failed.Load())
	}
}

func TestAppGroupTunnelOnlyWithoutTunnelFails(t *testing.T) {
	var direct atomic.Int32
	tt := appTunnel(t, ModeAuto, echoDialer("D:", &direct), nil)
	c, code := socksConnect(t, tt.Addr(), "u", "p", "192.0.2.77:443")
	defer c.Close()
	if code != repHostUnreachable || direct.Load() != 0 {
		t.Fatalf("code %d, direct %d", code, direct.Load())
	}
}

func TestAppGroupTunnelRacesDirectFirst(t *testing.T) {
	var direct, tun atomic.Int32
	tt := appTunnel(t, ModeAuto, echoDialer("D:", &direct), echoDialer("T:", &tun))
	c, code := socksConnect(t, tt.Addr(), "u", "p", "198.51.100.9:3478")
	if code != repSucceeded {
		t.Fatalf("code %d", code)
	}
	if got := roundTrip(t, c); got != "D:hi" {
		t.Fatalf("direct first: %q", got)
	}
	c.Close()
	// Direct fails: the tunnel carries it, which the "other" group would not do by hedging.
	var failed atomic.Int32
	tt = appTunnel(t, ModeAuto, failDialer(&failed), echoDialer("T:", &tun))
	c, code = socksConnect(t, tt.Addr(), "u", "p", "198.51.100.9:3478")
	if code != repSucceeded {
		t.Fatalf("code %d", code)
	}
	if got := roundTrip(t, c); got != "T:hi" {
		t.Fatalf("tunnel after direct: %q", got)
	}
	c.Close()
}

func TestAppGroupHedgesToTunnelWhenDirectHangs(t *testing.T) {
	var tun atomic.Int32
	hang := func(ctx context.Context, network, addr string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	tt := appTunnel(t, ModeAuto, hang, echoDialer("T:", &tun))
	c, code := socksConnect(t, tt.Addr(), "u", "p", "198.51.100.9:3478")
	if code != repSucceeded {
		t.Fatalf("code %d", code)
	}
	defer c.Close()
	if got := roundTrip(t, c); got != "T:hi" {
		t.Fatalf("hedge: %q", got)
	}
}

func TestOutsideAndWrongPortStayOther(t *testing.T) {
	var direct, tun atomic.Int32
	tt := appTunnel(t, ModeAuto, echoDialer("D:", &direct), echoDialer("T:", &tun))
	for _, addr := range []string{"203.0.113.5:443", "192.0.2.77:80", "198.51.100.9:443"} {
		c, code := socksConnect(t, tt.Addr(), "u", "p", addr)
		if code != repSucceeded {
			t.Fatalf("%s: %d", addr, code)
		}
		if got := roundTrip(t, c); got != "D:hi" {
			t.Fatalf("%s: %q", addr, got)
		}
		c.Close()
	}
	tt.mu.Lock()
	n := len(tt.appGroups)
	tt.mu.Unlock()
	if n != 0 || tun.Load() != 0 {
		t.Fatalf("app groups %d, tunnel dials %d", n, tun.Load())
	}
	if _, ok := tt.Status(10).Groups["other"]; !ok {
		t.Fatal("the other group is not reported")
	}
}

func TestAppGroupsWithoutSubscriptionFieldChangeNothing(t *testing.T) {
	if got := (Config{}).AppGroups(); got != nil {
		t.Fatalf("%v", got)
	}
	var direct, tun atomic.Int32
	tt := newTestTunnel(t, ModeAuto, echoDialer("D:", &direct), echoDialer("T:", &tun))
	c, code := socksConnect(t, tt.Addr(), "u", "p", "192.0.2.77:443")
	if code != repSucceeded {
		t.Fatal(code)
	}
	defer c.Close()
	if got := roundTrip(t, c); got != "D:hi" {
		t.Fatalf("%q", got)
	}
}

func TestAppGroupOffModeIgnoresGroups(t *testing.T) {
	var direct, tun atomic.Int32
	tt := appTunnel(t, ModeOff, echoDialer("D:", &direct), echoDialer("T:", &tun))
	c, code := socksConnect(t, tt.Addr(), "u", "p", "192.0.2.77:443")
	if code != repSucceeded {
		t.Fatal(code)
	}
	defer c.Close()
	if got := roundTrip(t, c); got != "D:hi" || tun.Load() != 0 {
		t.Fatalf("%q, tunnel dials %d", got, tun.Load())
	}
}

func TestAppGroupStatusShowsLabelAndCountsNotAddresses(t *testing.T) {
	var direct, tun atomic.Int32
	tt := appTunnel(t, ModeAuto, echoDialer("D:", &direct), echoDialer("T:", &tun))
	for i := 0; i < 2; i++ {
		c, code := socksConnect(t, tt.Addr(), "u", "p", "192.0.2.77:443")
		if code != repSucceeded {
			t.Fatal(code)
		}
		roundTrip(t, c)
		c.Close()
	}
	s := tt.Status(50)
	g, ok := s.Groups["app:chat"]
	if !ok || g.Kind != "app" || g.Conns != 2 || g.Route != "tunnel" || len(g.Targets) != 0 {
		t.Fatalf("%+v %v", g, ok)
	}
	if g.App != "" {
		t.Fatalf("relay app name set: %q", g.App)
	}
	raw, _ := json.Marshal(s)
	for _, secret := range []string{"192.0.2.", "example.net", "2001:db8"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("status contains %q: %s", secret, raw)
		}
	}
}

func TestAppGroupFailureEventHasNoAddress(t *testing.T) {
	var failed atomic.Int32
	tt := appTunnel(t, ModeAuto, failDialer(&failed), failDialer(&failed))
	c, _ := socksConnect(t, tt.Addr(), "u", "p", "192.0.2.77:443")
	c.Close()
	for _, e := range tt.log.last(100) {
		if strings.Contains(e.Msg, "192.0.2.") {
			t.Fatalf("address in event: %s", e.Msg)
		}
	}
}

func TestSubscriptionAppsFromTheTrustedAuthorOnly(t *testing.T) {
	sub, _, bundle := subFixture(t)
	bundle.Apps = []links.AppGroup{{Label: "chat", Via: "tunnel", Targets: []string{"192.0.2.0/24:443"}}, {Label: "x", Via: "future", Targets: []string{"junk"}}}
	cfg, err := ApplySubFile(Config{Subscriptions: []Subscription{sub}}, sub, bundle)
	if err != nil || len(cfg.AppGroups()) != 0 {
		t.Fatal("an untrusted subscription set app groups", err)
	}
	trustSubscription(t, sub)
	cfg, err = ApplySubFile(Config{Subscriptions: []Subscription{sub}}, sub, bundle)
	if err != nil || fmt.Sprint(cfg.AppGroups()) != "[{chat tunnel [192.0.2.0/24:443]}]" {
		t.Fatalf("%v %v", cfg.AppGroups(), err)
	}
	bundle.Revision++
	bundle.Apps = nil
	cfg, err = ApplySubFile(cfg, cfg.Subscriptions[0], bundle)
	if err != nil || len(cfg.AppGroups()) != 0 {
		t.Fatalf("app groups kept: %v %v", cfg.AppGroups(), err)
	}
}

func TestSchemaBumpAppliesAppsToTheSameRevision(t *testing.T) {
	sub, _, bundle := subFixture(t)
	trustSubscription(t, sub)
	cfg := appliedByOlderRelease(t, sub, bundle)
	cfg.Subscriptions[0].Schema = 3
	bundle.Apps = []links.AppGroup{{Label: "chat", Via: "tunnel-only", Targets: []string{"192.0.2.0/24:443"}}}
	next, err := ApplySubFile(cfg, cfg.Subscriptions[0], bundle)
	if err != nil || len(next.AppGroups()) != 1 || next.Subscriptions[0].Schema != subscriptionSchema {
		t.Fatalf("%v %v", next.AppGroups(), err)
	}
	if sameApplied(cfg, next, 0) {
		t.Fatal("new app groups would not restart the router")
	}
}

func TestAppGroupDialErrorKeepsResolvedAddressOutOfLog(t *testing.T) {
	var tun atomic.Int32
	refused := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.ParseIP("198.51.100.77"), Port: 443},
			Err: &os.SyscallError{Syscall: "connect", Err: syscall.ECONNREFUSED}}
	}
	tt := appTunnel(t, ModeAuto, refused, echoDialer("T:", &tun))
	c, code := socksConnect(t, tt.Addr(), "u", "p", "calls.example.org:443")
	if code != repSucceeded {
		t.Fatalf("code %d", code)
	}
	c.Close()
	seen := false
	for _, e := range tt.Status(100).Events {
		if strings.Contains(e.Msg, "198.51.100.77") {
			t.Fatalf("resolved address in the log: %q", e.Msg)
		}
		seen = seen || strings.Contains(e.Msg, "failed")
	}
	if !seen {
		t.Fatal("no failure logged")
	}
	for _, g := range []*group{{kind: kindApp}, {kind: kindOther}} {
		err := &net.OpError{Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.ParseIP("2001:db8::1"), Port: 443}, Err: errors.New("i/o timeout 2001:db8::1")}
		if got := logErr(g, "x.example.org:443", fmt.Errorf("wrapped: %w", err)); strings.Contains(got, "2001") || strings.Contains(got, ":443") {
			t.Fatalf("%q", got)
		}
	}
}

func TestAppGroupStatusShowsTunnelWhileItCarriesTheConnection(t *testing.T) {
	var tun atomic.Int32
	hang := func(ctx context.Context, network, addr string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	tt := appTunnel(t, ModeAuto, hang, echoDialer("T:", &tun))
	c, code := socksConnect(t, tt.Addr(), "u", "p", "198.51.100.9:3478")
	if code != repSucceeded {
		t.Fatalf("code %d", code)
	}
	defer c.Close()
	roundTrip(t, c)
	if got := tt.Status(10).Groups["app:calls"]; got.Route != "tunnel" {
		t.Fatalf("route %q while the tunnel carries the connection", got.Route)
	}
}
