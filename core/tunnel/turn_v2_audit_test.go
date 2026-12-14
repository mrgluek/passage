package tunnel

import (
	"bytes"
	"context"
	"net/netip"
	"testing"
	"time"

	links "github.com/mrgluek/passage-link/link"
)

// Sessions come and go (30 s idle, rotation); the relay keeps 10 allocations
// per address for 10 minutes unless they are given back.
func TestTURNV2AllocationsAreBoundedAndGivenBackAcrossSessions(t *testing.T) {
	env := v2Fixture(t, v2Opts{provs: []v2Prov{{paths: 4}}})
	v := env.client.turnV2
	for i := 0; i < 6; i++ {
		conn := env.dial(t)
		waitUntil(t, 10*time.Second, func() bool { return v.mux.Load().count(v.entries[0]) == 4 })
		conn.SetDeadline(time.Now().Add(20 * time.Second))
		if err := wssRoundTrip(conn, bytes.Repeat([]byte("s"), 3000)); err != nil {
			t.Fatal(err)
		}
		v.mux.Load().arq.close() // the session ends, as when it sits idle
		waitUntil(t, 10*time.Second, func() bool { return v.entries[0].allocs.Load() == 0 })
	}
	srv := env.srvs[0]
	if peak := srv.peak.Load(); peak > 5 {
		t.Fatalf("%d allocations held at once, plan is 4", peak)
	}
	if srv.peers.Load() != 24 {
		t.Fatalf("%d allocations opened over 6 sessions", srv.peers.Load())
	}
	waitUntil(t, 5*time.Second, func() bool { return srv.released.Load() == srv.peers.Load() })
}

func TestTURNV2NewSessionsWaitForABusyProvider(t *testing.T) {
	env := v2Fixture(t, v2Opts{provs: []v2Prov{{paths: 2}}})
	e := env.client.turnV2.entries[0]
	e.allocs.Store(int64(e.want + 1)) // the budget is spent by older sessions
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := env.client.turnV2.openPath(ctx, e); err != errRelayBusy {
		t.Fatalf("over the budget: %v", err)
	}
	if env.srvs[0].peers.Load() != 0 || e.allocs.Load() != int64(e.want+1) {
		t.Fatal("a refused open changed the books")
	}
}

func TestTURNV2DeadPathReleasesItsPacerAndALatePathIsClosed(t *testing.T) {
	env := v2Fixture(t, v2Opts{provs: []v2Prov{{paths: 1}}})
	v := env.client.turnV2
	e := v.entries[0]
	conn := env.dial(t)
	_ = conn
	m := v.mux.Load()
	waitUntil(t, 5*time.Second, func() bool { return m.count(e) == 1 })
	p := m.list()[0]
	p.wire.close() // the relay link drops
	select {
	case <-p.out.done:
	case <-time.After(5 * time.Second):
		t.Fatal("pacer of a dead path still runs")
	}
	// An allocation that finishes opening after the session ended is closed, not kept.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	late, err := v.openPath(ctx, e)
	if err != nil {
		t.Fatal(err)
	}
	m.close()
	m.add(late)
	select {
	case <-late.out.done:
	case <-time.After(5 * time.Second):
		t.Fatal("path added after close stays open")
	}
	if len(m.list()) != 0 {
		t.Fatal("path added after close is listed")
	}
	waitUntil(t, 5*time.Second, func() bool { return e.allocs.Load() == 0 })
}

// dial_ip belongs to one provider's relays, not to the route.
func TestTURNV2DialIPIsPerProvider(t *testing.T) {
	env := v2Fixture(t, v2Opts{provs: []v2Prov{{paths: 1}, {paths: 1}}})
	p := env.params
	if p.Providers[0].DialIP == "" || p.Providers[1].DialIP == "" {
		t.Fatal("fixture")
	}
	// The second provider has a relay name and no dial_ip: it must not be sent to the first one's address.
	p.Providers[1].DialIP = ""
	p.Providers[1].Relays = []string{"turn:turn.invalid:3478"}
	c, err := NewTURNV2Client(p, TURNV2Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	v := c.turnV2
	if v.entries[0].dialIP != p.Providers[0].DialIP || v.entries[1].dialIP != "" {
		t.Fatal("dial_ip not kept per entry")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := c.DialContext(ctx, "tcp", "mail.example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	waitUntil(t, 5*time.Second, func() bool { return env.srvs[0].peers.Load() == 1 })
	time.Sleep(200 * time.Millisecond)
	if env.srvs[1].peers.Load() != 0 {
		t.Fatal("the second provider's relay was reached through the first provider's address")
	}
}

func TestCredManagerInvalidateIgnoresOldGenerations(t *testing.T) {
	p := &countingProvider{kind: "x", result: okCreds}
	m := newCredManager(p, nil)
	clock := newFakeClock()
	m.now = clock.Now
	_, gen1, _ := m.Get(context.Background())
	m.Invalidate(gen1)
	_, gen2, _ := m.Get(context.Background())
	if gen2 != gen1+1 {
		t.Fatalf("generation %d after %d", gen2, gen1)
	}
	// A late rejection of the old credentials (path k of 8) must not stale the new ones.
	m.Invalidate(gen1)
	m.Invalidate(gen1)
	if _, gen, _ := m.Get(context.Background()); gen != gen2 || p.calls.Load() != 2 {
		t.Fatalf("a late rejection cost another fetch: gen %d, %d fetches", gen, p.calls.Load())
	}
}

func TestCredManagerRefetchesBeforeAShortLifetimeEnds(t *testing.T) {
	clock := newFakeClock()
	p := &countingProvider{kind: "x", result: func(n int64) (Credentials, error) {
		c, _ := okCreds(n)
		c.Expires = clock.Now().Add(10 * time.Minute)
		return c, nil
	}}
	m := newCredManager(p, nil)
	m.now = clock.Now
	m.Get(context.Background())
	clock.Advance(7 * time.Minute)
	m.Get(context.Background())
	if p.calls.Load() != 1 {
		t.Fatal("fetched too early")
	}
	clock.Advance(2 * time.Minute) // under the 2 minute margin
	if _, gen, _ := m.Get(context.Background()); gen != 2 {
		t.Fatal("credentials about to expire were kept")
	}
}

func TestPublicAddr(t *testing.T) {
	for addr, want := range map[string]bool{
		"93.184.216.34": true, "2606:2800:220:1::1": true, "8.8.8.8": true,
		"127.0.0.1": false, "10.1.2.3": false, "192.168.1.1": false, "172.16.0.1": false,
		"169.254.169.254": false, "100.64.0.1": false, "100.127.255.255": false, "0.0.0.0": false, "0.1.2.3": false,
		"198.18.0.1": false, "192.0.0.8": false, "255.255.255.255": false, "240.0.0.1": false, "224.0.0.1": false,
		"::1": false, "::": false, "fe80::1": false, "fec0::1": false, "fc00::1": false, "fd00:ec2::254": false,
		"::ffff:127.0.0.1": false, "::ffff:10.0.0.1": false, "::ffff:169.254.169.254": false, "::ffff:8.8.8.8": true,
		"64:ff9b::a00:1": false, "64:ff9b::7f00:1": false, "2002:7f00:1::1": false, "2001:db8::1": false, "ff02::1": false,
	} {
		if got := publicAddr(netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s: %v, want %v", addr, got, want)
		}
	}
}

func TestTURNV2PathAnnouncesItsProvidersRate(t *testing.T) {
	env := v2Fixture(t, v2Opts{provs: []v2Prov{{paths: 1, rateKB: 123}}})
	env.dial(t)
	waitUntil(t, 5*time.Second, func() bool { return len(env.client.turnV2.mux.Load().list()) == 1 })
	// The multipath transport reads Rate() (bytes a second) from a path.
	if r, ok := any(env.client.turnV2.mux.Load().list()[0]).(interface{ Rate() int }); !ok || r.Rate() != 123000 {
		t.Fatal("path does not announce its provider's rate")
	}
}

func TestTURNV2RejectedCredentialsSlowTheRetries(t *testing.T) {
	env := v2Fixture(t, v2Opts{})
	m := newTurnMux(env.client.turnV2, context.Background())
	defer m.cancel()
	e := env.client.turnV2.entries[0]
	base := m.retryDelay(e)
	e.authFails.Store(3)
	if got := m.retryDelay(e); got != base<<3 {
		t.Fatalf("delay %v after 3 rejections, base %v", got, base)
	}
	e.authFails.Store(30)
	if got := m.retryDelay(e); got != turnV2RetryMax {
		t.Fatalf("delay %v is not capped", got)
	}
}

func TestTURNV2StatusCountsTheNewestSessionOnly(t *testing.T) {
	env := v2Fixture(t, v2Opts{provs: []v2Prov{{paths: 2}}})
	v := env.client.turnV2
	env.dial(t)
	waitUntil(t, 5*time.Second, func() bool { return v.snapshot("r", time.Now()).Up == 2 })
	v.mux.Load().arq.close()
	waitUntil(t, 5*time.Second, func() bool { return v.snapshot("r", time.Now()).Up == 0 })
	if s := v.snapshot("r", time.Now()); s.Total != 2 {
		t.Fatalf("%+v", s)
	}
}

// A route from a later version is stepped over, in a subscription as in a link.
func TestTURNV2FutureRouteDoesNotDropASubscription(t *testing.T) {
	s, _, b := subFixture(t)
	future := guestRoute("future")
	future.Params["cloak"] = "dtls"
	future.Params["new_key"] = 1
	future.Params["providers"].([]any)[0].(map[string]any)["kind"] = "external-services"
	b.Routes = []links.Route{future, subRoute("one")}
	cfg, err := ApplySubFile(Config{Subscriptions: []Subscription{s}}, s, b)
	if err != nil {
		t.Fatalf("the subscription was dropped: %v", err)
	}
	if ids := routeIDs(cfg); len(ids) != 1 || ids[0] != "one" {
		t.Fatalf("installed %v", ids)
	}
}

// A relay that answers the first channel bind after the client's 500 ms
// retransmission timer gets the same request twice. The fake relay used to
// fail the test on the copy (a CI failure under load); it must answer it again.
func TestTURNV2SlowChannelBindIsRetransmittedAndAnswered(t *testing.T) {
	env := v2Fixture(t, v2Opts{provs: []v2Prov{{paths: 1}}, bindDelay: 700 * time.Millisecond})
	conn := env.dial(t)
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	if err := wssRoundTrip(conn, []byte("late bind")); err != nil {
		t.Fatal(err)
	}
}
