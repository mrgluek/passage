package tunnel

import (
	"bytes"
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	links "github.com/mrgluek/passage-link/link"
	"github.com/mrgluek/passage/core/internal/mpath"
)

// Sessions come and go (30 s idle, rotation); an ending session hands its
// working allocations to the next one instead of opening more.
func TestTURNV2AllocationsAreBoundedAndReusedAcrossSessions(t *testing.T) {
	env := v2Fixture(t, v2Opts{provs: []v2Prov{{paths: 4}}})
	v := env.client.turnV2
	for i := 0; i < 6; i++ {
		conn := env.dial(t)
		stopBusy := env.busy(t)
		waitUntil(t, 10*time.Second, func() bool { return v.cur.Load().count(v.entries[0]) == 4 })
		stopBusy()
		conn.SetDeadline(time.Now().Add(20 * time.Second))
		if err := wssRoundTrip(conn, bytes.Repeat([]byte("s"), 3000)); err != nil {
			t.Fatal(err)
		}
		v.cur.Load().conn.Close() // the session ends, as when it sits idle
		waitUntil(t, 10*time.Second, func() bool { return v.live.Load() == 0 })
	}
	srv := env.srvs[0]
	if peak := srv.peak.Load(); peak > 5 {
		t.Fatalf("%d allocations held at once, plan is 4", peak)
	}
	if n := srv.peers.Load(); n > 8 {
		t.Fatalf("%d allocations opened over 6 sessions, plan is 4: idle ones are not reused", n)
	}
	if v.events.reused.Load() == 0 {
		t.Fatal("no allocation was taken from the idle pool")
	}
	// Idle allocations are not kept for ever: the sweep gives them all back.
	// A session's paths reach the pool a moment after it counts as ended, so
	// sweep until they are all given back.
	waitUntil(t, 10*time.Second, func() bool {
		v.sweep(true)
		return srv.released.Load() == srv.peers.Load() && v.entries[0].allocs.Load() == 0
	})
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

func TestTURNV2DeadPathIsReleasedAndANewSessionDoesNotInheritIt(t *testing.T) {
	env := v2Fixture(t, v2Opts{provs: []v2Prov{{paths: 1}}})
	v := env.client.turnV2
	e := v.entries[0]
	conn := env.dial(t)
	_ = conn
	sess := v.cur.Load()
	waitUntil(t, 5*time.Second, func() bool { return sess.count(e) == 1 })
	l := sess.list()[0]
	l.p.wire.close() // the relay link drops
	waitUntil(t, 5*time.Second, func() bool {
		ls := sess.list()
		return len(ls) == 1 && ls[0] != l && e.live.Load() == 1
	})
	// The dead allocation is neither pooled nor counted.
	waitUntil(t, 5*time.Second, func() bool { return e.allocs.Load() == 1 })
	e.mu.Lock()
	idle := len(e.idle)
	e.mu.Unlock()
	if idle != 0 {
		t.Fatalf("%d idle allocations after a dead one", idle)
	}
	if v.events.lost.Load() != 1 {
		t.Fatalf("lost %d", v.events.lost.Load())
	}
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
	c, err := NewTURNV2Client(p, nil, TURNV2Options{})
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
	if _, gen, _ := m.Renew(context.Background()); gen != 2 {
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
		"fec0::1%251": false, "64:ff9b::c0a8:101%1": false, "2606:2800:220:1::1%eth0": false, "64:ff9b::a00:1": false, "64:ff9b::7f00:1": false, "2002:7f00:1::1": false, "2001:db8::1": false, "ff02::1": false,
	} {
		if got := publicAddr(netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s: %v, want %v", addr, got, want)
		}
	}
}

func TestTURNV2PathAnnouncesItsProvidersRate(t *testing.T) {
	env := v2Fixture(t, v2Opts{provs: []v2Prov{{paths: 1, rateKB: 123}}})
	env.dial(t)
	waitUntil(t, 5*time.Second, func() bool { return len(env.client.turnV2.cur.Load().list()) == 1 })
	// The multipath transport reads Rate() (bytes a second) from a path.
	if r, ok := any(env.client.turnV2.cur.Load().list()[0]).(mpath.Rater); !ok || r.Rate() != 123000 {
		t.Fatal("path does not announce its provider's rate")
	}
}

func TestTURNV2RejectedCredentialsSlowTheRetries(t *testing.T) {
	env := v2Fixture(t, v2Opts{})
	v := env.client.turnV2
	e := v.entries[0]
	hold := func() time.Duration {
		e.mu.Lock()
		defer e.mu.Unlock()
		return time.Until(e.holdOff)
	}
	v.failed(e, errRelayRefused)
	first := hold()
	v.failed(e, errRelayRefused)
	v.failed(e, errRelayRefused)
	if got := hold(); got < 3*first {
		t.Fatalf("hold %v after 3 failures, first %v", got, first)
	}
	for i := 0; i < 30; i++ {
		v.failed(e, errRelayRefused)
	}
	if got := hold(); got > turnV2RetryMax || got < turnV2RetryMax-time.Second {
		t.Fatalf("hold %v is not capped at %v", got, turnV2RetryMax)
	}
	v.succeeded(e)
	if e.onHold(time.Now()) {
		t.Fatal("a working provider stays on hold")
	}
}

// Paths (up, total) sum every live session; packet counts and RTTs come from
// the newest live session, and an ended session is counted once, in the totals.
func TestTURNV2StatusAfterASessionEnds(t *testing.T) {
	env := v2Fixture(t, v2Opts{provs: []v2Prov{{paths: 2}}})
	v := env.client.turnV2
	env.dial(t)
	env.busy(t) // more paths are opened while the stream has a backlog
	waitUntil(t, 5*time.Second, func() bool { return v.snapshot("r", time.Now()).Up == 2 })
	ended := v.cur.Load().conn
	ended.Close()
	waitUntil(t, 5*time.Second, func() bool { return v.snapshot("r", time.Now()).Up == 0 })
	if s := v.snapshot("r", time.Now()); s.Total != 2 {
		t.Fatalf("%+v", s)
	}
	waitUntil(t, 5*time.Second, func() bool { return v.cur.Load() == nil })
	if s := v.snapshot("r", time.Now()); len(s.RTTms) != 0 {
		t.Fatalf("round-trip times of an ended session still reported: %v", s.RTTms)
	}
	sent, resent := v.events.sent.Load(), v.events.resent.Load()
	// The ended session is in the totals once: what the route counts is what
	// the session itself counted, not that and again the live figure.
	if st := ended.Stats(); sent != st.Sent || resent != st.Resent || sent == 0 {
		t.Fatalf("route totals %d/%d, the session counted %d/%d", sent, resent, st.Sent, st.Resent)
	}
	want := 0.0
	if sent > 0 {
		want = float64(int(float64(resent)*1000/float64(sent)+0.5)) / 10
	}
	if s := v.snapshot("r", time.Now()); s.ResentPct != want {
		t.Fatalf("resent %.1f%%, want %.1f%% from the totals alone (counted twice?)", s.ResentPct, want)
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

func TestGuestFileNameSeparatesEntriesWithoutRegistration(t *testing.T) {
	a := guestFileName(map[string]string{"call1": "GET https://one.example.org/creds"})
	b := guestFileName(map[string]string{"call1": "GET https://two.example.org/creds"})
	if a == b {
		t.Fatal("two services without registration steps share one guest file")
	}
	// With a registration, a changed call step keeps the guest.
	c := guestFileName(map[string]string{"reg1": "POST https://one.example.org/reg", "call1": "GET https://one.example.org/a"})
	d := guestFileName(map[string]string{"reg1": "POST https://one.example.org/reg", "call1": "GET https://one.example.org/b"})
	if c != d {
		t.Fatal("a changed call step lost the guest")
	}
}

func TestWritePrivateFileConcurrentWritersNeverLeaveAPartialFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "guest.json")
	big := bytes.Repeat([]byte("a"), 1<<20)
	small := []byte("b")
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				if i%2 == 0 {
					writePrivateFile(dir, path, big)
				} else {
					writePrivateFile(dir, path, small)
				}
			}
		}()
	}
	wg.Wait()
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) != len(big) && len(raw) != len(small) {
		t.Fatalf("file of %d bytes, err %v: a half-written file was renamed", len(raw), err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*.tmp")); len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
}
