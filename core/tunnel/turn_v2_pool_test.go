package tunnel

import (
	"bytes"
	"context"
	"errors"
	"net"
	"testing"
	"time"

	links "github.com/mrgluek/passage-link/link"
)

func idleCount(e *turnV2Entry) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.idle)
}

// Closing the route gives everything back: idle paths too, including those
// that only reach the pool after the route's life ended.
func TestTURNV2CloseReleasesPooledAllocations(t *testing.T) {
	env := v2Fixture(t, v2Opts{provs: []v2Prov{{paths: 3}}})
	v := env.client.turnV2
	env.dial(t)
	env.busy(t)
	waitUntil(t, 10*time.Second, func() bool { return v.live.Load() == 3 })
	env.client.Close()
	srv := env.srvs[0]
	waitUntil(t, 20*time.Second, func() bool { return srv.released.Load() == srv.peers.Load() && v.entries[0].allocs.Load() == 0 })
	if n := idleCount(v.entries[0]); n != 0 {
		t.Fatalf("%d idle allocations left after Close", n)
	}
}

// A pooled path is refreshed before it is handed out when it has waited, and
// released when it has waited past what its permission allows.
func TestTURNV2PooledPathsAreRefreshedOrReleasedBeforeReuse(t *testing.T) {
	env := v2Fixture(t, v2Opts{provs: []v2Prov{{paths: 1}}})
	v := env.client.turnV2
	e := v.entries[0]
	srv := env.srvs[0]
	end := func() {
		v.cur.Load().conn.Close()
		waitUntil(t, 10*time.Second, func() bool { return v.live.Load() == 0 && idleCount(e) == 1 })
	}
	env.dial(t)
	end()
	e.mu.Lock()
	e.idle[0].refreshed.Store(time.Now().Add(-3 * time.Minute).UnixNano())
	e.mu.Unlock()
	before := srv.refreshes.Load()
	env.dial(t)
	if srv.refreshes.Load() == before {
		t.Fatal("a path that waited 3 minutes was handed out without a refresh")
	}
	if srv.peers.Load() != 1 {
		t.Fatalf("%d allocations: the waiting path was not reused", srv.peers.Load())
	}
	end()
	e.mu.Lock()
	e.idle[0].refreshed.Store(time.Now().Add(-5 * time.Minute).UnixNano())
	e.mu.Unlock()
	env.dial(t)
	if srv.peers.Load() != 2 || srv.released.Load() < 1 {
		t.Fatalf("%d allocations, %d released: a path past its permission was reused", srv.peers.Load(), srv.released.Load())
	}
}

// Paths in a running session are refreshed on their own schedule.
func TestTURNV2EveryPathIsRefreshedOnItsOwnClock(t *testing.T) {
	env := v2Fixture(t, v2Opts{provs: []v2Prov{{paths: 2}}})
	v := env.client.turnV2
	v.refreshEvery = 200 * time.Millisecond
	env.dial(t)
	env.busy(t)
	waitUntil(t, 10*time.Second, func() bool { return v.live.Load() == 2 })
	waitUntil(t, 10*time.Second, func() bool { return env.srvs[0].refreshes.Load() >= 4 })
}

// A path that went silent inside a running session (its relay dropped it)
// is released, not kept for the next session.
func TestTURNV2SilentPathIsNotPooled(t *testing.T) {
	env := v2Fixture(t, v2Opts{provs: []v2Prov{{paths: 2}}})
	v := env.client.turnV2
	env.dial(t)
	env.busy(t)
	waitUntil(t, 10*time.Second, func() bool { return v.live.Load() == 2 })
	srv := env.srvs[0]
	srv.mute.Store(true)
	waitUntil(t, 15*time.Second, func() bool { return v.events.lost.Load() >= 2 })
	if n := idleCount(v.entries[0]); n != 0 {
		t.Fatalf("%d silent paths went back to the pool", n)
	}
	srv.mute.Store(false)
}

// An allocation made and then abandoned (the attempt ran out of time before
// the bind finished) is given back to the relay.
func TestTURNV2AbandonedAllocationIsReleased(t *testing.T) {
	env := v2Fixture(t, v2Opts{provs: []v2Prov{{paths: 1}}})
	v := env.client.turnV2
	env.srvs[0].dropBind.Store(true)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := v.openPath(ctx, v.entries[0]); err == nil {
		t.Fatal("the open should have run out of time")
	}
	srv := env.srvs[0]
	waitUntil(t, 5*time.Second, func() bool { return srv.peers.Load() == 1 && srv.released.Load() == 1 })
	if v.entries[0].allocs.Load() != 0 {
		t.Fatal("books not settled")
	}
}

// A route is one multipath session however much it carries, so a later
// stream does not need a second set of allocations.
func TestTURNV2OneSessionAcrossVolumeRotation(t *testing.T) {
	old := wssRotate
	wssRotate = 1 << 20
	t.Cleanup(func() { wssRotate = old })
	env := v2Fixture(t, v2Opts{provs: []v2Prov{{paths: 2, rateKB: 2000}}})
	conn := env.dial(t)
	conn.SetDeadline(time.Now().Add(40 * time.Second))
	if err := wssRoundTrip(conn, bytes.Repeat([]byte("r"), 1500*1024)); err != nil {
		t.Fatal(err)
	}
	env.dial(t)
	env.client.mu.Lock()
	n := len(env.client.sessions)
	env.client.mu.Unlock()
	if n != 1 || env.sessions() != 1 {
		t.Fatalf("%d client sessions, %d at the exit", n, env.sessions())
	}
}

// Running into our own allocation bound is not a failure of the route.
func TestTURNV2LocalBoundDoesNotCoolTheRoute(t *testing.T) {
	env := v2Fixture(t, v2Opts{provs: []v2Prov{{paths: 1}}})
	pr := env.params
	r := links.Route{ID: "relay2", Type: "turn", Wire: "turn-v2", Use: "reserve", Params: map[string]any{
		"exit": pr.Exit, "key": pr.Key,
		"providers": []any{map[string]any{"kind": "secret", "cfg": map[string]any{"secret": turnTestSecret}, "relays": []any{pr.Providers[0].Relays[0]}, "paths": 1, "dial_ip": pr.Providers[0].DialIP}}}}
	cfg, err := (Config{Mode: "turn", Routes: []links.Route{r}}).Normalize()
	if err != nil {
		t.Fatal(err)
	}
	pool, err := newRoutePool(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	rp := pool.(*routePool)
	e := rp.clients[0].(*WSSClient).turnV2.entries[0]
	e.allocs.Store(int64(e.want + 1)) // other sessions hold everything this route may hold
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := rp.DialContext(ctx, "tcp", "mail.example.org:443"); err == nil {
		t.Fatal("dial worked with the bound spent")
	}
	rp.mu.Lock()
	cooled := len(rp.failedUntil)
	rp.mu.Unlock()
	if cooled != 0 {
		t.Fatal("the route was cooled for our own allocation bound")
	}
}

// A forged cloaked packet from many addresses leaves no per-address state.
func TestTURNExitV2ForgedPacketsLeaveNoCloakState(t *testing.T) {
	exit, err := NewTURNExit(wssTestKey, nil, func(string, uint16) (net.Conn, byte) { return nil, 1 })
	if err != nil {
		t.Fatal(err)
	}
	defer exit.Close()
	socket, err := net.ListenPacket("udp4", "localhost:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	exit.v2.start(exit)
	cl := newSRTPCloak(exit.v2.cloakKey)
	junk := append([]byte{4}, bytes.Repeat([]byte{7}, 100)...) // valid frame, no valid multipath packet inside
	for i := 0; i < 300; i++ {
		exit.v2.packet(cl.Wrap(uint32(i), junk), &net.UDPAddr{IP: net.IPv4(10, 0, byte(i>>8), byte(i)), Port: 4000 + i}, socket)
	}
	exit.v2.mu.Lock()
	n := len(exit.v2.cloaks)
	exit.v2.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d reply framings kept for packets that opened nothing", n)
	}
}

// Every path is rotated when credentials age, one after the other.
func TestTURNV2AllPathsRotateWithTheCredentials(t *testing.T) {
	env := v2Fixture(t, v2Opts{provs: []v2Prov{{paths: 4}}})
	v := env.client.turnV2
	clock := newFakeClock()
	clock.ns.Store(time.Now().UnixNano()) // the servers' credentials expire in real time
	e := v.entries[0]
	e.creds.now = clock.Now
	v.ageEvery = 30 * time.Millisecond
	conn := env.dial(t)
	env.busy(t)
	waitUntil(t, 10*time.Second, func() bool { return v.live.Load() == 4 })
	rounds, finish := streamLoop(conn)
	waitUntil(t, 5*time.Second, func() bool { return rounds.Load() > 3 })
	clock.Advance(51 * time.Minute)
	waitUntil(t, 40*time.Second, func() bool {
		_, gen, _ := e.creds.Get(context.Background())
		n := 0
		for _, l := range v.cur.Load().list() {
			if l.p.gen >= gen {
				n++
			}
		}
		return n == 4 && gen > 1
	})
	if err := finish(); err != nil {
		t.Fatalf("stream broke while paths rotated: %v", err)
	}
}

// Status counts paths over every live session.
func TestTURNV2StatusTotalNeverBelowUp(t *testing.T) {
	env := v2Fixture(t, v2Opts{provs: []v2Prov{{paths: 2}}})
	v := env.client.turnV2
	v.entries[0].live.Store(5) // a second session still holds paths
	s := v.snapshot("r", time.Now())
	if s.Up != 5 || s.Total < s.Up || s.Providers[0].State != "up" {
		t.Fatalf("%+v", s)
	}
}

// A dial that gives up on a fetch still running leaves the provider alone,
// also when the dial itself has no deadline.
func TestTURNV2SlowCredentialsDoNotHoldTheProvider(t *testing.T) {
	old := turnV2CredWait
	turnV2CredWait = 50 * time.Millisecond
	t.Cleanup(func() { turnV2CredWait = old })
	env := v2Fixture(t, v2Opts{})
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	e := env.client.turnV2.entries[0]
	e.creds.p = &countingProvider{kind: "secret", result: func(int64) (Credentials, error) {
		<-release
		return Credentials{}, &providerError{class: classNetwork}
	}}
	sess := newTurnV2Session(env.client.turnV2, context.Background())
	defer sess.cancel()
	if _, err := sess.dial(context.Background()); !errors.Is(err, errCredPending) {
		t.Errorf("error %v", err)
	}
	if e.onHold(time.Now()) {
		t.Error("the provider was put on hold")
	}
}
