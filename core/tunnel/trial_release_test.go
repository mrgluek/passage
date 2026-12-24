package tunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	links "github.com/mrgluek/passage-link/link"
)

var goodProbe = probeResult{Relays: 1, RelayOK: 1, NetworkOK: true}

// heldRelay is a relay group whose direct route is on hold, with a tunnel that
// dials over a route of the given type.
func heldRelay(t *testing.T, via string) (*Tunnel, *group, *time.Time) {
	t.Helper()
	now := time.Unix(1000, 0)
	tt := memoryTunnel(Config{}, &now)
	tt.ctx = context.Background()
	tt.log = newEventLog(100, tt.timeNow)
	tt.conns, tt.clients = map[*tracked]struct{}{}, map[net.Conn]bool{}
	g := tt.newGroup("mail.example.org", kindRelay, RouteTunnel)
	tt.relays[g.name] = g
	dial := func() net.Conn {
		a, b := net.Pipe()
		t.Cleanup(func() { a.Close(); b.Close() })
		return a
	}
	tt.ways[RouteDirect] = way{dial: func(context.Context, string, string) (net.Conn, error) { return dial(), nil }, timeout: time.Second}
	tt.ways[RouteTunnel] = way{dial: func(context.Context, string, string) (net.Conn, error) { return viaConn{dial(), via}, nil }, timeout: time.Second}
	h := &hold{}
	h.enterHeld(now)
	g.stalls[RouteDirect] = h
	return tt, g, &now
}

// openIdle is an app connection that opens and then stays quiet. The returned
// channel closes when the router has ended it.
func openIdle(t *testing.T, tt *Tunnel) <-chan struct{} {
	t.Helper()
	app, proxy := net.Pipe()
	t.Cleanup(func() { app.Close(); proxy.Close() })
	listed := func() bool {
		tt.mu.Lock()
		defer tt.mu.Unlock()
		for c := range tt.conns {
			if c.local == proxy {
				return true
			}
		}
		return false
	}
	done := make(chan struct{})
	go tt.connect(proxy, "mail.example.org:443", false)
	waitFor(t, listed)
	go func() {
		// EOF: the router closed its end. The cleanup below ends the read
		// with another error.
		if _, err := app.Read(make([]byte, 1)); errors.Is(err, io.EOF) {
			close(done)
		}
	}()
	return done
}

func isClosed(done <-chan struct{}) bool {
	select {
	case <-done:
		return true
	case <-time.After(100 * time.Millisecond):
		return false
	}
}

func goodProbes(tt *Tunnel, g *group, n int) {
	for range n {
		tt.applyProbe(g, goodProbe)
	}
}

func releaseLines(tt *Tunnel) (n int) {
	for _, e := range tt.log.last(100) {
		if strings.Contains(e.Msg, "DNS connections for the trial") {
			n++
		}
	}
	return n
}

// A held group, good probes, one idle connection and no new dial: the DNS
// connection is closed so that the app reconnects and the trial runs.
func TestHeldIdleDNSConnectionIsClosedForTrial(t *testing.T) {
	tt, g, now := heldRelay(t, "soar")
	idle := openIdle(t, tt)
	h := g.stalls[RouteDirect]
	*now = h.until
	goodProbes(tt, g, recoveredAfter-1)
	if isClosed(idle) {
		t.Fatal("closed before a run of good probes")
	}
	goodProbes(tt, g, 1)
	if !isClosed(idle) || h.state != Trial || g.route != RouteTunnel || releaseLines(tt) != 1 {
		t.Fatalf("hold=%+v route=%v events=%v", h, g.route, tt.log.last(100))
	}
	want := holdUnit(g, RouteDirect) + ": closed 1 DNS connections for the trial"
	if got := tt.log.last(1)[0].Msg; got != want {
		t.Fatal(got)
	}
	// The reconnect is the trial.
	c, route, err := tt.dial(g, "mail.example.org:443")
	if err != nil || route != RouteDirect {
		t.Fatalf("reconnect: %v %v", route, err)
	}
	defer c.Close()
	c.(*trialConn).finish(false)
	if g.route != RouteDirect || h.state != Open {
		t.Fatalf("after the trial: route=%v hold=%+v", g.route, h)
	}
}

func TestDNSConnectionsAreClosedOncePerHoldCycle(t *testing.T) {
	tt, g, now := heldRelay(t, "soar")
	first := openIdle(t, tt)
	h := g.stalls[RouteDirect]
	*now = h.until
	goodProbes(tt, g, recoveredAfter)
	if !isClosed(first) {
		t.Fatal("not closed")
	}
	// The app comes back over DNS without taking the trial.
	g.lastTrial = *now
	*now = now.Add(trialGap)
	second := openIdleOverTunnel(t, tt, g)
	goodProbes(tt, g, 3)
	if isClosed(second) || releaseLines(tt) != 1 {
		t.Fatal("closed twice in one cycle", tt.log.last(100))
	}
	// Nothing ran the trial: the next cycle may close it.
	*now = h.trialUntil
	tt.tick(*now)
	if h.state != Held {
		t.Fatalf("hold=%+v", h)
	}
	goodProbes(tt, g, 1)
	if isClosed(second) {
		t.Fatal("closed during the hold")
	}
	*now = h.until
	goodProbes(tt, g, 1)
	if !isClosed(second) || releaseLines(tt) != 2 {
		t.Fatalf("hold=%+v events=%v", h, tt.log.last(100))
	}
}

// openIdleOverTunnel is openIdle while a trial is due: it holds the trial back
// for one dial so that the connection goes over the tunnel.
func openIdleOverTunnel(t *testing.T, tt *Tunnel, g *group) <-chan struct{} {
	t.Helper()
	tt.mu.Lock()
	last := g.lastTrial
	g.lastTrial = tt.timeNow()
	tt.mu.Unlock()
	done := openIdle(t, tt)
	tt.mu.Lock()
	g.lastTrial = last
	tt.mu.Unlock()
	return done
}

func TestDNSConnectionStaysWhen(t *testing.T) {
	directDown := probeResult{Relays: 1, NetworkOK: true}
	offline := probeResult{Relays: 1}
	for _, tc := range []struct {
		name  string
		via   string
		setup func(*Tunnel, *group, time.Time)
		probe probeResult
	}{
		{name: "the tunnel route is not DNS", via: "iroh", probe: goodProbe},
		{name: "direct probes fail", via: "soar", probe: directDown},
		{name: "nothing answers", via: "soar", probe: offline},
		{name: "trials failed while probes were good", via: "soar", probe: goodProbe,
			setup: func(_ *Tunnel, g *group, now time.Time) { g.probeBlind, g.probeBlindAt = true, now }},
		{name: "a route is pinned", via: "soar", probe: goodProbe,
			setup: func(tt *Tunnel, _ *group, _ time.Time) { tt.only = "route:dns" }},
		{name: "a trial ran just now", via: "soar", probe: goodProbe,
			setup: func(_ *Tunnel, g *group, now time.Time) { g.lastTrial = now }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tt, g, now := heldRelay(t, tc.via)
			idle := openIdle(t, tt)
			h := g.stalls[RouteDirect]
			*now = h.until
			if tc.setup != nil {
				tc.setup(tt, g, *now)
			}
			// Even with the hold already due for its trial.
			h.until, h.trialUntil, h.state = time.Time{}, now.Add(groupTrialWindow), Trial
			for range recoveredAfter + 1 {
				tt.applyProbe(g, tc.probe)
			}
			if isClosed(idle) || releaseLines(tt) != 0 {
				t.Fatal("closed", tt.log.last(100))
			}
		})
	}
}

func TestRouteAndVerdictLinesUseNeutralNames(t *testing.T) {
	tt, g, _ := heldRelay(t, "soar")
	g.stalls[RouteDirect] = nil
	g.route = RouteDirect
	for range blockedAfter {
		tt.applyProbe(g, probeResult{Relays: 1, NetworkOK: true})
	}
	var route, state bool
	for _, e := range tt.log.last(100) {
		if strings.Contains(e.Msg, "example.org") {
			t.Fatal("name in log:", e.Msg)
		}
		route = route || strings.HasPrefix(e.Msg, g.historyUnit()+" route direct -> tunnel (")
		state = state || strings.HasPrefix(e.Msg, g.historyUnit()+" state ")
	}
	if !route || !state {
		t.Fatal(tt.log.last(100))
	}
}

func TestHelperRestartLineNamesTheRoute(t *testing.T) {
	client, err := newRoutePool(Config{Routes: []links.Route{{ID: "iroh-a", Type: "iroh", Priority: 1}}})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	p := client.(*routePool)
	p.log = newEventLog(4)
	p.clients[0].(*irohClient).onRestart(time.Now())
	if got := p.log.last(1)[0].Msg; got != "restarted: iroh helper iroh-a (no answer)" {
		t.Fatal(got)
	}
}

func TestSoarStatusCountsOpenStreams(t *testing.T) {
	fail := false
	backend := &testSoarClient{closed: make(chan struct{}), dial: func(context.Context, string, string) (net.Conn, error) {
		if fail {
			return nil, errors.New("no")
		}
		a, b := net.Pipe()
		t.Cleanup(func() { a.Close(); b.Close() })
		return a, nil
	}}
	c := &lazySoar{newClient: func() (soarClient, error) { return backend, nil }, idle: time.Hour}
	t.Cleanup(func() { c.Close() })
	p := &routePool{clients: []soarClient{c}, ids: []string{"dns-a"}, kinds: []string{"soar"}}
	streams := func() int { return p.states()[0].Streams }
	if streams() != 0 {
		t.Fatal(streams())
	}
	first, err := c.DialContext(context.Background(), "tcp", "relay.example.org:993")
	if err != nil {
		t.Fatal(err)
	}
	second, err := c.DialContext(context.Background(), "tcp", "relay.example.org:993")
	if err != nil {
		t.Fatal(err)
	}
	if got := p.states()[0]; got.State != routeUp || got.Streams != 2 {
		t.Fatalf("%+v", got)
	}
	fail = true
	if _, err := c.DialContext(context.Background(), "tcp", "relay.example.org:993"); err == nil || streams() != 2 {
		t.Fatal("a failed dial is not a stream:", streams())
	}
	first.Close()
	first.Close()
	if streams() != 1 {
		t.Fatal(streams())
	}
	second.Close()
	if streams() != 0 {
		t.Fatal(streams())
	}
}
