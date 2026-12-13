package tunnel

import (
	"context"
	"net"
	"testing"
	"testing/synctest"
	"time"

	links "github.com/mrgluek/passage-link/link"
)

type fallbackHelper struct {
	*irohClient
	pool   *routePool
	modes  []bool // c.direct at each start
	stops  int
	stream bool // dials return open streams
}

func newFallbackHelper(t *testing.T, direct bool) *fallbackHelper {
	t.Helper()
	client, err := newRoutePool(Config{PrivateDir: t.TempDir(), Routes: []links.Route{{ID: "fi", Type: "iroh", Direct: direct}}})
	if err != nil {
		t.Fatal(err)
	}
	p := client.(*routePool)
	p.log = newEventLog(10)
	h := &fallbackHelper{irohClient: p.clients[0].(*irohClient), pool: p}
	h.start = func(context.Context) (dialFunc, func(), error) {
		h.modes = append(h.modes, h.direct)
		return func(context.Context, string, string) (net.Conn, error) {
			a, b := net.Pipe()
			b.Close()
			return a, nil
		}, func() { h.stops++ }, nil
	}
	return h
}

func (h *fallbackHelper) dial(t *testing.T) net.Conn {
	t.Helper()
	c, err := h.DialContext(context.Background(), "tcp", "target:1")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// A direct route that finds no direct path within the trial goes relay-only:
// at once when idle, after its open streams close otherwise, and it tries
// direct again after a network change.
func TestIrohDirectFallsBackToRelayOnly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newFallbackHelper(t, true)
		defer h.Close()
		conn := h.dial(t)
		h.paths.set("relay")
		idleAdvance(irohDirectTrial)
		if stops, pending, _ := h.state(); stops != 0 || !pending {
			t.Fatalf("stops=%d pending=%v", stops, pending)
		}
		if events := h.pool.log.last(10); len(events) != 1 || events[0].Msg != "iroh route fi: no direct path, relay only for 30 min" {
			t.Fatalf("events %+v", events)
		}
		conn.Close()
		if stops, _, _ := h.state(); stops != 1 {
			t.Fatal("helper kept running after its streams closed")
		}
		h.dial(t).Close()
		s := h.pool.states()[0].IrohPath
		if s == nil || !s.RelayOnly || s.Fallbacks != 1 || s.Path != "relay" {
			t.Fatalf("stats %+v", s)
		}
		h.pool.resetDirect()
		h.stopLockedForTest()
		h.dial(t).Close()
		if len(h.modes) != 3 || !h.modes[0] || h.modes[1] || !h.modes[2] {
			t.Fatalf("modes %v", h.modes)
		}
	})
}

// state reads the counters under the client lock, as the timers write them.
func (h *fallbackHelper) state() (stops int, pending bool, until time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.stops, h.fallbackPending, h.relayOnlyUntil
}

func (h *fallbackHelper) stopLockedForTest() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.stopLocked()
}

// Open streams delay the switch by one more trial period at most.
func TestIrohDirectFallbackStopsBusyHelper(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newFallbackHelper(t, true)
		defer h.Close()
		conn := h.dial(t)
		defer conn.Close()
		idleAdvance(irohDirectTrial)
		if stops, _, _ := h.state(); stops != 0 {
			t.Fatal("busy helper stopped at once")
		}
		idleAdvance(irohDirectTrial)
		if stops, _, _ := h.state(); stops != 1 {
			t.Fatal("busy helper never stopped")
		}
	})
}

// A direct path within the trial keeps the route direct; losing it for a
// whole trial later still falls back.
func TestIrohDirectPathKeepsDirect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newFallbackHelper(t, true)
		defer h.Close()
		h.dial(t).Close()
		h.paths.set("direct")
		idleAdvance(3 * irohDirectTrial)
		if stops, pending, until := h.state(); stops != 0 || pending || !until.IsZero() {
			t.Fatalf("stops=%d", stops)
		}
		h.paths.set("relay")
		idleAdvance(irohDirectTrial + time.Second)
		if stops, _, until := h.state(); stops != 1 || until.IsZero() {
			t.Fatalf("stops=%d until=%v", stops, until)
		}
	})
}

// A route without the flag never starts a direct helper or reads paths.
func TestIrohRelayRouteHasNoDirectState(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newFallbackHelper(t, false)
		defer h.Close()
		h.dial(t).Close()
		idleAdvance(2 * irohDirectTrial)
		h.mu.Lock()
		timer := h.directTimer
		h.mu.Unlock()
		if h.paths != nil || timer != nil || len(h.modes) != 1 || h.modes[0] || h.pool.states()[0].IrohPath != nil {
			t.Fatalf("modes %v paths %v", h.modes, h.paths)
		}
	})
}
