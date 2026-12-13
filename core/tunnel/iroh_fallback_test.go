package tunnel

import (
	"context"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	links "github.com/mrgluek/passage-link/link"
)

// fallbackHelper runs the client's own start code with a fake startIroh that
// records the mode of each helper.
type fallbackHelper struct {
	*irohClient
	pool  *routePool
	mu    sync.Mutex
	modes []bool // route.Direct at each start
	paths []bool // whether the start got a path callback
	stops []int  // index of each stopped helper
}

func newFallbackHelper(t *testing.T, direct bool, network string) *fallbackHelper {
	t.Helper()
	old := startIrohFunc
	t.Cleanup(func() { startIrohFunc = old })
	client, err := newRoutePool(Config{PrivateDir: t.TempDir(), Operator: network, Routes: []links.Route{{ID: "fi", Type: "iroh", Direct: direct}}})
	if err != nil {
		t.Fatal(err)
	}
	p := client.(*routePool)
	p.log = newEventLog(10)
	h := &fallbackHelper{irohClient: p.clients[0].(*irohClient), pool: p}
	startIrohFunc = func(_ context.Context, r links.Route, _, _ string, _ []string, path func(string)) (dialFunc, func(), error) {
		h.mu.Lock()
		defer h.mu.Unlock()
		n := len(h.modes)
		h.modes = append(h.modes, r.Direct)
		h.paths = append(h.paths, path != nil)
		return func(context.Context, string, string) (net.Conn, error) {
				a, b := net.Pipe()
				b.Close()
				return a, nil
			}, func() {
				h.mu.Lock()
				defer h.mu.Unlock()
				h.stops = append(h.stops, n)
			}, nil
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

func (h *fallbackHelper) record() (modes []bool, stops []int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]bool(nil), h.modes...), append([]int(nil), h.stops...)
}

func (h *fallbackHelper) stats() *IrohPathStats { return h.pool.states()[0].IrohPath }

func equalBools(a, b []bool) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// A failed trial moves new connections to a relay-only helper; the direct
// helper keeps its open stream and stops only when it closes.
func TestIrohDirectFallbackKeepsOpenStreams(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newFallbackHelper(t, true, "keeps")
		defer h.Close()
		old := h.dial(t)
		h.irohClient.paths.set("relay")
		idleAdvance(irohDirectTrial)
		if events := h.pool.log.last(10); len(events) != 1 || events[0].Msg != "iroh route fi: no direct path, relay only for 30 min" {
			t.Fatalf("events %+v", events)
		}
		if _, stops := h.record(); len(stops) != 0 {
			t.Fatal("open stream cut")
		}
		fresh := h.dial(t)
		if modes, _ := h.record(); !equalBools(modes, []bool{true, false}) || !h.paths[1] {
			t.Fatalf("modes %v paths %v", modes, h.paths)
		}
		if s := h.stats(); s == nil || !s.RelayOnly || s.Fallbacks != 1 || s.Path != "relay" {
			t.Fatalf("stats %+v", s)
		}
		idleAdvance(irohDirectTrial - time.Second)
		if _, stops := h.record(); len(stops) != 0 {
			t.Fatal("helper with an open stream stopped before its limit")
		}
		old.Close()
		synctest.Wait()
		if _, stops := h.record(); len(stops) != 1 || stops[0] != 0 {
			t.Fatalf("stops %v", stops)
		}
		fresh.Close()
		if _, stops := h.record(); len(stops) != 1 {
			t.Fatal("current helper stopped with its stream")
		}
	})
}

// The relay-only phase ends after irohRelayOnlyFor even while its helper is
// busy: new connections go direct again, the status says so.
func TestIrohRelayOnlyPhaseEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newFallbackHelper(t, true, "ends")
		defer h.Close()
		h.dial(t).Close()
		idleAdvance(irohDirectTrial)
		busy := h.dial(t) // relay-only helper
		defer busy.Close()
		idleAdvance(irohRelayOnlyFor)
		if s := h.stats(); s.RelayOnly {
			t.Fatalf("still relay only after the phase: %+v", s)
		}
		h.dial(t).Close()
		if modes, _ := h.record(); !equalBools(modes, []bool{true, false, true}) {
			t.Fatalf("modes %v", modes)
		}
	})
}

// A network change ends the relay-only phase at once, without cutting the
// relay-only helper's stream.
func TestIrohNetworkChangeEndsRelayOnly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newFallbackHelper(t, true, "change")
		defer h.Close()
		h.dial(t).Close()
		idleAdvance(irohDirectTrial)
		busy := h.dial(t)
		defer busy.Close()
		h.pool.resetDirect()
		synctest.Wait()
		if s := h.stats(); s.RelayOnly {
			t.Fatalf("relay only after a network change: %+v", s)
		}
		h.dial(t).Close()
		synctest.Wait()
		modes, stops := h.record()
		if !equalBools(modes, []bool{true, false, true}) || len(stops) != 1 {
			t.Fatalf("modes %v stops %v", modes, stops)
		}
	})
}

// A direct path within the trial keeps the route direct; losing it for a
// whole trial later still falls back.
func TestIrohDirectPathKeepsDirect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newFallbackHelper(t, true, "keepsdirect")
		defer h.Close()
		h.dial(t).Close()
		h.irohClient.paths.set("direct")
		idleAdvance(3 * irohDirectTrial)
		if _, stops := h.record(); len(stops) != 0 {
			t.Fatalf("stops %v", stops)
		}
		h.irohClient.paths.set("relay")
		idleAdvance(irohDirectTrial + time.Second)
		if _, stops := h.record(); len(stops) != 1 {
			t.Fatalf("stops %v", stops)
		}
	})
}

// A route without the flag never starts a direct helper, reads no paths and
// is not touched by a network change, even while its lock is held.
func TestIrohRelayRouteHasNoDirectState(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newFallbackHelper(t, false, "plain")
		defer h.Close()
		h.dial(t).Close()
		idleAdvance(2 * irohDirectTrial)
		h.irohClient.mu.Lock()
		timer := h.directTimer
		h.pool.resetDirect()
		synctest.Wait()
		h.irohClient.mu.Unlock()
		modes, _ := h.record()
		if h.irohClient.paths != nil || timer != nil || !equalBools(modes, []bool{false}) || h.paths[0] || h.stats() != nil {
			t.Fatalf("modes %v", modes)
		}
	})
}

// Path lines count only from the client's current helper: a replaced helper
// that still runs (and its exit, which clears the path) does not change it.
func TestIrohPathLinesOfCurrentHelperOnly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newFallbackHelper(t, true, "lines")
		defer h.Close()
		var first func(string)
		startIrohFunc = func(_ context.Context, r links.Route, _, _ string, _ []string, path func(string)) (dialFunc, func(), error) {
			if first == nil {
				first = path
			}
			return func(context.Context, string, string) (net.Conn, error) {
				a, b := net.Pipe()
				b.Close()
				return a, nil
			}, func() {}, nil
		}
		old := h.dial(t)
		defer old.Close()
		first("direct")
		if s := h.stats(); s.Path != "direct" {
			t.Fatalf("path %q", s.Path)
		}
		first("relay")
		idleAdvance(irohDirectTrial)
		h.dial(t).Close()
		first("direct") // the replaced helper
		if s := h.stats(); s.Path != "relay" || !s.RelayOnly {
			t.Fatalf("stats %+v", s)
		}
	})
}

// A replaced helper is closed after irohRetiredFor (irohDirectTrial for a
// direct one, which still probes), and a route keeps at most one.
func TestIrohRetiredHelpersAreBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newFallbackHelper(t, true, "bounded")
		defer h.Close()
		direct := h.dial(t) // helper 0, kept open
		defer direct.Close()
		idleAdvance(irohDirectTrial) // fallback: helper 0 retired
		relay := h.dial(t)           // helper 1, relay only, kept open
		defer relay.Close()
		idleAdvance(irohDirectTrial - time.Second)
		if _, stops := h.record(); len(stops) != 0 {
			t.Fatalf("retired direct helper closed early: %v", stops)
		}
		idleAdvance(time.Second)
		if _, stops := h.record(); len(stops) != 1 || stops[0] != 0 {
			t.Fatalf("retired direct helper still running: %v", stops)
		}
		if s := h.stats(); s.RetiredS != int64(irohDirectTrial/time.Second) {
			t.Fatalf("retired_s %d", s.RetiredS)
		}
		idleAdvance(irohRelayOnlyFor) // phase over: helper 1 retired
		again := h.dial(t)            // helper 2, direct
		defer again.Close()
		idleAdvance(irohDirectTrial) // fallback: helper 2 retired, helper 1 closed
		if _, stops := h.record(); len(stops) != 2 || stops[1] != 1 {
			t.Fatalf("older retired helper kept: %v", stops)
		}
		h.irohClient.mu.Lock()
		n := len(h.irohClient.retired)
		h.irohClient.mu.Unlock()
		if n != 1 {
			t.Fatalf("%d retired helpers", n)
		}
		idleAdvance(irohRetiredFor)
		if _, stops := h.record(); len(stops) != 3 {
			t.Fatalf("stops %v", stops)
		}
	})
}

// Stopping a replaced helper does not hold the route: dials go on while the
// old process is still being stopped.
func TestIrohRetiredStopOutsideLock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newFallbackHelper(t, true, "outside")
		defer h.Close()
		release := make(chan struct{})
		inner := startIrohFunc
		startIrohFunc = func(ctx context.Context, r links.Route, b, d string, dns []string, path func(string)) (dialFunc, func(), error) {
			dial, cleanup, err := inner(ctx, r, b, d, dns, path)
			if r.Direct {
				return dial, func() { <-release; cleanup() }, err
			}
			return dial, cleanup, err
		}
		old := h.dial(t)
		idleAdvance(irohDirectTrial)
		old.Close() // the slow stop starts
		synctest.Wait()
		h.dial(t).Close() // must not wait for it
		close(release)
		synctest.Wait()
		if _, stops := h.record(); len(stops) != 1 {
			t.Fatalf("stops %v", stops)
		}
	})
}
