package tunnel

import (
	"testing"
	"time"
)

func TestSuccessMemoryLastsAnHour(t *testing.T) {
	for _, c := range []struct {
		after time.Duration
		held  bool
	}{{59 * time.Minute, true}, {61 * time.Minute, false}} {
		now := time.Unix(1000, 0)
		e := &siteEntry{name: "example.net", tunnel: true}
		e.remember(RouteTunnel, "r2", now, "")
		win, ok := e.winner(now.Add(c.after))
		if ok != c.held || (c.held && win.exit != "r2") {
			t.Fatalf("after %v: held %v, want %v", c.after, ok, c.held)
		}
	}
}

func TestRememberedExitThatFailsIsForgottenEverywhere(t *testing.T) {
	now := time.Unix(1000, 0)
	parent := &siteEntry{name: "example.net", tunnel: true}
	child := parent.forHost("www.example.net", now)
	child.remember(RouteTunnel, "r1", now, "")
	if win, ok := child.winner(now); !ok || win.exit != "r1" {
		t.Fatal("not remembered")
	}
	child.forgetExit("r2") // another exit: nothing changes
	if _, ok := child.winner(now); !ok {
		t.Fatal("forgot an exit that did not fail")
	}
	child.forgetExit("r1")
	if _, ok := child.winner(now); ok {
		t.Fatal("the failed exit is still remembered for the host")
	}
	if sib := parent.forHost("cdn.example.net", now); func() bool { _, ok := sib.winner(now); return ok }() {
		t.Fatal("a sibling host inherits the failed exit")
	}
}

// The remembered exit starts dropping connections: the memory moves to the
// exit that carries the connection, and with none left it is gone.
func TestRememberedExitThatDropsLosesItsMemory(t *testing.T) {
	r1, r2 := &exit{reply: "ok"}, &exit{reply: "ok"}
	tt := fallThroughTunnel(t, ModeAlways, tunnelSites, r1, r2)
	entry := tt.sites.match("example.net")
	host := entry.forHost("www.example.net", time.Now())
	if got := hello(t, tt, "www.example.net:443"); got != "ok" {
		t.Fatalf("first: %q", got)
	}
	remembered := func(exit string) bool { // the reply event is handled after the client has its answer
		win, ok := host.winner(time.Now())
		return ok && win.exit == exit
	}
	waitUntil(t, 5*time.Second, func() bool { return remembered("r1") })
	r1.mu.Lock()
	r1.reply = "" // from now on it drops after the hello
	r1.mu.Unlock()
	if got := hello(t, tt, "www.example.net:443"); got != "ok" {
		t.Fatalf("after the drop: %q", got)
	}
	waitUntil(t, 5*time.Second, func() bool { return remembered("r2") })
	r2.mu.Lock()
	r2.reply = ""
	r2.mu.Unlock()
	if got := hello(t, tt, "www.example.net:443"); got != "" {
		t.Fatalf("all drop: %q", got)
	}
	waitUntil(t, 5*time.Second, func() bool { _, ok := host.winner(time.Now()); return !ok }) // the drop is handled after the client has its answer
	if sib := entry.forHost("cdn.example.net", time.Now()); func() bool { _, ok := sib.winner(time.Now()); return ok }() {
		t.Fatal("a sibling host inherits a route that dropped")
	}
}

// A failure of the remembered route must not leave it preferred for the
// sibling hosts of the listed domain (their kin memory).
func TestFailedRouteIsDroppedFromTheKinMemory(t *testing.T) {
	now := time.Unix(1000, 0)
	for name, fail := range map[string]func(*siteEntry){
		"forget":          func(e *siteEntry) { e.forget() },
		"tunnel bad":      func(e *siteEntry) { e.markBad(RouteTunnel, now.Add(time.Minute)) },
		"forgot the exit": func(e *siteEntry) { e.forgetExit("r1") },
	} {
		parent := &siteEntry{name: "example.net", tunnel: true}
		www := parent.forHost("www.example.net", now)
		www.remember(RouteTunnel, "r1", now, "")
		if sib := parent.forHost("a.example.net", now); func() bool { _, ok := sib.winner(now); return !ok }() {
			t.Fatalf("%s: a sibling does not inherit before the failure", name)
		}
		fail(www)
		if sib := parent.forHost("cdn.example.net", now); func() bool { _, ok := sib.winner(now); return ok }() {
			t.Fatalf("%s: a sibling inherits the failed route", name)
		}
	}
	parent := &siteEntry{name: "example.net"}
	www := parent.forHost("www.example.net", now)
	www.remember(RouteSmart, "", now, "strategy-a")
	www.markStrategyBad("strategy-a", now.Add(time.Minute))
	if sib := parent.forHost("cdn.example.net", now); func() bool { _, ok := sib.winner(now); return ok }() {
		t.Fatal("a sibling inherits the failed strategy")
	}
}

// A sibling that refreshed the kin memory later must not keep the failed
// route alive: forget() compares the route, not the timestamp.
func TestForgetClearsKinRefreshedBySiblings(t *testing.T) {
	t1 := time.Unix(1000, 0)
	parent := &siteEntry{name: "example.net", tunnel: true}
	www := parent.forHost("www.example.net", t1)
	api := parent.forHost("api.example.net", t1)
	www.remember(RouteTunnel, "r1", t1, "")
	api.remember(RouteTunnel, "r1", t1.Add(time.Second), "") // refreshes the parent's kin with a later time
	www.forget()
	if sib := parent.forHost("cdn.example.net", t1.Add(2*time.Second)); func() bool { _, ok := sib.winner(t1.Add(2 * time.Second)); return ok }() {
		t.Fatal("a new sibling inherits the failed route")
	}
}
