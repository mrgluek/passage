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
	host := entry.forHost("example.net", time.Now())
	if got := hello(t, tt, "example.net:443"); got != "ok" {
		t.Fatalf("first: %q", got)
	}
	if win, ok := host.winner(time.Now()); !ok || win.exit != "r1" {
		t.Fatalf("remembered %+v %v", win, ok)
	}
	r1.mu.Lock()
	r1.reply = "" // from now on it drops after the hello
	r1.mu.Unlock()
	if got := hello(t, tt, "example.net:443"); got != "ok" {
		t.Fatalf("after the drop: %q", got)
	}
	if win, ok := host.winner(time.Now()); !ok || win.exit != "r2" {
		t.Fatalf("remembered %+v %v, want r2", win, ok)
	}
	r2.mu.Lock()
	r2.reply = ""
	r2.mu.Unlock()
	if got := hello(t, tt, "example.net:443"); got != "" {
		t.Fatalf("all drop: %q", got)
	}
	if _, ok := host.winner(time.Now()); ok {
		t.Fatal("memory kept although every exit dropped")
	}
}
