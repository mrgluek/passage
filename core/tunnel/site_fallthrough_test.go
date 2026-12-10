package tunnel

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// exit is a fake tunnel exit: it accepts the connect, reads the client's
// first flight and then drops the connection or answers.
type exit struct {
	mu     sync.Mutex
	dials  int
	hellos [][]byte
	reply  string        // empty: close without a byte
	late   bool          // write one byte, then close
	delay  time.Duration // before the drop
}

func (e *exit) dial(context.Context, string, string) (net.Conn, error) {
	e.mu.Lock()
	e.dials++
	e.mu.Unlock()
	a, b := net.Pipe()
	go func() {
		defer b.Close()
		buf := make([]byte, 64)
		n, _ := b.Read(buf)
		e.mu.Lock()
		e.hellos = append(e.hellos, append([]byte(nil), buf[:n]...))
		reply := e.reply
		e.mu.Unlock()
		time.Sleep(e.delay)
		switch {
		case e.late:
			b.Write([]byte("x"))
		case reply != "":
			b.Write([]byte(reply))
		}
	}()
	return a, nil
}

func (e *exit) count() int { e.mu.Lock(); defer e.mu.Unlock(); return e.dials }

var clientHello = []byte{0x16, 3, 1, 0, 4, 'h', 'e', 'l', 'o'}

func fallThroughTunnel(t *testing.T, mode string, sites []SiteGroup, exits ...*exit) *Tunnel {
	t.Helper()
	var d atomic.Int32
	return fallThroughTunnelDirect(t, mode, echoDialer("d:", &d), sites, exits...)
}

func fallThroughTunnelDirect(t *testing.T, mode string, direct dialFunc, sites []SiteGroup, exits ...*exit) *Tunnel {
	t.Helper()
	pool := &routePool{ipv6: make([]bool, len(exits))}
	for i, e := range exits {
		pool.clients = append(pool.clients, &poolFixture{dial: e.dial})
		pool.kinds = append(pool.kinds, "iroh")
		pool.ids = append(pool.ids, "r"+string(rune('1'+i)))
	}
	tt := newMainPortTunnel(t, mode, sites, direct, pool.DialContext)
	tt.client = pool
	return tt
}

// hello sends a TLS hello through the main port and returns what comes back.
func hello(t *testing.T, tt *Tunnel, target string) string {
	t.Helper()
	c, rep := socksConnect(t, tt.Addr(), "u", "p", target)
	defer c.Close()
	if rep != 0 {
		t.Fatalf("%s: reply %d", target, rep)
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	c.Write(clientHello)
	b, _ := io.ReadAll(c)
	return string(b)
}

var tunnelSites = []SiteGroup{{Via: "tunnel", Hosts: []string{"example.net"}}, {Via: "tunnel-only", Hosts: []string{"example.com"}}, {Via: "tunnel", Hosts: []string{"example.edu"}}}

func TestTunnelSiteFallsThroughWhenAnExitDropsAfterTheHello(t *testing.T) {
	for _, target := range []string{"example.net:443", "example.com:443"} { // tunnel, tunnel-only
		t.Run(target, func(t *testing.T) {
			r1, r2 := &exit{}, &exit{reply: "ok"}
			tt := fallThroughTunnel(t, ModeAlways, tunnelSites, r1, r2)
			if got := hello(t, tt, target); got != "ok" {
				t.Fatalf("client got %q", got)
			}
			if len(r2.hellos) != 1 || string(r2.hellos[0]) != string(clientHello) || string(r1.hellos[0]) != string(clientHello) {
				t.Fatalf("hellos: first %q, second %q", r1.hellos, r2.hellos)
			}
			// The dropped route is skipped for this host for a while, not for another.
			tt.sites.resetMemory() // no remembered winner: only the pool's mark keeps r1 away
			if got := hello(t, tt, target); got != "ok" || r1.count() != 1 {
				t.Fatalf("second connection: %q, first route dialed %d times", got, r1.count())
			}
			other := "example.edu:443" // another listed site: no memory shared
			if got := hello(t, tt, other); got != "ok" || r1.count() != 2 {
				t.Fatalf("other host: %q, first route dialed %d times", got, r1.count())
			}
			// The route is not marked failed.
			if tt.client.(*routePool).failedUntil[0].After(time.Now()) {
				t.Fatal("the dropping route was marked failed")
			}
		})
	}
}

func TestTunnelSiteDoesNotFallThroughAfterTheFirstByte(t *testing.T) {
	r1, r2 := &exit{late: true}, &exit{reply: "ok"}
	tt := fallThroughTunnel(t, ModeAlways, tunnelSites, r1, r2)
	if got := hello(t, tt, "example.net:443"); got != "x" || r2.count() != 0 {
		t.Fatalf("client got %q, second route dialed %d times", got, r2.count())
	}
}

func TestTunnelSiteFallThroughsAreCapped(t *testing.T) {
	r1, r2, r3 := &exit{}, &exit{}, &exit{}
	tt := fallThroughTunnel(t, ModeAlways, tunnelSites, r1, r2, r3)
	if n := tt.maxTunnelFallThroughs(); n != 2 {
		t.Fatalf("cap %d for 3 routes, want 2", n)
	}
	if got := hello(t, tt, "example.net:443"); got != "" {
		t.Fatalf("client got %q", got)
	}
	if r1.count() != 1 || r2.count() != 1 || r3.count() != 1 {
		t.Fatalf("dials %d %d %d, want one each", r1.count(), r2.count(), r3.count())
	}
	// The last route had no alternative: it is not marked, only the others are.
	pool := tt.client.(*routePool)
	pool.mu.Lock()
	marked := len(pool.refused)
	pool.mu.Unlock()
	if marked != 2 {
		t.Fatalf("%d routes marked, want 2", marked)
	}
}

// With one exit there is nothing to fall through to: the drop must not lock
// the destination out for the next tries.
func TestSingleExitDropIsNotMarked(t *testing.T) {
	r1 := &exit{}
	tt := fallThroughTunnel(t, ModeAlways, tunnelSites, r1)
	for i := 1; i <= 2; i++ {
		if got := hello(t, tt, "example.net:443"); got != "" || r1.count() != i {
			t.Fatalf("try %d: client got %q, exit dialed %d times", i, got, r1.count())
		}
	}
	pool := tt.client.(*routePool)
	pool.mu.Lock()
	defer pool.mu.Unlock()
	if len(pool.refused) != 0 {
		t.Fatalf("marks: %v", pool.refused)
	}
}

// The default mode: direct gets the head start, the tunnel comes after it,
// and an exit that drops there still falls through to the next one.
func TestTunnelSiteFallsThroughAfterDirectInAutoMode(t *testing.T) {
	old := siteSwitchWait
	siteSwitchWait = 300 * time.Millisecond
	t.Cleanup(func() { siteSwitchWait = old })
	silent := func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() { io.Copy(io.Discard, b); b.Close() }()
		return a, nil
	}
	for _, target := range []string{"example.net:443", "example.com:443"} {
		r1, r2 := &exit{}, &exit{reply: "ok"}
		tt := fallThroughTunnelDirect(t, ModeAuto, silent, tunnelSites, r1, r2)
		if got := hello(t, tt, target); got != "ok" || r1.count() != 1 || r2.count() != 1 {
			t.Fatalf("%s: client got %q, exits dialed %d and %d times", target, got, r1.count(), r2.count())
		}
	}
}

// The window counts from the browser's first bytes: a socket kept idle first
// does not use it up.
func TestFallThroughWindowStartsAtTheFirstRequest(t *testing.T) {
	old := siteSwitchWait
	siteSwitchWait = 200 * time.Millisecond
	t.Cleanup(func() { siteSwitchWait = old })
	r1, r2 := &exit{}, &exit{reply: "ok"}
	tt := fallThroughTunnel(t, ModeAlways, tunnelSites, r1, r2)
	c, rep := socksConnect(t, tt.Addr(), "u", "p", "example.net:443")
	if rep != 0 {
		t.Fatal(rep)
	}
	defer c.Close()
	time.Sleep(400 * time.Millisecond) // idle, longer than the window
	c.SetDeadline(time.Now().Add(10 * time.Second))
	c.Write(clientHello)
	if b, _ := io.ReadAll(c); string(b) != "ok" {
		t.Fatalf("client got %q", b)
	}
}

func TestOrdinaryTrafficKeepsItsBehaviourWhenAnExitDrops(t *testing.T) {
	r1, r2 := &exit{}, &exit{reply: "ok"}
	tt := fallThroughTunnel(t, ModeAlways, tunnelSites, r1, r2)
	if got := hello(t, tt, "unlisted.example.org:443"); got != "" || r2.count() != 0 {
		t.Fatalf("client got %q, second route dialed %d times", got, r2.count())
	}
}

func TestTunnelSiteDoesNotFallThroughAfterTheEarlyWindow(t *testing.T) {
	old := siteSwitchWait
	siteSwitchWait = 50 * time.Millisecond
	t.Cleanup(func() { siteSwitchWait = old })
	r1, r2 := &exit{delay: 300 * time.Millisecond}, &exit{reply: "ok"}
	tt := fallThroughTunnel(t, ModeAlways, tunnelSites, r1, r2)
	if got := hello(t, tt, "example.net:443"); got != "" || r2.count() != 0 {
		t.Fatalf("client got %q, second route dialed %d times", got, r2.count())
	}
}
