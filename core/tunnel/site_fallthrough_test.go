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
	pool := &routePool{ipv6: make([]bool, len(exits))}
	for i, e := range exits {
		pool.clients = append(pool.clients, &poolFixture{dial: e.dial})
		pool.kinds = append(pool.kinds, "iroh")
		pool.ids = append(pool.ids, "r"+string(rune('1'+i)))
	}
	var d atomic.Int32
	tt := newMainPortTunnel(t, mode, sites, echoDialer("d:", &d), pool.DialContext)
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
	if got := hello(t, tt, "example.net:443"); got != "" {
		t.Fatalf("client got %q", got)
	}
	if r1.count() != 1 || r2.count() != 1 || r3.count() != 1 {
		t.Fatalf("dials %d %d %d, want one each", r1.count(), r2.count(), r3.count())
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
