package tunnel

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

// inTrial puts the relay on the tunnel with its direct hold ready for a trial,
// and a tunnel that can be dialed, so the next connection is the trial.
func inTrial(tt *Tunnel) (*group, *hold) {
	tt.ways[RouteTunnel] = way{dial: func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		go io.Copy(io.Discard, b)
		return a, nil
	}, timeout: time.Second}
	g := relayGroup(tt)
	tt.mu.Lock()
	defer tt.mu.Unlock()
	g.route = RouteTunnel
	h := &hold{}
	h.enterHeld(time.Now())
	h.state, h.until, h.trialUntil = Trial, time.Time{}, time.Now().Add(time.Hour)
	g.stalls[RouteDirect] = h
	return g, h
}

func relayGroup(tt *Tunnel) *group {
	tt.mu.Lock()
	defer tt.mu.Unlock()
	return tt.relayLocked("relay.example.org")
}

// A trial connection on a plain-start port does not pass at the greeting: a
// cut before TLS fails the trial and the relay stays on the tunnel.
func TestPlainStartTrialIsNotPassedByTheGreeting(t *testing.T) {
	tt := plainStartTunnel(t, "direct", true, cutServer("reset"))
	g, h := inTrial(tt)
	c := startTLSClient(t, tt, "relay.example.org:143")
	c.Read(make([]byte, 1)) // returns when the connection is cut
	time.Sleep(200 * time.Millisecond)
	tt.mu.Lock()
	defer tt.mu.Unlock()
	if g.route != RouteTunnel || h.state == Open {
		t.Fatalf("route %v, hold %v: the greeting passed the trial", g.route, h.state)
	}
}

// A trial that reaches TLS still passes.
func TestPlainStartTrialPassesAtTheTLSRecord(t *testing.T) {
	tt := plainStartTunnel(t, "direct", true, func(b net.Conn) {
		buf := make([]byte, 64)
		b.Write([]byte("* OK ready\r\n"))
		b.Read(buf)
		b.Write([]byte("a OK begin TLS\r\n"))
		b.Read(buf)
		time.Sleep(20 * time.Millisecond)
		b.Write([]byte{0x16, 3, 3, 0, 4, 2, 0, 0, 0})
		io.Copy(io.Discard, b)
	})
	g, _ := inTrial(tt)
	c := startTLSClient(t, tt, "relay.example.org:143")
	c.SetReadDeadline(time.Now().Add(time.Second))
	c.Read(make([]byte, 1))
	time.Sleep(200 * time.Millisecond)
	tt.mu.Lock()
	route := g.route
	tt.mu.Unlock()
	if route != RouteDirect {
		dumpEvents(t, tt)
		t.Fatalf("route %v: a trial that reached TLS did not pass", route)
	}
}

// Short clean plaintext sessions are not cuts, whoever closes first.
func TestPlainStartShortCleanSessionsAreNotCuts(t *testing.T) {
	for name, serverCloses := range map[string]bool{"client closes": false, "server closes after the last reply": true} {
		t.Run(name, func(t *testing.T) {
			tt := plainStartTunnel(t, "direct", true, func(b net.Conn) {
				buf := make([]byte, 64)
				b.Write([]byte("* OK ready\r\n"))
				b.Read(buf)                       // EHLO
				time.Sleep(20 * time.Millisecond) // net.Pipe is synchronous: let the proxy finish its write
				b.Write([]byte("250 ok\r\n"))
				b.Read(buf) // QUIT
				time.Sleep(20 * time.Millisecond)
				b.Write([]byte("221 bye\r\n"))
				if !serverCloses {
					io.Copy(io.Discard, b)
				}
			})
			for range 3 {
				c, code := socksConnect(t, tt.Addr(), "u", "p", "relay.example.org:587")
				if code != repSucceeded {
					t.Fatal(code)
				}
				c.SetDeadline(time.Now().Add(5 * time.Second))
				buf := make([]byte, 64)
				c.Read(buf)
				c.Write([]byte("EHLO x\r\n"))
				c.Read(buf)
				c.Write([]byte("QUIT\r\n"))
				c.Read(buf)
				c.Close()
			}
			time.Sleep(200 * time.Millisecond)
			if r, _ := relayRoute(tt); r != RouteDirect {
				t.Fatalf("route %v after short clean sessions", r)
			}
		})
	}
}

// Connections the router itself closes (a route change) are not cuts.
func TestPlainStartRouterTeardownIsNotACut(t *testing.T) {
	tt := plainStartTunnel(t, "direct", true, func(b net.Conn) {
		buf := make([]byte, 64)
		b.Write([]byte("* OK ready\r\n"))
		b.Read(buf)
		b.Write([]byte("a OK begin TLS\r\n"))
		b.Read(buf)
		io.Copy(io.Discard, b)
	})
	setStalls(t, 5*time.Second, 5*time.Second) // no reply to the hello is expected here
	for range 3 {
		startTLSClient(t, tt, "relay.example.org:143")
	}
	time.Sleep(100 * time.Millisecond)
	g := relayGroup(tt)
	tt.mu.Lock()
	tt.setRouteLocked(g, RouteTunnel, "test") // closes the direct connections
	tt.mu.Unlock()
	time.Sleep(300 * time.Millisecond)
	tt.mu.Lock()
	defer tt.mu.Unlock()
	if n := tt.stats[RouteDirect].Stalls; n != 0 {
		t.Fatalf("%d stalls counted for connections the router closed", n)
	}
}

// Nothing received is not "working", however long the connection is open.
func TestPlainStartSilentServerIsNeverOk(t *testing.T) {
	old := plainStartOKDelay
	plainStartOKDelay = 80 * time.Millisecond
	t.Cleanup(func() { plainStartOKDelay = old })
	tt := plainStartTunnel(t, "direct", true, func(b net.Conn) { io.Copy(io.Discard, b) })
	c, code := socksConnect(t, tt.Addr(), "u", "p", "relay.example.org:143")
	if code != repSucceeded {
		t.Fatal(code)
	}
	defer c.Close()
	time.Sleep(400 * time.Millisecond)
	if _, outcome := relayRoute(tt); outcome == "ok" {
		t.Fatal("ok with no byte from the server")
	}
}

// A command in flight at the open-time check does not leave the connection
// unconfirmed: the check runs again once the reply has come.
func TestPlainStartOKFollowsAReplyInFlightAtTheCheck(t *testing.T) {
	old, oldRe := plainStartOKDelay, plainStartRecheck
	plainStartOKDelay, plainStartRecheck = 100*time.Millisecond, 30*time.Millisecond
	t.Cleanup(func() { plainStartOKDelay, plainStartRecheck = old, oldRe })
	tt := plainStartTunnel(t, "direct", true, func(b net.Conn) {
		buf := make([]byte, 64)
		b.Write([]byte("* OK ready\r\n"))
		b.Read(buf)
		time.Sleep(150 * time.Millisecond) // answers after the check
		b.Write([]byte("a OK\r\n"))
		io.Copy(io.Discard, b)
	})
	setStalls(t, 600*time.Millisecond, 600*time.Millisecond)
	c, code := socksConnect(t, tt.Addr(), "u", "p", "relay.example.org:143")
	if code != repSucceeded {
		t.Fatal(code)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 64)
	c.Read(buf)
	time.Sleep(60 * time.Millisecond)
	c.Write([]byte("a NOOP\r\n")) // in flight when the check fires
	c.Read(buf)
	time.Sleep(300 * time.Millisecond)
	if _, outcome := relayRoute(tt); outcome != "ok" {
		t.Fatal("not ok after the reply", outcome)
	}
}

// After a cut moved the relay off direct, smart does not pull it back while
// direct is held.
func TestPlainStartCutKeepsSmartOutWhileDirectIsHeld(t *testing.T) {
	tt := plainStartTunnel(t, "direct", true, cutServer("reset"))
	for range 2 {
		c := startTLSClient(t, tt, "relay.example.org:143")
		c.Read(make([]byte, 1))
	}
	if !waitRoute(tt, RouteTunnel) {
		t.Fatal("not on the tunnel")
	}
	g := relayGroup(tt)
	tt.mu.Lock()
	defer tt.mu.Unlock()
	if !tt.groupStalledLocked(g, RouteSmart) {
		t.Fatal("smart is eligible right after the plain-start cut")
	}
}

func dumpEvents(t *testing.T, tt *Tunnel) {
	for _, e := range tt.Status(50).Events {
		t.Log(e.Msg)
	}
}
