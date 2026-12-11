package tunnel

import (
	"context"
	"io"
	"net"
	"strings"
	"sync/atomic"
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
// cut before TLS (a reset or a silence) fails the trial, so the direct hold
// goes back to Held with its next step and the relay stays on the tunnel.
func TestPlainStartTrialIsNotPassedByTheGreeting(t *testing.T) {
	for _, cut := range []string{"reset", "silent"} {
		t.Run(cut, func(t *testing.T) {
			old, oldRe := plainStartOKDelay, plainStartRecheck
			plainStartOKDelay, plainStartRecheck = 50*time.Millisecond, 20*time.Millisecond
			t.Cleanup(func() { plainStartOKDelay, plainStartRecheck = old, oldRe })
			tt := plainStartTunnel(t, "direct", true, cutServer(cut))
			// As in production, the later stall limit is longer than the open-time check.
			setStalls(t, 40*time.Millisecond, 200*time.Millisecond)
			g, h := inTrial(tt)
			c := startTLSClient(t, tt, "relay.example.org:143")
			c.SetReadDeadline(time.Now().Add(3 * time.Second))
			c.Read(make([]byte, 1)) // returns when the connection is cut
			time.Sleep(200 * time.Millisecond)
			tt.mu.Lock()
			route, state, step := g.route, h.state, h.step
			tt.mu.Unlock()
			if route != RouteTunnel || state != Held || step != 2 {
				t.Fatalf("route %v, hold %v step %d: the trial was not failed by the cut", route, state, step)
			}
		})
	}
}

// The plain-start cut fails the trial before the connection's close releases it.
func TestPlainStartTrialIsFailedBeforeItIsReleased(t *testing.T) {
	var released atomic.Bool
	released.Store(true)
	plainCutHook = func(tc *trialConn) { released.Store(tc.trial.released.Load()) }
	t.Cleanup(func() { plainCutHook = nil })
	tt := plainStartTunnel(t, "direct", true, cutServer("reset"))
	inTrial(tt)
	c := startTLSClient(t, tt, "relay.example.org:143")
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	c.Read(make([]byte, 1))
	time.Sleep(200 * time.Millisecond)
	if released.Load() {
		t.Fatal("the trial was already released when the cut ran")
	}
}

// A silent cut counts under production-like timeouts: the stall limit is
// longer than the open-time check, so the connection is older than it.
func TestPlainStartSilentCutCountsWhenTheStallLimitIsLongerThanTheOpenCheck(t *testing.T) {
	old, oldRe := plainStartOKDelay, plainStartRecheck
	plainStartOKDelay, plainStartRecheck = 50*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { plainStartOKDelay, plainStartRecheck = old, oldRe })
	tt := plainStartTunnel(t, "direct", true, cutServer("silent"))
	setStalls(t, 40*time.Millisecond, 200*time.Millisecond)
	for range 2 {
		c := startTLSClient(t, tt, "relay.example.org:143")
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		c.Read(make([]byte, 1))
	}
	if !waitRoute(tt, RouteTunnel) {
		r, _ := relayRoute(tt)
		t.Fatal("route", r)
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

// The cut keeps smart out while direct is held or on trial, without marking
// smart itself as failed; it ends with the hold.
func TestPlainCutLastsWithTheDirectHold(t *testing.T) {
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
	if !g.plainCut || !tt.groupStalledLocked(g, RouteSmart) {
		t.Fatal("smart is eligible right after the cut")
	}
	if s := tt.routeStatsLocked(RouteSmart); s.State == routeFailed {
		t.Fatal("smart is reported as failed")
	}
	h := g.stalls[RouteDirect]
	h.until, h.trialUntil = time.Time{}, time.Now().Add(time.Hour)
	h.state = Trial
	tt.tickGroupLocked(g, time.Now())
	if h.state != Trial {
		t.Fatal("hold left the trial", h.state)
	}
	if !g.plainCut || !tt.groupStalledLocked(g, RouteSmart) {
		t.Fatal("smart is eligible during the trial")
	}
	if s := tt.routeStatsLocked(RouteSmart); s.State == routeFailed {
		t.Fatal("smart is reported as failed during the trial")
	}
	h.enterHeld(time.Now()) // a failed trial holds again
	tt.tickGroupLocked(g, time.Now())
	if !g.plainCut {
		t.Fatal("cleared after a failed trial")
	}
	h.clear()
	tt.tickGroupLocked(g, time.Now())
	if g.plainCut || tt.groupStalledLocked(g, RouteSmart) {
		t.Fatal("still barring smart after the hold ended")
	}
}

func fastPlainStart(t *testing.T) {
	t.Helper()
	old, oldRe := plainStartOKDelay, plainStartRecheck
	plainStartOKDelay, plainStartRecheck = 100*time.Millisecond, 40*time.Millisecond
	t.Cleanup(func() { plainStartOKDelay, plainStartRecheck = old, oldRe })
}

func plainStalls(t *testing.T) { setStalls(t, 80*time.Millisecond, 250*time.Millisecond) }

// A trial connection that passed at the open-time check is not killed by a
// slow reply later.
func TestPlainStartPassedTrialSurvivesASlowReply(t *testing.T) {
	fastPlainStart(t)
	tt := plainStartTunnel(t, "direct", true, func(b net.Conn) {
		buf := make([]byte, 64)
		b.Write([]byte("* OK ready\r\n"))
		b.Read(buf)
		time.Sleep(700 * time.Millisecond)
		b.Write([]byte("a OK\r\n"))
		io.Copy(io.Discard, b)
	})
	plainStalls(t)

	g, _ := inTrial(tt)
	c, code := socksConnect(t, tt.Addr(), "u", "p", "relay.example.org:143")
	if code != repSucceeded {
		t.Fatal(code)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 64)
	c.Read(buf)
	time.Sleep(250 * time.Millisecond) // the open-time check passes the trial
	tt.mu.Lock()
	route := g.route
	tt.mu.Unlock()
	if route != RouteDirect {
		t.Fatal("the trial did not pass", route)
	}
	c.Write([]byte("a SEARCH\r\n"))
	if _, err := c.Read(buf); err != nil {
		t.Fatal("slow reply killed the passed trial connection:", err)
	}
}

func noPlainCut(t *testing.T, tt *Tunnel) {
	t.Helper()
	time.Sleep(200 * time.Millisecond)
	for _, e := range tt.Status(100).Events {
		if strings.Contains(e.Msg, "plain-start TLS port cut") {
			t.Fatal("false plain-start cut:", e.Msg)
		}
	}
	g := relayGroup(tt)
	tt.mu.Lock()
	defer tt.mu.Unlock()
	if g.plainCut {
		t.Fatal("false plain-start cut")
	}
}

// A slow reply to a rolling command is not a cut after the open-time window.
func TestPlainStartSlowSearchReplyIsNoCut(t *testing.T) {
	fastPlainStart(t)
	tt := plainStartTunnel(t, "direct", true, func(b net.Conn) {
		buf := make([]byte, 64)
		b.Write([]byte("* OK ready\r\n"))
		b.Read(buf)
		time.Sleep(160 * time.Millisecond)
		b.Write([]byte("a OK\r\n"))
		b.Read(buf)
		time.Sleep(700 * time.Millisecond)
		b.Write([]byte("b OK\r\n"))
		io.Copy(io.Discard, b)
	})
	plainStalls(t)

	for range 2 {
		c, code := socksConnect(t, tt.Addr(), "u", "p", "relay.example.org:143")
		if code != repSucceeded {
			t.Fatal(code)
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 64)
		c.Read(buf)
		c.Write([]byte("a LOGIN\r\n"))
		c.Read(buf)
		c.Write([]byte("b SEARCH\r\n"))
		c.Read(buf) // the early-freeze rule may still end it, but not as a cut
		c.Close()
	}
	noPlainCut(t, tt)
}

// A slow acknowledgement after a big upload is not a cut.
func TestPlainStartSlowDataAckIsNoCut(t *testing.T) {
	fastPlainStart(t)
	const size = earlyFreezeUpload + 64<<10
	tt := plainStartTunnel(t, "direct", true, func(b net.Conn) {
		b.Write([]byte("220 ready\r\n"))
		io.CopyN(io.Discard, b, size)
		time.Sleep(700 * time.Millisecond)
		b.Write([]byte("250 OK\r\n"))
		io.Copy(io.Discard, b)
	})
	plainStalls(t)

	for range 2 {
		c, code := socksConnect(t, tt.Addr(), "u", "p", "relay.example.org:587")
		if code != repSucceeded {
			t.Fatal(code)
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 64)
		c.Read(buf)
		c.Write(make([]byte, size))
		if _, err := c.Read(buf); err != nil {
			t.Fatal("slow acknowledgement killed the upload:", err)
		}
		c.Close()
	}
	noPlainCut(t, tt)
}

// A blackholed ClientHello (the system still holds it unsent) is a cut even
// when two stall periods outlast the open window.
func TestPlainStartBlackholeWithQueuedBytesIsACut(t *testing.T) {
	fastPlainStart(t)
	old := unsentOf
	unsentOf = func(net.Conn) (int, bool) { return 300, true }
	t.Cleanup(func() { unsentOf = old })
	tt := plainStartTunnel(t, "direct", true, cutServer("silent"))
	plainStalls(t)
	for range 2 {
		c := startTLSClient(t, tt, "relay.example.org:143")
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		c.Read(make([]byte, 1))
	}
	if !waitRoute(tt, RouteTunnel) {
		r, _ := relayRoute(tt)
		t.Fatal("route", r)
	}
}
