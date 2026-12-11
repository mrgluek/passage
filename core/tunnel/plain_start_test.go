package tunnel

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// plainStartTunnel serves every direct dial with a fake mail server.
func plainStartTunnel(t *testing.T, mode string, withTunnel bool, serve func(net.Conn)) *Tunnel {
	t.Helper()
	shortStalls(t)
	direct := func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() { defer b.Close(); serve(b) }()
		return a, nil
	}
	var tun dialFunc
	if withTunnel {
		tun = func(context.Context, string, string) (net.Conn, error) { return nil, io.EOF }
	}
	tt := newTestTunnel(t, ModeAuto, direct, tun)
	tt.ways[RouteSmart] = way{direct, time.Second}
	if mode == "smart" {
		tt.mu.Lock()
		tt.relayLocked("relay.example.org").route = RouteSmart
		tt.mu.Unlock()
	}
	return tt
}

// startTLSClient: greeting, STARTTLS, answer, then a ClientHello-like write.
func startTLSClient(t *testing.T, tt *Tunnel, target string) net.Conn {
	t.Helper()
	c, code := socksConnect(t, tt.Addr(), "u", "p", target)
	if code != repSucceeded {
		t.Fatal(code)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 64)
	if _, err := c.Read(buf); err != nil {
		t.Fatal(err)
	}
	c.Write([]byte("a STARTTLS\r\n"))
	if _, err := c.Read(buf); err != nil {
		t.Fatal(err)
	}
	c.Write([]byte{0x16, 3, 1, 0, 5, 1, 0, 0, 1, 0})
	return c
}

func relayRoute(tt *Tunnel) (Route, string) {
	tt.mu.Lock()
	defer tt.mu.Unlock()
	g := tt.relays["relay.example.org"]
	return g.route, g.lastDirectResult.Outcome
}

func cutServer(mode string) func(net.Conn) {
	return func(b net.Conn) {
		buf := make([]byte, 64)
		b.Write([]byte("* OK ready\r\n"))
		b.Read(buf)
		b.Write([]byte("a OK begin TLS\r\n"))
		b.Read(buf)
		if mode == "silent" {
			io.Copy(io.Discard, b)
		}
		time.Sleep(20 * time.Millisecond) // net.Pipe is synchronous: let the proxy finish its write
	}
}

func waitRoute(tt *Tunnel, want Route) bool {
	for range 100 {
		if r, _ := relayRoute(tt); r == want {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

func TestPlainStartCutMovesToTunnel(t *testing.T) {
	for _, port := range []string{"143", "587", "25"} {
		for _, mode := range []string{"direct", "smart"} {
			for _, cut := range []string{"reset", "silent"} {
				t.Run(port+"/"+mode+"/"+cut, func(t *testing.T) {
					tt := plainStartTunnel(t, mode, true, cutServer(cut))
					for range 2 {
						c := startTLSClient(t, tt, "relay.example.org:"+port)
						c.Read(make([]byte, 1)) // returns when the connection is cut
					}
					if !waitRoute(tt, RouteTunnel) {
						r, _ := relayRoute(tt)
						t.Fatal("route", r)
					}
					if _, outcome := relayRoute(tt); outcome == "ok" {
						t.Fatal("greeting counted as ok")
					}
					found := false
					for _, e := range tt.Status(100).Events {
						found = found || strings.Contains(e.Msg, "plain-start TLS port cut after the greeting, moving to the tunnel")
					}
					if !found {
						t.Fatal("no log line")
					}
				})
			}
		}
	}
}

func TestPlainStartWithoutTunnelKeepsOldMove(t *testing.T) {
	// No tunnel: the move is the one made before this rule (smart here).
	tt := plainStartTunnel(t, "direct", false, cutServer("reset"))
	for range 2 {
		c := startTLSClient(t, tt, "relay.example.org:143")
		c.Read(make([]byte, 1))
	}
	if !waitRoute(tt, RouteSmart) {
		t.Fatal("route is not smart")
	}
}

func TestPlainStartTLSRecordKeepsDirect(t *testing.T) {
	tt := plainStartTunnel(t, "direct", true, func(b net.Conn) {
		buf := make([]byte, 64)
		b.Write([]byte("* OK ready\r\n"))
		b.Read(buf)
		b.Write([]byte("a OK begin TLS\r\n"))
		b.Read(buf)
		time.Sleep(20 * time.Millisecond) // net.Pipe is synchronous: let the proxy finish its write
		b.Write([]byte{0x16, 3, 3, 0, 4, 2, 0, 0, 0})
		io.Copy(io.Discard, b)
	})
	for range 3 {
		c := startTLSClient(t, tt, "relay.example.org:143")
		c.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := c.Read(make([]byte, 1)); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(200 * time.Millisecond)
	if r, outcome := relayRoute(tt); r != RouteDirect || outcome != "ok" {
		t.Fatal(r, outcome)
	}
}

func TestPlainStartOKAfterOpenTime(t *testing.T) {
	old := plainStartOKDelay
	plainStartOKDelay = 100 * time.Millisecond
	t.Cleanup(func() { plainStartOKDelay = old })
	tt := plainStartTunnel(t, "direct", true, func(b net.Conn) {
		b.Write([]byte("* OK ready\r\n"))
		io.Copy(io.Discard, b)
	})
	c, code := socksConnect(t, tt.Addr(), "u", "p", "relay.example.org:143")
	if code != repSucceeded {
		t.Fatal(code)
	}
	defer c.Close()
	c.Read(make([]byte, 64))
	if _, outcome := relayRoute(tt); outcome == "ok" {
		t.Fatal("ok at the greeting")
	}
	time.Sleep(300 * time.Millisecond)
	if _, outcome := relayRoute(tt); outcome != "ok" {
		t.Fatal("not ok after staying open", outcome)
	}
}

func TestImplicitTLSPortsCountOkAtFirstByte(t *testing.T) {
	for _, port := range []string{"993", "465", "443"} {
		t.Run(port, func(t *testing.T) {
			tt := plainStartTunnel(t, "direct", true, func(b net.Conn) {
				b.Write([]byte("* OK ready\r\n"))
				io.Copy(io.Discard, b)
			})
			c, code := socksConnect(t, tt.Addr(), "u", "p", "relay.example.org:"+port)
			if code != repSucceeded {
				t.Fatal(code)
			}
			defer c.Close()
			c.Read(make([]byte, 64))
			time.Sleep(50 * time.Millisecond)
			if _, outcome := relayRoute(tt); outcome != "ok" {
				t.Fatal("outcome", outcome)
			}
		})
	}
}
