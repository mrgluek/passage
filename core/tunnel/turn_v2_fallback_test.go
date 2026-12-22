package tunnel

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	links "github.com/mrgluek/passage-link/link"
)

// serveStreamTURN runs a fake relay on a stream listener and counts the
// connections it got.
func serveStreamTURN(t *testing.T, srv *testTURN, ln net.Listener) *atomic.Int64 {
	t.Helper()
	t.Cleanup(func() { ln.Close() })
	n := new(atomic.Int64)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n.Add(1)
			go func() {
				defer c.Close()
				peer := srv.peer(func(b []byte) error { _, err := c.Write(b); return err })
				for {
					h := make([]byte, 4)
					if _, err := io.ReadFull(c, h); err != nil {
						return
					}
					l := int(binary.BigEndian.Uint16(h[2:]))
					if h[0]&0xc0 == 0 {
						l += 16
					}
					body := make([]byte, (l+3)&^3)
					if _, err := io.ReadFull(c, body); err != nil {
						return
					}
					peer.handle(append(h, body...))
				}
			}()
		}
	}()
	return n
}

type fallbackEnv struct {
	*v2Env
	stream  *testTURN // the relay behind the stream address
	conns   *atomic.Int64
	fetches *countingProvider
}

// fallbackFixture is a route whose udp relay is env.srv. stream is "tcp",
// "tls" or "": an offered second address. guess instead listens with tcp on
// the udp relay's port and offers nothing but udp.
func fallbackFixture(t *testing.T, stream string, guess bool) *fallbackEnv {
	t.Helper()
	var cert *httptest.Server
	if stream == "tls" {
		cert = httptest.NewUnstartedServer(nil)
		cert.StartTLS()
		pool := x509.NewCertPool()
		pool.AddCert(cert.Certificate())
		old := probeRoots
		probeRoots = pool
		t.Cleanup(func() { probeRoots = old; cert.Close() })
	}
	env := &fallbackEnv{v2Env: v2Fixture(t, v2Opts{})}
	env.stream = &testTURN{t: t, exit: env.srv.exit, maxData: turnV2MaxData}
	relays := []string{env.params.Providers[0].Relays[0]}
	_, udpPort, _ := net.SplitHostPort(env.relay)
	switch {
	case guess:
		ln, err := net.Listen("tcp4", "127.0.0.1:"+udpPort)
		if err != nil {
			t.Skip("the relay's port is taken for tcp: ", err)
		}
		env.conns = serveStreamTURN(t, env.stream, ln)
	case stream == "tcp":
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		env.conns = serveStreamTURN(t, env.stream, ln)
		_, port, _ := net.SplitHostPort(ln.Addr().String())
		relays = append(relays, "turn:turn.example.com:"+port+"?transport=tcp")
	case stream == "tls":
		addr, conns := serveTLSTURN(t, env.stream, cert.TLS.Clone())
		env.conns = conns
		relays = append(relays, "turns:"+addr)
		env.client.turnV2.entries[0].sni = "example.com"
	}
	user, pass := turnSecretCredentials(turnTestSecret, time.Now().Add(2*time.Hour))
	env.fetches = &countingProvider{kind: "secret", result: func(int64) (Credentials, error) {
		return Credentials{Relays: relays, Username: user, Credential: pass}, nil
	}}
	env.client.turnV2.entries[0].creds.p = env.fetches
	return env
}

func (e *fallbackEnv) provider() TURNProviderStats {
	return e.client.turnV2.snapshot("r", time.Now()).Providers[0]
}

// carries waits, over as many dials as it takes, for data to pass.
func (e *fallbackEnv) carries(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(40 * time.Second)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		conn, err := e.client.DialContext(ctx, "tcp", "mail.example.org:443")
		cancel()
		if err == nil {
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(20 * time.Second))
			if err := wssRoundTrip(conn, bytes.Repeat([]byte("f"), 20000)); err != nil {
				t.Fatal(err)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no data: %v %+v", err, e.provider())
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestTURNFallsBackWhenUDPPassesNoData(t *testing.T) {
	for _, c := range []struct {
		name, stream, want string
		guess              bool
	}{{"tcp", "tcp", "tcp", false}, {"tls", "tls", "tls", false}, {"tcp not offered", "", "tcp", true}} {
		t.Run(c.name, func(t *testing.T) {
			env := fallbackFixture(t, c.stream, c.guess)
			env.srv.mute.Store(true)
			env.carries(t)
			p := env.provider()
			if p.Preferred != c.want || p.Switches != 1 || p.SwitchReason != "no_data" || p.FailedRounds != 0 || env.conns.Load() == 0 {
				t.Fatalf("%+v, %d stream connections", p, env.conns.Load())
			}
			s := env.client.turnV2.snapshot("r", time.Now())
			if s.Transports[c.want].Answered < 1 || s.Transports["udp"].DiedEarly < 2 || s.Transports["udp"].Answered != 0 {
				t.Fatalf("%+v", s.Transports)
			}
			if n := env.fetches.calls.Load(); n != 1 {
				t.Fatalf("%d fetches: a switch must use the credentials it has", n)
			}
			// A new network starts over with udp.
			env.client.turnV2.entries[0].choice.reset()
			if p := env.provider(); p.Preferred != "" {
				t.Fatalf("after a network change: %+v", p)
			}
		})
	}
}

func TestTURNAllTransportsFail(t *testing.T) {
	env := fallbackFixture(t, "tcp", false)
	env.srv.mute.Store(true)
	env.stream.mute.Store(true)
	for deadline := time.Now().Add(45 * time.Second); env.provider().FailedRounds == 0 && time.Now().Before(deadline); {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		_, err := env.client.DialContext(ctx, "tcp", "mail.example.org:443")
		cancel()
		if err == nil {
			t.Fatal("dial with no data on any transport")
		}
		time.Sleep(100 * time.Millisecond)
	}
	p := env.provider()
	if p.FailedRounds != 1 || p.Preferred != "" || p.Switches != 1 {
		t.Fatalf("%+v", p)
	}
	// One round, then udp as before: no hunting between transports.
	if n := env.conns.Load(); n > 3 {
		t.Fatalf("%d stream connections", n)
	}
	if n := env.fetches.calls.Load(); n != 1 {
		t.Fatalf("%d fetches", n)
	}
}

func TestTURNPinnedTransportNeverSwitches(t *testing.T) {
	env := fallbackFixture(t, "tcp", false)
	env.client.turnV2.entries[0].choice = newTransportChoice(links.ProviderEntry{Cfg: map[string]string{"relay_transport": "udp"}})
	env.srv.mute.Store(true)
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	env.client.DialContext(ctx, "tcp", "mail.example.org:443")
	if p := env.provider(); p.Switches != 0 || p.Preferred != "" {
		t.Fatalf("%+v", p)
	}
}

func TestTURNWorkingUDPStaysOnUDP(t *testing.T) {
	env := fallbackFixture(t, "tcp", false)
	env.carries(t)
	env.carries(t)
	s := env.client.turnV2.snapshot("r", time.Now())
	if p := s.Providers[0]; p.Switches != 0 || p.Preferred != "" || env.conns.Load() != 0 || s.Transport != "udp" {
		t.Fatalf("%+v, %d stream connections, %q", p, env.conns.Load(), s.Transport)
	}
}

// A caller that gives up at once says nothing about the transport.
func TestTURNShortDeadlineIsNoEvidence(t *testing.T) {
	env := fallbackFixture(t, "tcp", false)
	env.srv.dropBind.Store(true)
	v := env.client.turnV2
	e := v.entries[0]
	creds, gen, err := e.creds.Get(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	creds.Relays = creds.Relays[:1] // the udp relay only
	for range 2 * fallbackDeaths {
		e.mu.Lock()
		clear(e.cooldown)
		e.mu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		_, _, err = v.allocate(ctx, e, creds, gen)
		cancel()
		if err == nil {
			t.Fatal("allocated without a binding")
		}
	}
	if p := env.provider(); p.Switches != 0 || v.snapshot("r", time.Now()).Deaths != nil {
		t.Fatalf("%+v", p)
	}
}

func TestTransportChoice(t *testing.T) {
	const udp, tcp, tls = "turn:192.0.2.1:3478", "turn:192.0.2.1:3478?transport=tcp", "turns:192.0.2.1:443"
	all := []string{tcp, tls, udp}
	now := time.Now()
	first := func(c *transportChoice, relays []string, gen int, at time.Time) relayAddr {
		return c.order(relays, gen, at)[0]
	}
	choice := func() *transportChoice { return &transportChoice{} }

	c := choice()
	if a := first(c, all, 1, now); a.uri != udp || a.probing {
		t.Fatalf("%+v", a)
	}
	// Two deaths far apart change nothing; neither do refusals.
	c.died(transportUDP, faultNoData, now)
	c.died(transportUDP, faultNoData, now.Add(fallbackWindow+time.Second))
	for range 5 {
		c.died(transportUDP, faultAuth, now)
		c.died(transportUDP, faultAllocateRefused, now)
		c.died(transportUDP, faultStopped, now)
	}
	if c.switches != 0 {
		t.Fatalf("%d switches", c.switches)
	}
	// Other paths carry data: one dead path, or many, change nothing.
	c.heard(transportUDP, now)
	c.died(transportUDP, faultNoData, now)
	c.died(transportUDP, faultNoData, now.Add(time.Second))
	if c.switches != 0 {
		t.Fatal("switched with healthy paths")
	}
	// Data between two deaths starts the count again.
	at := now.Add(time.Hour)
	c.died(transportUDP, faultNoData, at)
	c.answered(transportUDP, at.Add(time.Second))
	c.died(transportUDP, faultNoData, at.Add(30*time.Second))
	if c.switches != 0 {
		t.Fatal("switched after data")
	}

	// udp, tcp, tls, then the normal order with a growing pause.
	c = choice()
	at = now
	twice := func(tr relayTransport) {
		c.died(tr, faultNoData, at)
		c.died(tr, faultNoData, at.Add(time.Second))
	}
	wait := fallbackBackoffMin
	for round := 1; round <= 8; round++ {
		c.order(all, 1, at)
		twice(transportUDP)
		if a := first(c, all, 1, at); a.uri != tcp || !a.probing {
			t.Fatalf("round %d: %+v", round, a)
		}
		twice(transportTCP)
		if a := first(c, all, 1, at); a.uri != tls {
			t.Fatalf("round %d: %+v", round, a)
		}
		twice(transportTLS)
		if a := first(c, all, 1, at); a.uri != udp || c.failedRounds != round {
			t.Fatalf("round %d: %+v, %d rounds", round, a, c.failedRounds)
		}
		if got := c.holdUntil.Sub(at.Add(time.Second)); got != min(wait, fallbackBackoffMax) {
			t.Fatalf("round %d: pause %v", round, got)
		}
		n := c.switches
		twice(transportUDP) // inside the pause
		if c.switches != n {
			t.Fatal("switched during the pause")
		}
		at, wait = c.holdUntil.Add(time.Second), wait*2
	}

	// A tcp address that answered while udp is preferred moves nothing.
	c = choice()
	c.order(all, 1, now)
	c.answered(transportTCP, now)
	if a := first(c, all, 1, now); a.uri != udp {
		t.Fatalf("%+v", a)
	}

	// A transport that carried data is kept, then udp again.
	c = choice()
	c.order(all, 1, now)
	c.died(transportUDP, faultNoData, now)
	c.died(transportUDP, faultNoData, now)
	c.answered(transportTCP, now)
	if a := first(c, all, 1, now.Add(fallbackKeep-time.Minute)); a.uri != tcp || a.probing {
		t.Fatalf("%+v", a)
	}
	if a := first(c, all, 1, now.Add(fallbackKeep)); a.uri != udp {
		t.Fatalf("%+v", a)
	}

	// The guess: once refused, not again before new credentials.
	c = choice()
	only := []string{udp}
	c.order(only, 1, now)
	c.died(transportUDP, faultNoData, now)
	c.died(transportUDP, faultNoData, now)
	if a := first(c, only, 1, now); a.uri != tcp || !a.guessed {
		t.Fatalf("%+v", a)
	}
	c.guessFailed(faultNetwork, now)
	later := now.Add(time.Hour)
	for range 2 {
		c.order(only, 1, later)
		c.died(transportUDP, faultNoData, later)
		c.died(transportUDP, faultNoData, later)
		if list := c.order(only, 1, later); len(list) != 1 || list[0].guessed {
			t.Fatalf("guessed again: %+v", list)
		}
		later = later.Add(time.Hour)
	}
	c.order(only, 2, later)
	c.died(transportUDP, faultNoData, later)
	c.died(transportUDP, faultNoData, later)
	if a := first(c, only, 2, later); !a.guessed {
		t.Fatalf("new credentials: %+v", a)
	}
	// No guess while the provider offers tls.
	c = choice()
	c.order([]string{udp, tls}, 1, now)
	c.died(transportUDP, faultOpenTimeout, now)
	c.died(transportUDP, faultOpenTimeout, now)
	if list := c.order([]string{udp, tls}, 1, now); len(list) != 2 || list[0].uri != tls {
		t.Fatalf("%+v", list)
	}
}
