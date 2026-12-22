package tunnel

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"syscall"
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

// closingListener accepts, counts and closes: an address that does not serve.
func closingListener(t *testing.T, addr string) (string, *atomic.Int64, error) {
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		return "", nil, err
	}
	t.Cleanup(func() { ln.Close() })
	n := new(atomic.Int64)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n.Add(1)
			c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return port, n, nil
}

func useAltPort(t *testing.T, port string) {
	old := guessAltPort
	guessAltPort = port
	t.Cleanup(func() { guessAltPort = old })
}

// A udp offer only: the offered port does not serve tcp, so the other port is
// tried, over tcp and then tls.
func TestTURNGuessesTheOtherPort(t *testing.T) {
	cert := httptest.NewUnstartedServer(nil)
	cert.StartTLS()
	defer cert.Close()
	pool := x509.NewCertPool()
	pool.AddCert(cert.Certificate())
	old := probeRoots
	probeRoots = pool
	defer func() { probeRoots = old }()

	for _, over := range []string{"tcp", "tls"} {
		t.Run(over, func(t *testing.T) {
			env := fallbackFixture(t, "", false)
			e := env.client.turnV2.entries[0]
			var port string
			if over == "tcp" {
				ln, err := net.Listen("tcp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				env.conns = serveStreamTURN(t, env.stream, ln)
				_, port, _ = net.SplitHostPort(ln.Addr().String())
			} else {
				addr, conns := serveTLSTURN(t, env.stream, cert.TLS.Clone())
				env.conns = conns
				_, port, _ = net.SplitHostPort(addr)
				e.sni = "example.com"
			}
			useAltPort(t, port)
			env.srv.mute.Store(true)
			env.carries(t)
			p := env.provider()
			// The offered port refuses; with tls, tcp on the other port does too.
			refused := 1
			if over == "tls" {
				refused = 2
			}
			if p.Preferred != over || !p.PreferredAltPort || p.GuessesRefused != refused {
				t.Fatalf("%+v", p)
			}
			if n := env.fetches.calls.Load(); n != 1 {
				t.Fatalf("%d fetches", n)
			}
		})
	}
}

// Nothing serves at any guess: each address is tried once, then udp as before.
func TestTURNGuessesAreBounded(t *testing.T) {
	env := fallbackFixture(t, "", false)
	_, udpPort, _ := net.SplitHostPort(env.relay)
	_, onOffered, err := closingListener(t, "127.0.0.1:"+udpPort)
	if err != nil {
		t.Skip("the relay's port is taken for tcp: ", err)
	}
	alt, onAlt, err := closingListener(t, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	useAltPort(t, alt)
	env.srv.mute.Store(true)
	for deadline := time.Now().Add(45 * time.Second); env.provider().FailedRounds == 0 && time.Now().Before(deadline); {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		env.client.DialContext(ctx, "tcp", "mail.example.org:443")
		cancel()
		time.Sleep(100 * time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	env.client.DialContext(ctx, "tcp", "mail.example.org:443") // after the round
	p := env.provider()
	if p.FailedRounds != 1 || p.GuessesRefused != 3 || p.Preferred != "" {
		t.Fatalf("%+v", p)
	}
	if onOffered.Load() != 1 || onAlt.Load() != 2 {
		t.Fatalf("%d attempts on the offered port, %d on the other", onOffered.Load(), onAlt.Load())
	}
	if n := env.fetches.calls.Load(); n != 1 {
		t.Fatalf("%d fetches", n)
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
	c.died(rungUDP, faultNoData, now)
	c.died(rungUDP, faultNoData, now.Add(fallbackWindow+time.Second))
	for range 5 {
		c.died(rungUDP, faultAuth, now)
		c.died(rungUDP, faultAllocateRefused, now)
		c.died(rungUDP, faultStopped, now)
	}
	if c.switches != 0 {
		t.Fatalf("%d switches", c.switches)
	}
	// Other paths carry data: one dead path, or many, change nothing.
	c.heard(rungUDP, now)
	c.died(rungUDP, faultNoData, now)
	c.died(rungUDP, faultNoData, now.Add(time.Second))
	if c.switches != 0 {
		t.Fatal("switched with healthy paths")
	}
	// Data between two deaths starts the count again.
	at := now.Add(time.Hour)
	c.died(rungUDP, faultNoData, at)
	c.answered(rungUDP, at.Add(time.Second))
	c.died(rungUDP, faultNoData, at.Add(30*time.Second))
	if c.switches != 0 {
		t.Fatal("switched after data")
	}

	// udp, tcp, tls, then the normal order with a growing pause.
	c = choice()
	at = now
	twice := func(tr rung) {
		c.died(tr, faultNoData, at)
		c.died(tr, faultNoData, at.Add(time.Second))
	}
	wait := fallbackBackoffMin
	for round := 1; round <= 8; round++ {
		c.order(all, 1, at)
		twice(rungUDP)
		if a := first(c, all, 1, at); a.uri != tcp || !a.probing {
			t.Fatalf("round %d: %+v", round, a)
		}
		twice(rungTCP)
		if a := first(c, all, 1, at); a.uri != tls {
			t.Fatalf("round %d: %+v", round, a)
		}
		twice(rungTLS)
		if a := first(c, all, 1, at); a.uri != udp || c.failedRounds != round {
			t.Fatalf("round %d: %+v, %d rounds", round, a, c.failedRounds)
		}
		if got := c.holdUntil.Sub(at.Add(time.Second)); got != min(wait, fallbackBackoffMax) {
			t.Fatalf("round %d: pause %v", round, got)
		}
		n := c.switches
		twice(rungUDP) // inside the pause
		if c.switches != n {
			t.Fatal("switched during the pause")
		}
		at, wait = c.holdUntil.Add(time.Second), wait*2
	}

	// A tcp address that answered while udp is preferred moves nothing.
	c = choice()
	c.order(all, 1, now)
	c.answered(rungTCP, now)
	if a := first(c, all, 1, now); a.uri != udp {
		t.Fatalf("%+v", a)
	}

	// A transport that carried data is kept, then udp again.
	c = choice()
	c.order(all, 1, now)
	c.died(rungUDP, faultNoData, now)
	c.died(rungUDP, faultNoData, now)
	c.answered(rungTCP, now)
	if a := first(c, all, 1, now.Add(fallbackKeep-time.Minute)); a.uri != tcp || a.probing {
		t.Fatalf("%+v", a)
	}
	if a := first(c, all, 1, now.Add(fallbackKeep)); a.uri != udp {
		t.Fatalf("%+v", a)
	}

	// Udp only: the same host over tcp on its port, then tcp and tls on the
	// other port, then udp again. What did not open is not tried again with
	// the same credentials.
	c = choice()
	only := []string{udp}
	guesses := []string{"turn:192.0.2.1:3478?transport=tcp", "turn:192.0.2.1:443?transport=tcp", "turns:192.0.2.1:443"}
	c.order(only, 1, now)
	c.died(rungUDP, faultNoData, now)
	c.died(rungUDP, faultNoData, now)
	for i, want := range guesses {
		list := c.order(only, 1, now)
		if len(list) != 2 || list[0].uri != want || !list[0].guessed || list[1].uri != udp {
			t.Fatalf("guess %d: %+v", i, list)
		}
		c.guessFailed(list[0].rung, faultNetwork, now)
	}
	var st TURNProviderStats
	c.report(&st)
	if st.Preferred != "" || st.GuessesRefused != 3 || st.FailedRounds != 1 || st.Switches != 3 {
		t.Fatalf("%+v", st)
	}
	later := now.Add(time.Hour)
	for range 3 {
		c.order(only, 1, later)
		c.died(rungUDP, faultNoData, later)
		c.died(rungUDP, faultNoData, later)
		if list := c.order(only, 1, later); len(list) != 1 || list[0].guessed {
			t.Fatalf("guessed again: %+v", list)
		}
		later = later.Add(time.Hour)
	}
	c.order(only, 2, later)
	c.died(rungUDP, faultNoData, later)
	c.died(rungUDP, faultNoData, later)
	if a := first(c, only, 2, later); !a.guessed || a.uri != guesses[0] {
		t.Fatalf("new credentials: %+v", a)
	}
	// A guess that opens and passes no data leads to the next one too.
	c = choice()
	c.order(only, 1, now)
	for _, r := range []rung{rungUDP, rungTCP, rungTCPAlt} {
		c.died(r, faultNoData, now)
		c.died(r, faultNoData, now)
	}
	c.order(only, 1, now)
	st = TURNProviderStats{}
	c.report(&st)
	if st.Preferred != "tls" || !st.PreferredAltPort || st.GuessesRefused != 0 {
		t.Fatalf("%+v", st)
	}
	// A udp relay already on the other port is not tried there over tcp twice.
	c = choice()
	high := []string{"turn:192.0.2.1:443"}
	c.order(high, 1, now)
	c.died(rungUDP, faultNoData, now)
	c.died(rungUDP, faultNoData, now)
	c.guessFailed(rungTCP, faultNetwork, now)
	if a := first(c, high, 1, now); a.uri != "turns:192.0.2.1:443" {
		t.Fatalf("%+v", a)
	}
	// No guess while the provider offers tls.
	c = choice()
	c.order([]string{udp, tls}, 1, now)
	c.died(rungUDP, faultOpenTimeout, now)
	c.died(rungUDP, faultOpenTimeout, now)
	if list := c.order([]string{udp, tls}, 1, now); len(list) != 2 || list[0].uri != tls {
		t.Fatalf("%+v", list)
	}
}

// blockedUDP gives the route one udp address where nothing gets through,
// "silent" or "refused", while tcp on the same port works.
func blockedUDP(t *testing.T, env *fallbackEnv, mode string) {
	t.Helper()
	hole, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(hole.LocalAddr().String())
	if mode == "refused" {
		hole.Close()
	} else {
		t.Cleanup(func() { hole.Close() })
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:"+port)
	if err != nil {
		t.Skip("the port is taken for tcp: ", err)
	}
	env.conns = serveStreamTURN(t, env.stream, ln)
	user, pass := turnSecretCredentials(turnTestSecret, time.Now().Add(2*time.Hour))
	env.fetches.result = func(int64) (Credentials, error) {
		return Credentials{Relays: []string{"turn:turn.example.com:" + port}, Username: user, Credential: pass}, nil
	}
}

func dialFallback(env *fallbackEnv, wait time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	return env.client.DialContext(ctx, "tcp", "mail.example.org:443")
}

// A sole udp address that does not open is tried twice at once, and the same
// dial goes on to tcp: no wait for the relay cooldown or a second dial.
func TestTURNSoleBlockedUDPSwitchesWithinOneDial(t *testing.T) {
	// Two attempts of 6 s at most: not every system reports a closed udp port,
	// and then it is as silent as a blocked one.
	const limit = 17 * time.Second
	for _, mode := range []string{"silent", "refused"} {
		t.Run(mode, func(t *testing.T) {
			env := fallbackFixture(t, "", false)
			blockedUDP(t, env, mode)
			start := time.Now()
			conn, err := dialFallback(env, 30*time.Second)
			took := time.Since(start)
			if err != nil {
				t.Fatalf("%v after %v: %+v", err, took, env.provider())
			}
			defer conn.Close()
			t.Logf("carried after %v", took.Round(100*time.Millisecond))
			s := env.client.turnV2.snapshot("r", time.Now())
			if p := s.Providers[0]; took > limit || p.Preferred != "tcp" || p.Switches != 1 || s.Transports["udp"].DiedEarly != 2 {
				t.Fatalf("after %v: %+v %+v", took, p, s.Transports)
			}
			if n := env.fetches.calls.Load(); n != 1 {
				t.Fatalf("%d fetches", n)
			}
		})
	}
}

// A caller that has no time for the second attempt makes it in its next dial,
// which the relay cooldown does not delay.
func TestTURNSoleBlockedUDPWithShortDials(t *testing.T) {
	env := fallbackFixture(t, "", false)
	blockedUDP(t, env, "silent")
	start := time.Now()
	if conn, err := dialFallback(env, 8*time.Second); err == nil {
		conn.Close()
		t.Fatal("a dial with no time for a second attempt succeeded")
	}
	time.Sleep(turnV2RetryEvery + 500*time.Millisecond) // the provider's own hold
	conn, err := dialFallback(env, 8*time.Second)
	if err != nil {
		t.Fatalf("second dial: %v %+v", err, env.provider())
	}
	defer conn.Close()
	t.Logf("carried after %v, two dials of 8 s", time.Since(start).Round(100*time.Millisecond))
	if p := env.provider(); p.Preferred != "tcp" || p.Switches != 1 {
		t.Fatalf("%+v", p)
	}
}

func TestTURNPinnedSoleAddressIsNotRetried(t *testing.T) {
	env := fallbackFixture(t, "", false)
	blockedUDP(t, env, "refused")
	env.client.turnV2.entries[0].choice = newTransportChoice(links.ProviderEntry{Cfg: map[string]string{"relay_transport": "udp"}})
	if conn, err := dialFallback(env, 10*time.Second); err == nil {
		conn.Close()
		t.Fatal("dial over a refused address")
	}
	s := env.client.turnV2.snapshot("r", time.Now())
	if s.Transports["udp"].DiedEarly != 1 || s.Providers[0].Switches != 0 || env.conns.Load() != 0 {
		t.Fatalf("%+v %+v", s.Providers[0], s.Transports)
	}
}

// While names do not resolve there is no network: nothing is held against a
// transport, and udp is used again when it returns.
func TestTURNNetworkOutageIsNoEvidence(t *testing.T) {
	env := fallbackFixture(t, "tcp", false)
	e := env.client.turnV2.entries[0]
	address := e.dialIP
	e.dialIP = "outage.invalid"
	ready := func() {
		e.mu.Lock()
		clear(e.cooldown)
		e.fails, e.holdOff = 0, time.Time{}
		e.mu.Unlock()
	}
	for range 3 * fallbackDeaths {
		ready()
		if conn, err := dialFallback(env, 10*time.Second); err == nil {
			conn.Close()
			t.Fatal("dial without a network")
		}
	}
	if p := env.provider(); p.Switches != 0 || p.Preferred != "" || p.GuessesRefused != 0 {
		t.Fatalf("%+v", p)
	}
	e.dialIP = address
	ready()
	env.carries(t)
	if p := env.provider(); p.Switches != 0 || env.conns.Load() != 0 {
		t.Fatalf("%+v, %d stream connections", p, env.conns.Load())
	}
}

func TestNoNetworkErrors(t *testing.T) {
	dial := func(errno syscall.Errno) error {
		return &net.OpError{Op: "dial", Net: "udp", Err: os.NewSyscallError("connect", errno)}
	}
	for _, err := range []error{dial(syscall.ENETUNREACH), dial(syscall.ENETDOWN), dial(syscall.EADDRNOTAVAIL),
		&net.OpError{Op: "dial", Net: "udp", Err: &net.DNSError{Err: "no such host", Name: "turn.example.com"}}} {
		if !noNetwork(err) {
			t.Errorf("%v counts against a transport", err)
		}
	}
	// A block in the way of one transport does count.
	for _, err := range []error{dial(syscall.EHOSTUNREACH), dial(syscall.ECONNREFUSED), errTURNTimeout, io.EOF} {
		if noNetwork(err) {
			t.Errorf("%v taken for no network", err)
		}
	}
}

func TestTransportChoiceSparseAndSilent(t *testing.T) {
	const udp, tcp = "turn:192.0.2.1:3478", "turn:192.0.2.1:3478?transport=tcp"
	both := []string{udp, tcp}
	now := time.Now()
	lead := func(c *transportChoice, at time.Time) string { return c.order(both, 1, at)[0].uri }

	// Attempts minutes apart, as when another route usually wins.
	for _, apart := range []time.Duration{2 * time.Minute, 5 * time.Minute, fallbackWindow} {
		c := &transportChoice{}
		c.order(both, 1, now)
		c.died(rungUDP, faultNoData, now)
		c.died(rungUDP, faultNoData, now.Add(apart))
		if got := lead(c, now.Add(apart)); got != tcp {
			t.Fatalf("%v apart: %s", apart, got)
		}
	}
	c := &transportChoice{}
	c.order(both, 1, now)
	c.died(rungUDP, faultNoData, now)
	c.died(rungUDP, faultNoData, now.Add(fallbackWindow+time.Second))
	if got := lead(c, now.Add(fallbackWindow+time.Second)); got != udp {
		t.Fatalf("too far apart: %s", got)
	}

	// Addresses that did not open may mean the network was down: a step that
	// has carried nothing is preferred for a short while only.
	c = &transportChoice{}
	c.order(both, 1, now)
	c.died(rungUDP, faultOpenTimeout, now)
	c.died(rungUDP, faultOpenTimeout, now)
	if got := lead(c, now.Add(fallbackUnproven-time.Second)); got != tcp {
		t.Fatalf("at once: %s", got)
	}
	later := now.Add(fallbackUnproven)
	if got := lead(c, later); got != udp {
		t.Fatalf("unproven for %v: %s", fallbackUnproven, got)
	}
	c.died(rungUDP, faultOpenTimeout, later) // still blocked: one is enough
	if got := lead(c, later); got != tcp {
		t.Fatalf("still blocked: %s", got)
	}
	c.answered(rungTCP, later)
	if got := lead(c, later.Add(time.Hour)); got != tcp {
		t.Fatalf("proven: %s", got)
	}

	// A guess that met silence is not remembered as refused.
	c = &transportChoice{}
	only := []string{udp}
	c.order(only, 1, now)
	c.died(rungUDP, faultOpenTimeout, now)
	c.died(rungUDP, faultOpenTimeout, now)
	c.order(only, 1, now)
	c.guessFailed(rungTCP, faultOpenTimeout, now)
	var st TURNProviderStats
	c.report(&st)
	if st.GuessesRefused != 0 || st.Switches != 2 {
		t.Fatalf("%+v", st)
	}
}
