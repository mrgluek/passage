package tunnel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	links "github.com/mrgluek/passage-link/link"
	"github.com/mrgluek/passage/core/internal/handshake"
	"github.com/mrgluek/passage/core/internal/mpath"
)

// v2Prov is one provider entry of a test route. Each gets its own fake relay.
type v2Prov struct {
	paths   int
	rateKB  int
	failing error // the provider's Fetch returns this instead of credentials
	relays  int   // fake relays offered by the provider; default 1
}

type v2Opts struct {
	loss      bool
	bindDelay time.Duration
	cloak     string
	provs     []v2Prov // default: one secret provider
	total     int      // the route's total path count
	deny      func(string) bool
	log       func(string)
	dir       string
	exit      TURNExitV2Options
	v2Only    bool // the exit serves turn-v2 on a second socket and nothing else
	exitKeys  []handshake.PrivateKey
	clientOf  links.ExitKey        // the exit_pub of the client's route
	fake      func(net.PacketConn) // serves the socket instead of an exit
	wait      time.Duration        // the exit's requestWait; zero keeps it
	require   bool                 // the exit refuses clients without the exit key
}

type v2Env struct {
	client *WSSClient
	exit   *TURNExit
	srvs   []*testTURN // one fake relay per provider
	srv    *testTURN   // the first
	params links.TURNV2Params
	relay  string // host:port of the first fake relay
	sunk   atomic.Int64
}

// v2Fixture runs an exit, one fake TURN relay per provider in front of it and
// a turn-v2 client. Everything runs on loopback; nothing leaves the machine.
func v2Fixture(t *testing.T, o v2Opts) *v2Env {
	t.Helper()
	env := &v2Env{}
	target, err := net.Listen("tcp4", "localhost:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { target.Close() })
	go func() {
		for {
			c, err := target.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	sink, err := net.Listen("tcp4", "localhost:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sink.Close() })
	go func() {
		for {
			c, err := sink.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				b := make([]byte, 32768)
				for {
					n, err := c.Read(b)
					env.sunk.Add(int64(n))
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	exit, err := NewTURNExit(wssTestKey, o.exitKeys, func(host string, port uint16) (net.Conn, byte) {
		to := target
		switch {
		case host == "mail.example.org" && port == 443:
		case host == "sink.example.org" && port == 443:
			to = sink
		default:
			return nil, 1
		}
		c, err := net.Dial("tcp", to.Addr().String())
		if err != nil {
			return nil, 2
		}
		return c, 0
	})
	if err != nil {
		t.Fatal(err)
	}
	socket, err := net.ListenPacket("udp4", "localhost:0")
	if err != nil {
		t.Fatal(err)
	}
	exit.SetV2Options(o.exit)
	if o.require {
		if err := exit.RequireExitKey(); err != nil {
			t.Fatal(err)
		}
	}
	if o.wait > 0 {
		exit.requestWait = o.wait
	}
	switch {
	case o.fake != nil:
		go o.fake(socket)
	case o.v2Only:
		go exit.ServeV2(socket)
	default:
		go exit.Serve(socket)
	}
	t.Cleanup(func() { exit.Close(); socket.Close() })
	provs := o.provs
	if len(provs) == 0 {
		provs = []v2Prov{{}}
	}
	p := links.TURNV2Params{Exit: socket.LocalAddr().String(), Key: wssTestKey, Cloak: o.cloak, Paths: uint8(o.total)}
	for _, pv := range provs {
		srv := &testTURN{t: t, exit: socket.LocalAddr(), loss: o.loss, bindDelay: o.bindDelay, maxData: turnV2MaxData, deny: o.deny}
		var uris []string
		var dialIP string
		for i := 0; i < max(pv.relays, 1); i++ {
			relay, err := net.ListenPacket("udp4", "localhost:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { relay.Close() })
			go func() {
				peers := map[string]*testTURNPeer{}
				for {
					b := make([]byte, 65536)
					n, addr, err := relay.ReadFrom(b)
					if err != nil {
						return
					}
					peer := peers[addr.String()]
					if peer == nil {
						peer = srv.peer(func(b []byte) error { _, err := relay.WriteTo(b, addr); return err })
						peers[addr.String()] = peer
					}
					peer.handle(b[:n])
				}
			}()
			host, port, _ := net.SplitHostPort(relay.LocalAddr().String())
			dialIP = host
			uris = append(uris, "turn:turn.example.com:"+port)
			if env.relay == "" {
				env.relay = relay.LocalAddr().String()
			}
		}
		p.Providers = append(p.Providers, links.ProviderEntry{Kind: "secret", Cfg: map[string]string{"secret": turnTestSecret},
			Relays: uris, DialIP: dialIP, Paths: uint8(max(pv.paths, 1)), RateKB: uint16(pv.rateKB)})
		env.srvs = append(env.srvs, srv)
	}
	client, err := NewTURNV2Client(p, o.clientOf, TURNV2Options{Log: o.log, Dir: o.dir})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	for i, pv := range provs {
		if pv.failing != nil {
			err := pv.failing
			client.turnV2.entries[i].creds.p = &countingProvider{kind: "service-guest", result: func(int64) (Credentials, error) { return Credentials{}, err }}
		}
	}
	env.client, env.exit, env.srv, env.params = client, exit, env.srvs[0], p
	return env
}

func (e *v2Env) dial(t *testing.T) net.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := e.client.DialContext(ctx, "tcp", "mail.example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

// busy keeps a stream running that sends as fast as the paths allow, so the
// transport has a backlog and opens its further paths. The returned function
// stops it.
func (e *v2Env) busy(t *testing.T) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := e.client.DialContext(ctx, "tcp", "sink.example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	stop = func() { once.Do(func() { conn.Close() }) }
	t.Cleanup(stop)
	go func() {
		chunk := bytes.Repeat([]byte("b"), 32768)
		for {
			if _, err := conn.Write(chunk); err != nil {
				return
			}
		}
	}()
	return stop
}

func (e *v2Env) sessions() int {
	e.exit.mu.Lock()
	defer e.exit.mu.Unlock()
	return len(e.exit.sessions) + e.exit.V2Stats().Sessions
}

func TestTURNV2EndToEnd(t *testing.T) {
	for _, cloak := range []string{"srtp", "none"} {
		t.Run(cloak, func(t *testing.T) {
			env := v2Fixture(t, v2Opts{cloak: cloak})
			var wg sync.WaitGroup
			for i := 0; i < 4; i++ {
				conn := env.dial(t)
				wg.Add(1)
				go func() {
					defer wg.Done()
					conn.SetDeadline(time.Now().Add(30 * time.Second))
					if err := wssRoundTrip(conn, bytes.Repeat([]byte("v2"), 32768)); err != nil {
						t.Error(err)
					}
				}()
			}
			wg.Wait()
			if env.sessions() != 1 {
				t.Fatalf("%d sessions", env.sessions())
			}
			shaped, plain := env.srv.shaped.Load(), env.srv.plain.Load()
			if cloak == "srtp" && (shaped == 0 || plain != 0) {
				t.Fatalf("relay saw %d shaped and %d plain packets", shaped, plain)
			}
			if cloak == "none" && shaped != 0 {
				t.Fatalf("relay saw %d shaped packets without a cloak", shaped)
			}
			if env.client.received() == 0 {
				t.Fatal("receive count missing")
			}
			s := env.client.turnV2.snapshot("relay2", time.Now())
			if s.Up != 1 || s.Total != 1 || s.Provider != "ok" || s.Creds != "under 5 min" || s.ResentPct > 5 || len(s.RTTms) != 1 {
				t.Fatalf("stats %+v", s)
			}
			if !strings.HasPrefix(s.Line, "relay route relay2: 1/1 paths, ") || !strings.HasSuffix(s.Line, "credentials under 5 min, provider ok") {
				t.Fatalf("line %q", s.Line)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := env.client.DialContext(ctx, "tcp", "other.example.org:443"); !errors.Is(err, errDestinationRefused) {
				t.Fatalf("policy refusal: %v", err)
			}
		})
	}
}

func TestTURNV2AndV1ShareOneExit(t *testing.T) {
	v2 := v2Fixture(t, v2Opts{})
	v1, err := NewTURNClient(links.TURNParams{Relay: v2.params.Providers[0].Relays[0], Exit: v2.params.Exit, Key: wssTestKey, Secret: turnTestSecret, DialIP: v2.params.Providers[0].DialIP}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer v1.Close()
	for name, c := range map[string]*WSSClient{"v1": v1, "v2": v2.client} {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		conn, err := c.DialContext(ctx, "tcp", "mail.example.org:443")
		cancel()
		if err != nil {
			t.Fatal(name, err)
		}
		conn.SetDeadline(time.Now().Add(20 * time.Second))
		if err := wssRoundTrip(conn, bytes.Repeat([]byte(name), 20000)); err != nil {
			t.Fatal(name, err)
		}
		conn.Close()
	}
	if v2.sessions() != 2 {
		t.Fatalf("%d sessions", v2.sessions())
	}
}

func TestTURNV2NeverExceedsItsRate(t *testing.T) {
	env := v2Fixture(t, v2Opts{provs: []v2Prov{{rateKB: 100}}})
	conn := env.dial(t)
	conn.SetDeadline(time.Now().Add(60 * time.Second))
	start := time.Now()
	before := env.srv.rx.Load()
	if err := wssRoundTrip(conn, bytes.Repeat([]byte("p"), 200*1024)); err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(start).Seconds()
	sent := float64(env.srv.rx.Load()-before) / 1024
	// 200 KB each way at 100 KB/s per direction takes at least two seconds.
	if elapsed < 1.8 {
		t.Fatalf("200 KB at 100 KB/s took %.2f s", elapsed)
	}
	if rate := sent / elapsed; rate > 100*1.1 {
		t.Fatalf("client sent %.0f KB/s through a 100 KB/s path", rate)
	}
}

func TestTURNV2LossReorderingAndDuplication(t *testing.T) {
	env := v2Fixture(t, v2Opts{loss: true})
	conn := env.dial(t)
	conn.SetDeadline(time.Now().Add(40 * time.Second))
	if err := wssRoundTrip(conn, bytes.Repeat([]byte("loss"), 25000)); err != nil {
		t.Fatal(err)
	}
	if env.client.turnV2.cur.Load().conn.Stats().Resent == 0 {
		t.Fatal("lossy relay and nothing resent")
	}
}

func TestTURNV2CredentialRefreshKeepsTheSession(t *testing.T) {
	var lines []string
	var lm sync.Mutex
	env := v2Fixture(t, v2Opts{log: func(s string) { lm.Lock(); lines = append(lines, s); lm.Unlock() }})
	clock := newFakeClock()
	clock.ns.Store(time.Now().UnixNano()) // the servers' credentials expire in real time
	v := env.client.turnV2
	v.entries[0].creds.now = clock.Now
	real := v.entries[0].creds.p
	counted := &countingProvider{kind: "secret", result: func(n int64) (Credentials, error) {
		c, err := real.Fetch(context.Background())
		if n > 1 { // new credentials, as a real refresh brings: unchanged ones do not rotate the paths
			c.Username, c.Credential = turnSecretCredentials(turnTestSecret, time.Now().Add(2*time.Hour))
		}
		return c, err
	}}
	v.entries[0].creds.p = counted
	v.ageEvery = 30 * time.Millisecond

	conn := env.dial(t)
	rounds, finish := streamLoop(conn)
	waitUntil(t, 5*time.Second, func() bool { return rounds.Load() > 5 })
	if counted.calls.Load() != 1 || env.srv.peers.Load() != 1 {
		t.Fatalf("before: %d fetches, %d allocations", counted.calls.Load(), env.srv.peers.Load())
	}
	clock.Advance(51 * time.Minute)
	waitUntil(t, 10*time.Second, func() bool { return env.srv.peers.Load() == 2 && v.live.Load() == 1 })
	mark := rounds.Load()
	waitUntil(t, 5*time.Second, func() bool { return rounds.Load() > mark+5 })
	if err := finish(); err != nil {
		t.Fatalf("stream broke during the refresh: %v", err)
	}
	if counted.calls.Load() != 2 || env.sessions() != 1 {
		t.Fatalf("after: %d fetches, %d sessions", counted.calls.Load(), env.sessions())
	}
	lm.Lock()
	defer lm.Unlock()
	if !slicesContains(lines, "credentials refreshed") {
		t.Fatalf("log %q", lines)
	}
}

// streamLoop keeps echoing small chunks over conn until finish is called,
// which returns the first error the stream gave.
func streamLoop(conn net.Conn) (rounds *atomic.Int64, finish func() error) {
	var stop atomic.Bool
	rounds = &atomic.Int64{}
	done := make(chan error, 1)
	go func() {
		chunk := bytes.Repeat([]byte("k"), 4096)
		for !stop.Load() {
			conn.SetDeadline(time.Now().Add(20 * time.Second))
			if err := wssRoundTrip(conn, chunk); err != nil {
				done <- err
				return
			}
			rounds.Add(1)
			time.Sleep(5 * time.Millisecond)
		}
		done <- nil
	}()
	return rounds, func() error { stop.Store(true); return <-done }
}

func TestTURNV2ExpiredCredentialsOnRefreshAreReplaced(t *testing.T) {
	var bad atomic.Value
	env := v2Fixture(t, v2Opts{deny: func(u string) bool { b, _ := bad.Load().(string); return u == b }})
	v := env.client.turnV2
	var first atomic.Value
	counted := &countingProvider{kind: "secret", result: func(k int64) (Credentials, error) {
		user, pass := turnSecretCredentials(turnTestSecret, time.Now().Add(time.Hour+time.Duration(k)*time.Second))
		if k == 1 {
			first.Store(user)
		}
		return Credentials{Relays: env.params.Providers[0].Relays, Username: user, Credential: pass}, nil
	}}
	v.entries[0].creds.p = counted
	v.refreshEvery = 100 * time.Millisecond
	conn := env.dial(t)
	rounds, finish := streamLoop(conn)
	waitUntil(t, 5*time.Second, func() bool { return rounds.Load() > 3 })
	bad.Store(first.Load()) // the relay stops accepting the first credentials
	waitUntil(t, 10*time.Second, func() bool { return env.srv.peers.Load() == 2 && v.live.Load() == 1 })
	mark := rounds.Load()
	waitUntil(t, 5*time.Second, func() bool { return rounds.Load() > mark+5 })
	if err := finish(); err != nil {
		t.Fatalf("stream broke: %v", err)
	}
	if counted.calls.Load() != 2 {
		t.Fatalf("%d fetches", counted.calls.Load())
	}
}

func slicesContains(list []string, s string) bool {
	for _, l := range list {
		if l == s {
			return true
		}
	}
	return false
}

func waitUntil(t *testing.T, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met in time")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestTURNV2RejectedCredentialsAreFetchedOnce(t *testing.T) {
	var bad atomic.Value
	env := v2Fixture(t, v2Opts{deny: func(u string) bool { b, _ := bad.Load().(string); return u == b }})
	var n atomic.Int64
	var alwaysBad atomic.Bool
	v := env.client.turnV2
	v.entries[0].creds.p = &countingProvider{kind: "secret", result: func(k int64) (Credentials, error) {
		n.Store(k)
		user, pass := turnSecretCredentials(turnTestSecret, time.Now().Add(time.Hour+time.Duration(k)*time.Second))
		if k == 1 || alwaysBad.Load() {
			bad.Store(user)
		}
		return Credentials{Relays: env.params.Providers[0].Relays, Username: user, Credential: pass}, nil
	}}
	conn := env.dial(t)
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	if err := wssRoundTrip(conn, []byte("after the rejection")); err != nil {
		t.Fatal(err)
	}
	if n.Load() != 2 {
		t.Fatalf("%d fetches", n.Load())
	}
	// Rejected twice in a row: the dial fails and does not loop.
	alwaysBad.Store(true)
	env.client.Close()
	c2, err := NewTURNV2Client(env.params, nil, TURNV2Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	var m atomic.Int64
	c2.turnV2.entries[0].creds.p = &countingProvider{kind: "secret", result: func(k int64) (Credentials, error) {
		m.Store(k)
		user, pass := turnSecretCredentials(turnTestSecret, time.Now().Add(time.Hour))
		bad.Store(user)
		return Credentials{Relays: env.params.Providers[0].Relays, Username: user, Credential: pass}, nil
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err = c2.DialContext(ctx, "tcp", "mail.example.org:443")
	if !errors.Is(err, errTURNAuth) {
		t.Fatalf("dial error %v", err)
	}
	if m.Load() > 2 {
		t.Fatalf("%d fetches for one dial", m.Load())
	}
}

func TestTURNV2RefusedProviderFailsDialsWithoutRetrying(t *testing.T) {
	var lines []string
	var lm sync.Mutex
	env := v2Fixture(t, v2Opts{log: func(s string) { lm.Lock(); lines = append(lines, s); lm.Unlock() }})
	v := env.client.turnV2
	counted := &countingProvider{kind: "service-guest", result: func(int64) (Credentials, error) {
		return Credentials{}, &providerError{step: "call2", class: classRefused}
	}}
	v.entries[0].creds.p = counted
	for i := 0; i < 5; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, err := env.client.DialContext(ctx, "tcp", "mail.example.org:443")
		cancel()
		if c, ok := providerClassOf(err); !ok || c != classRefused {
			t.Fatalf("dial %d: %v", i, err)
		}
	}
	if counted.calls.Load() != 1 || env.srv.peers.Load() != 0 {
		t.Fatalf("%d fetches, %d allocations", counted.calls.Load(), env.srv.peers.Load())
	}
	if s := v.snapshot("relay2", time.Now()); s.Provider != "refused" || s.Up != 0 || s.Creds != "none" {
		t.Fatalf("%+v", s)
	}
	lm.Lock()
	defer lm.Unlock()
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "relay provider refused, next try in ") {
		t.Fatalf("%q", lines)
	}
}

// capturePath records what a multipath client sends and sends nothing on.
type capturePath struct {
	out  chan []byte
	done chan struct{}
	once sync.Once
}

func (p *capturePath) Read([]byte) (int, error) { <-p.done; return 0, io.EOF }
func (p *capturePath) Write(b []byte) (int, error) {
	select {
	case p.out <- bytes.Clone(b):
	default:
	}
	return len(b), nil
}
func (p *capturePath) Close() error { p.once.Do(func() { close(p.done) }); return nil }

// signedV2Hello builds the first packet a turn-v2 client sends, so exit tests
// need no relay.
func signedV2Hello(t *testing.T, exit *TURNExit) []byte {
	t.Helper()
	p := &capturePath{out: make(chan []byte, 4), done: make(chan struct{})}
	c, err := mpath.Dial(mpath.Config{Key: exit.v2.key, Dial: func() (mpath.Path, error) { return p, nil }, Paths: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	select {
	case b := <-p.out:
		return b
	case <-time.After(5 * time.Second):
		t.Fatal("no hello packet")
	}
	return nil
}

func TestTURNExitV2Admission(t *testing.T) {
	exit, err := NewTURNExit(wssTestKey, nil, func(string, uint16) (net.Conn, byte) { return nil, 1 })
	if err != nil {
		t.Fatal(err)
	}
	defer exit.Close()
	socket, err := net.ListenPacket("udp4", "localhost:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	exit.conn = socket
	exit.v2.start(exit)
	peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}
	count := func() int { return exit.V2Stats().Sessions }

	hello := signedV2Hello(t, exit)
	if hello[0] != 3 {
		t.Fatalf("hello type %d", hello[0])
	}
	framed := newSRTPCloak(exit.v2.cloakKey).Wrap(0, hello)
	// A bad tag, a stranger's key, a v1 packet in a v2 frame and a damaged hello are all dropped.
	bad := bytes.Clone(framed)
	bad[len(bad)-1] ^= 1
	exit.v2.packet(bad, peer, socket)
	exit.v2.packet(newSRTPCloak(bytes.Repeat([]byte{1}, 32)).Wrap(0, hello), peer, socket)
	v1 := bytes.Clone(hello)
	v1[0] = 1
	exit.v2.packet(newSRTPCloak(exit.v2.cloakKey).Wrap(0, v1), peer, socket)
	exit.v2.packet(append([]byte{0x80, 100}, bytes.Repeat([]byte{0}, 80)...), peer, socket)
	damaged := bytes.Clone(hello)
	damaged[len(damaged)-1] ^= 1
	exit.v2.packet(damaged, peer, socket)
	if count() != 0 {
		t.Fatal("a session was created from a packet that is not valid")
	}
	// A hello framed by the cloak opens a session; the same hello again, even
	// from another address, is the same session, not a second one.
	exit.v2.packet(framed, peer, socket)
	if count() != 1 {
		t.Fatal("framed v2 hello rejected")
	}
	exit.v2.packet(newSRTPCloak(exit.v2.cloakKey).Wrap(1, hello), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 10}, socket)
	if count() != 1 {
		t.Fatal("replayed hello made another session")
	}
	// An unframed hello works too (cloak none), as another session.
	exit.v2.packet(signedV2Hello(t, exit), peer, socket)
	if count() != 2 {
		t.Fatalf("unframed v2 hello rejected: %d sessions", count())
	}
	// turn-v1 packets are not touched by the v2 side.
	if exit.v2.handles([]byte{1}) || exit.v2.handles([]byte{2}) || !exit.v2.handles([]byte{3}) || !exit.v2.handles([]byte{0x80}) {
		t.Fatal("packet classes")
	}
}

func TestTURNV2RoutePool(t *testing.T) {
	env := v2Fixture(t, v2Opts{})
	pr := env.params
	entry := func(kind string, cfg map[string]any) map[string]any {
		return map[string]any{"kind": kind, "cfg": cfg, "relays": []any{pr.Providers[0].Relays[0]}, "paths": 1, "dial_ip": pr.Providers[0].DialIP}
	}
	r := links.Route{ID: "relay2", Type: "turn", Wire: "turn-v2", Params: map[string]any{
		"exit": pr.Exit, "key": pr.Key,
		"providers": []any{entry("secret", map[string]any{"secret": turnTestSecret})}}}
	old := links.Route{ID: "old", Type: "turn", Wire: "turn-v1", Params: map[string]any{"relay": pr.Providers[0].Relays[0], "exit": pr.Exit, "key": pr.Key, "secret": turnTestSecret, "dial_ip": pr.Providers[0].DialIP}}
	// A provider list the app cannot run (no steps for the guest provider) leaves that route out.
	bad := links.Route{ID: "broken", Type: "turn", Wire: "turn-v2", Params: map[string]any{"exit": pr.Exit, "key": pr.Key,
		"providers": []any{entry("service-guest", map[string]any{"call1": `{"url":"https://example.org/"}`})}}}
	cfg, err := (Config{Mode: "turn", Routes: []links.Route{old, r, bad}}).Normalize()
	if err != nil {
		t.Fatal(err)
	}
	pool, err := newRoutePool(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	rp := pool.(*routePool)
	// The route with unusable provider settings is left out; the others stay.
	if len(rp.clients) != 2 || rp.ids[0] != "old" || rp.ids[1] != "relay2" {
		t.Fatalf("routes %v", rp.ids)
	}
	if rp.uses[1] != "reserve" || rp.uses[0] != "" {
		t.Fatalf("uses %q", rp.uses)
	}
	if got := []string{rp.ways()[0].name, rp.ways()[1].name}; got[0] != "old" || got[1] != "relay2" {
		t.Fatalf("both are type turn, so the ids name them: %v", got)
	}
	states := rp.states()
	if states[0].Paths != nil || states[1].Paths == nil || states[1].Paths.Provider != "none" {
		t.Fatalf("states %+v", states)
	}
	if lines := rp.turnPathLines(); len(lines) != 1 || !strings.HasPrefix(lines[0], "relay route relay2: 0/1 paths") {
		t.Fatalf("lines %q", lines)
	}
	if raw, err := json.Marshal(states[1]); err != nil || !strings.Contains(string(raw), `"paths"`) {
		t.Fatalf("json %s %v", raw, err)
	}
}

// Nothing secret reaches a log line, a status field, a report line, an
// error or a stack dump: not credentials, guest tokens, the device
// identifier, the service's address or the relay's address.
func TestTURNV2NothingSecretInLogsStatusReportsOrErrors(t *testing.T) {
	f := newFakeCallService(t)
	var lines []string
	var lm sync.Mutex
	logf := func(s string) { lm.Lock(); lines = append(lines, s); lm.Unlock() }

	dir := t.TempDir()
	env := v2Fixture(t, v2Opts{log: logf, dir: dir})
	user, pass := turnSecretCredentials(turnTestSecret, time.Now().Add(time.Hour))
	f.turnURL, f.turnUser, f.turnCred = "turn:"+env.relay, user, pass
	cfg := f.cfgNoTTL()
	prov, err := newGuestProvider(cfg, TURNV2Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	prov.client, prov.floor = f.srv.Client(), 0
	env.client.turnV2.entries[0].creds.p = prov

	conn := env.dial(t)
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	if err := wssRoundTrip(conn, bytes.Repeat([]byte("s"), 30000)); err != nil {
		t.Fatal(err)
	}

	var seen []string
	seen = append(seen, func() []string { lm.Lock(); defer lm.Unlock(); return slicesClone(lines) }()...)
	snap := env.client.turnV2.snapshot("relay2", time.Now())
	raw, _ := json.Marshal(snap)
	seen = append(seen, string(raw), snap.Line)
	// A refusal and a dead network, as errors and log lines.
	f.mu.Lock()
	f.refuseAt = "/open"
	f.mu.Unlock()
	prov.flow <- struct{}{}
	prov.flows = nil
	<-prov.flow
	_, errRefused := prov.Fetch(context.Background())
	_, _, errMgr := newCredManager(prov, logf).Get(context.Background())
	for _, err := range []error{errRefused, errMgr} {
		if err != nil {
			seen = append(seen, err.Error())
		}
	}
	lm.Lock()
	seen = append(seen, lines...)
	lm.Unlock()
	buf := make([]byte, 1<<20)
	seen = append(seen, string(buf[:runtime.Stack(buf, true)]))

	guest, _ := json.Marshal(prov.guest)
	var rec guestRecord
	json.Unmarshal(guest, &rec)
	secrets := []string{user, pass, "TOKSENTINEL", "SNSENTINEL", "SIDSENTINEL", "CALLSENTINEL", "SKSENTINEL", rec.Device,
		strings.TrimPrefix(f.srv.URL, "https://"), env.relay, "turn.example.com"}
	for _, s := range seen {
		for _, secret := range secrets {
			if secret != "" && strings.Contains(s, secret) {
				t.Fatalf("%q leaked in %.200q", secret, s)
			}
		}
	}
	if rec.Device == "" || len(seen) < 6 {
		t.Fatalf("test did not see the data it checks: device %q, %d outputs", rec.Device, len(seen))
	}
}

func slicesClone(s []string) []string { return append([]string(nil), s...) }

func TestTURNV2PathsSplitPerProvider(t *testing.T) {
	env := v2Fixture(t, v2Opts{provs: []v2Prov{{paths: 3}, {paths: 2}}})
	v := env.client.turnV2
	conn := env.dial(t)
	stopBusy := env.busy(t)
	waitUntil(t, 10*time.Second, func() bool { return v.live.Load() == 5 })
	stopBusy()
	if env.srvs[0].peers.Load() != 3 || env.srvs[1].peers.Load() != 2 {
		t.Fatalf("allocations %d and %d", env.srvs[0].peers.Load(), env.srvs[1].peers.Load())
	}
	s := v.snapshot("relay2", time.Now())
	if s.Up != 5 || s.Total != 5 || len(s.Providers) != 2 || s.Providers[0].Up != 3 || s.Providers[1].Up != 2 || s.Provider != "ok,ok" {
		t.Fatalf("%+v", s)
	}
	if !strings.Contains(s.Line, "5/5 paths") || !strings.Contains(s.Line, "providers ok,ok") {
		t.Fatal(s.Line)
	}
	// One session, one stream, over all five.
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	if err := wssRoundTrip(conn, bytes.Repeat([]byte("mix"), 60000)); err != nil {
		t.Fatal(err)
	}
	if env.sessions() != 1 {
		t.Fatalf("%d sessions", env.sessions())
	}
	if env.srvs[0].rx.Load() == 0 || env.srvs[1].rx.Load() == 0 {
		t.Fatal("a provider carried nothing")
	}
}

func TestTURNV2SharesTheTotalBetweenEntries(t *testing.T) {
	env := v2Fixture(t, v2Opts{provs: []v2Prov{{paths: 0}, {paths: 0}}, total: 6})
	// The fixture asks for one path each; open entries share the total.
	for i := range env.params.Providers {
		env.params.Providers[i].Paths = 0
	}
	c, err := NewTURNV2Client(env.params, nil, TURNV2Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if w := []int{c.turnV2.entries[0].want, c.turnV2.entries[1].want}; w[0] != 3 || w[1] != 3 {
		t.Fatalf("paths %v", w)
	}
	// One entry without a count gets the whole default total.
	one := env.params
	one.Providers, one.Paths = one.Providers[:1], 0
	c1, err := NewTURNV2Client(one, nil, TURNV2Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	if c1.turnV2.entries[0].want != 8 {
		t.Fatalf("single entry got %d paths", c1.turnV2.entries[0].want)
	}
}

func TestTURNV2OneProviderFailsTheOtherCarries(t *testing.T) {
	for name, order := range map[string][]v2Prov{
		"first fails": {{paths: 2, failing: &providerError{step: "call2", class: classRefused}}, {paths: 2}},
		"last fails":  {{paths: 2}, {paths: 2, failing: &providerError{step: "call2", class: classNetwork}}},
	} {
		t.Run(name, func(t *testing.T) {
			var lines []string
			var lm sync.Mutex
			env := v2Fixture(t, v2Opts{provs: order, log: func(s string) { lm.Lock(); lines = append(lines, s); lm.Unlock() }})
			v := env.client.turnV2
			var counters []*countingProvider
			for _, e := range v.entries {
				if cp, ok := e.creds.p.(*countingProvider); ok {
					counters = append(counters, cp)
				}
			}
			conn := env.dial(t)
			conn.SetDeadline(time.Now().Add(30 * time.Second))
			if err := wssRoundTrip(conn, bytes.Repeat([]byte("one"), 20000)); err != nil {
				t.Fatal(err)
			}
			good := 1
			if name == "last fails" {
				good = 0
			}
			waitUntil(t, 10*time.Second, func() bool { return v.entries[good].live.Load() == 2 })
			s := v.snapshot("relay2", time.Now())
			bad := 1 - good
			if s.Up != 2 || s.Total != 4 || s.Providers[good].Up != 2 || s.Providers[bad].Up != 0 || s.Providers[bad].Provider == "ok" || s.Providers[good].Provider != "ok" {
				t.Fatalf("%+v", s)
			}
			if env.srvs[bad].peers.Load() != 0 {
				t.Fatal("the failing provider got an allocation")
			}
			// The failing provider is left alone: one fetch, not a loop.
			time.Sleep(300 * time.Millisecond)
			if n := counters[0].calls.Load(); n != 1 {
				t.Fatalf("%d fetches from the failing provider", n)
			}
			lm.Lock()
			defer lm.Unlock()
			for _, l := range lines {
				if strings.Contains(l, "refused") && !strings.HasPrefix(l, "relay provider 1 refused, next try in ") {
					t.Fatalf("line %q", l)
				}
			}
		})
	}
	// Every provider failing is a failed dial, with the first provider's error.
	env := v2Fixture(t, v2Opts{provs: []v2Prov{{failing: &providerError{class: classRefused}}, {failing: &providerError{class: classNetwork}}}})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := env.client.DialContext(ctx, "tcp", "mail.example.org:443"); err == nil {
		t.Fatal("dial worked with no provider")
	} else if _, ok := providerClassOf(err); !ok {
		t.Fatalf("error %v", err)
	}
}

func TestTURNV2LostPathIsReplacedFromItsProvider(t *testing.T) {
	env := v2Fixture(t, v2Opts{provs: []v2Prov{{paths: 2}, {paths: 2}}})
	v := env.client.turnV2
	v.retryEvery = 50 * time.Millisecond
	conn := env.dial(t)
	env.busy(t)
	waitUntil(t, 10*time.Second, func() bool { return v.live.Load() == 4 })
	rounds, finish := streamLoop(conn)
	waitUntil(t, 5*time.Second, func() bool { return rounds.Load() > 3 })
	// Kill one path of the second provider at the wire.
	var victim *turnPath
	for _, l := range v.cur.Load().list() {
		if l.p.e == v.entries[1] {
			victim = l.p
		}
	}
	victim.wire.close()
	waitUntil(t, 10*time.Second, func() bool {
		return env.srvs[1].peers.Load() == 3 && v.entries[1].live.Load() == 2 && v.live.Load() == 4
	})
	if env.srvs[0].peers.Load() != 2 {
		t.Fatalf("the other provider opened %d allocations", env.srvs[0].peers.Load())
	}
	mark := rounds.Load()
	waitUntil(t, 5*time.Second, func() bool { return rounds.Load() > mark+3 })
	if err := finish(); err != nil {
		t.Fatalf("stream broke when a path died: %v", err)
	}
}

func TestTURNV2RateIsPerProvider(t *testing.T) {
	env := v2Fixture(t, v2Opts{provs: []v2Prov{{paths: 1, rateKB: 100}, {paths: 1, rateKB: 400}}})
	conn, err := env.client.DialContext(context.Background(), "tcp", "sink.example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	const size = 700 * 1024
	before := [2]int64{env.srvs[0].rx.Load(), env.srvs[1].rx.Load()}
	start := time.Now()
	go conn.Write(bytes.Repeat([]byte("r"), size))
	waitUntil(t, 40*time.Second, func() bool { return env.sunk.Load() >= size })
	elapsed := time.Since(start).Seconds()
	var rx [2]float64
	for i := range rx {
		rx[i] = float64(env.srvs[i].rx.Load()-before[i]) / 1024 / elapsed
	}
	// Each provider's paths stay under that provider's own rate (a little slack for timing).
	if rx[0] > 100*1.15 || rx[1] > 400*1.15 {
		t.Fatalf("rates %.0f and %.0f KB/s, limits 100 and 400", rx[0], rx[1])
	}
	if rx[0] == 0 || rx[1] <= rx[0] {
		t.Fatalf("the faster provider did not carry more: %.0f against %.0f KB/s", rx[1], rx[0])
	}
	// 700 KB cannot cross two paths limited to 500 KB/s together in under 1.3 s.
	if elapsed < 1.2 {
		t.Fatalf("700 KB took %.2f s over 100+400 KB/s", elapsed)
	}
}
