package tunnel

import (
	"bytes"
	"context"
	"encoding/base64"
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
)

type v2Opts struct {
	loss     bool
	cloak    string
	rateKB   int
	provider links.ProviderParams
	deny     func(string) bool
	log      func(string)
	dir      string
}

type v2Env struct {
	client *WSSClient
	exit   *TURNExit
	srv    *testTURN
	params links.TURNV2Params
	relay  string // host:port of the fake relay
}

// v2Fixture runs an exit, a fake TURN relay in front of it and a turn-v2
// client. The relay and the exit run on loopback; nothing leaves the machine.
func v2Fixture(t *testing.T, o v2Opts) *v2Env {
	t.Helper()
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
	exit, err := NewTURNExit(wssTestKey, func(host string, port uint16) (net.Conn, byte) {
		if host != "mail.example.org" || port != 443 {
			return nil, 1
		}
		c, err := net.Dial("tcp", target.Addr().String())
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
	go exit.Serve(socket)
	t.Cleanup(func() { exit.Close(); socket.Close() })
	srv := &testTURN{t: t, exit: socket.LocalAddr(), loss: o.loss, maxData: turnV2MaxData, deny: o.deny}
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
	p := links.TURNV2Params{Exit: socket.LocalAddr().String(), Key: wssTestKey, Cloak: o.cloak, RateKB: uint16(o.rateKB),
		Relays: []string{"turn:turn.example.com:" + port}, DialIP: host, Provider: o.provider}
	if p.Provider.Kind == "" {
		p.Provider = links.ProviderParams{Kind: "secret", Cfg: map[string]string{"secret": turnTestSecret}}
	}
	client, err := NewTURNV2Client(p, TURNV2Options{Log: o.log, Dir: o.dir})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	return &v2Env{client: client, exit: exit, srv: srv, params: p, relay: relay.LocalAddr().String()}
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

func (e *v2Env) sessions() int {
	e.exit.mu.Lock()
	defer e.exit.mu.Unlock()
	return len(e.exit.sessions)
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
	v1, err := NewTURNClient(links.TURNParams{Relay: v2.params.Relays[0], Exit: v2.params.Exit, Key: wssTestKey, Secret: turnTestSecret, DialIP: v2.params.DialIP})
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
	env := v2Fixture(t, v2Opts{rateKB: 100})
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
	if env.client.turnV2.stats.resent.Load() == 0 {
		t.Fatal("lossy relay and nothing resent")
	}
}

func TestTURNV2CredentialRefreshKeepsTheSession(t *testing.T) {
	var lines []string
	var lm sync.Mutex
	env := v2Fixture(t, v2Opts{log: func(s string) { lm.Lock(); lines = append(lines, s); lm.Unlock() }})
	clock := newFakeClock()
	v := env.client.turnV2
	v.creds.now = clock.Now
	real := v.creds.p
	counted := &countingProvider{kind: "secret", result: func(int64) (Credentials, error) { return real.Fetch(context.Background()) }}
	v.creds.p = counted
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
		return Credentials{Relays: env.params.Relays, Username: user, Credential: pass}, nil
	}}
	v.creds.p = counted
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
	v.creds.p = &countingProvider{kind: "secret", result: func(k int64) (Credentials, error) {
		n.Store(k)
		user, pass := turnSecretCredentials(turnTestSecret, time.Now().Add(time.Hour+time.Duration(k)*time.Second))
		if k == 1 || alwaysBad.Load() {
			bad.Store(user)
		}
		return Credentials{Relays: env.params.Relays, Username: user, Credential: pass}, nil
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
	c2, err := NewTURNV2Client(env.params, TURNV2Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	var m atomic.Int64
	c2.turnV2.creds.p = &countingProvider{kind: "secret", result: func(k int64) (Credentials, error) {
		m.Store(k)
		user, pass := turnSecretCredentials(turnTestSecret, time.Now().Add(time.Hour))
		bad.Store(user)
		return Credentials{Relays: env.params.Relays, Username: user, Credential: pass}, nil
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
	v.creds.p = counted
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

// signedV2Hello builds the first packet a turn-v2 client sends, the way the
// client's ARQ does, so exit tests need no relay.
func signedV2Hello(t *testing.T, exit *TURNExit) (packet []byte, nonce []byte, key []byte) {
	t.Helper()
	token, nonce := wssToken(exit.key2, time.Now())
	raw, _ := base64.RawURLEncoding.DecodeString(token)
	out := make(chan []byte, 4)
	a := newTurnARQ(exit.key2, nonce, raw, true, func(b []byte) error {
		select {
		case out <- bytes.Clone(b):
		default:
		}
		return nil
	})
	a.hello, a.data = 3, 4
	go a.run()
	defer a.close()
	select {
	case packet = <-out:
	case <-time.After(5 * time.Second):
		t.Fatal("no hello packet")
	}
	return packet, nonce, exit.cloakKey
}

func TestTURNExitV2Admission(t *testing.T) {
	exit, err := NewTURNExit(wssTestKey, func(string, uint16) (net.Conn, byte) { return nil, 1 })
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
	peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}
	count := func() int { exit.mu.Lock(); defer exit.mu.Unlock(); return len(exit.sessions) }

	hello, nonce, cloakKey := signedV2Hello(t, exit)
	if hello[0] != 3 {
		t.Fatalf("hello type %d", hello[0])
	}
	framed := newSRTPCloak(cloakKey).Wrap(0, hello)
	// A bad tag, a stranger's key, and a v1 packet in a v2 frame are all dropped.
	bad := bytes.Clone(framed)
	bad[len(bad)-1] ^= 1
	exit.packet(bad, peer)
	exit.packet(newSRTPCloak(bytes.Repeat([]byte{1}, 32)).Wrap(0, hello), peer)
	v1 := bytes.Clone(hello)
	v1[0] = 1
	exit.packet(newSRTPCloak(cloakKey).Wrap(0, v1), peer)
	exit.packet(append([]byte{0x80, 100}, bytes.Repeat([]byte{0}, 80)...), peer)
	if count() != 0 {
		t.Fatal("a session was created from a packet that is not valid")
	}
	// A v2 hello without the cloak is accepted, and the session has no framing.
	exit.packet(hello, peer)
	if count() != 1 {
		t.Fatal("unframed v2 hello rejected")
	}
	exit.mu.Lock()
	entry := exit.sessions[string(nonce)]
	plainOut := entry.out
	exit.mu.Unlock()
	if plainOut != nil {
		t.Fatal("unframed session got a cloak")
	}
	entry.arq.close()
	if count() != 0 {
		t.Fatal("closed session kept")
	}

	// A new session whose hello arrives framed answers framed and paced.
	hello2, nonce2, _ := signedV2Hello(t, exit)
	exit.packet(newSRTPCloak(cloakKey).Wrap(0, hello2), peer)
	exit.mu.Lock()
	entry2 := exit.sessions[string(nonce2)]
	exit.mu.Unlock()
	if entry2 == nil || entry2.out == nil {
		t.Fatal("framed hello did not open a framed session")
	}
	if entry2.arq.hello != 3 || entry2.arq.stats == nil {
		t.Fatal("session is not turn-v2")
	}
	// The same hello again is a retransmission, not a second session.
	exit.packet(newSRTPCloak(cloakKey).Wrap(1, hello2), peer)
	if count() != 1 {
		t.Fatal("replayed hello made another session")
	}
}

func TestTURNV2RoutePool(t *testing.T) {
	env := v2Fixture(t, v2Opts{})
	pr := env.params
	r := links.Route{ID: "relay2", Type: "turn", Wire: "turn-v2", Params: map[string]any{
		"exit": pr.Exit, "key": pr.Key, "relays": []any{pr.Relays[0]}, "dial_ip": pr.DialIP,
		"provider": map[string]any{"kind": "secret", "cfg": map[string]any{"secret": turnTestSecret}}}}
	old := links.Route{ID: "old", Type: "turn", Wire: "turn-v1", Params: map[string]any{"relay": pr.Relays[0], "exit": pr.Exit, "key": pr.Key, "secret": turnTestSecret, "dial_ip": pr.DialIP}}
	bad := links.Route{ID: "broken", Type: "turn", Wire: "turn-v2", Params: map[string]any{"exit": pr.Exit, "key": pr.Key, "relays": []any{pr.Relays[0]},
		"provider": map[string]any{"kind": "service-guest", "cfg": map[string]any{"call1": `{"url":"https://example.org/"}`}}}}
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
	env.client.turnV2.creds.p = prov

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
	f.refuseAt = "/session"
	f.mu.Unlock()
	prov.mu.Lock()
	prov.flows = nil
	prov.mu.Unlock()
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
	secrets := []string{user, pass, "TOKSENTINEL", "SNSENTINEL", "AIMSENTINEL", "CALLSENTINEL", "SKSENTINEL", rec.Device,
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
