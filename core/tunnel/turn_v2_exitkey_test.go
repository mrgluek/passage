package tunnel

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	links "github.com/mrgluek/passage-link/link"
	"github.com/mrgluek/passage/core/internal/handshake"
	"github.com/mrgluek/passage/core/internal/mpath"
)

// nextSession is a fixture's exit side taken over by the test: the sessions the
// relay transport accepts, for the test to serve.
func nextSession(t *testing.T) (func(net.PacketConn), <-chan *mpath.Conn) {
	sessions := make(chan *mpath.Conn, 8)
	return testRelayExit(t, func(c *mpath.Conn) { sessions <- c }), sessions
}

func TestTURNV2RecordsUnderExitKey(t *testing.T) {
	private, public := testExitKeys(t)
	fake, sessions := nextSession(t)
	env := v2Fixture(t, v2Opts{exitKeys: []handshake.PrivateKey{private}, clientOf: public, fake: fake})
	var seen recording
	ids := make(chan []byte, 1)
	go func() {
		c := <-sessions
		id := c.Session()
		ids <- id[:]
		records, response, err := env.exit.answer(&recordingConn{Conn: c, c: &seen}, id[:])
		if err != nil || !c.Keyed() {
			t.Error("session not answered:", err)
			c.Close()
			return
		}
		env.exit.serveRecords(records, func() { c.Close() }, response, turnV2Streams, nil)
	}()
	sendLine(t, env.client)
	id := <-ids
	in, out := seen.bytes()
	if len(in) <= handshake.MinRequest || len(out) <= handshake.ResponseSize {
		t.Fatalf("recorded %d and %d bytes", len(in), len(out))
	}
	raw, records := in[:handshake.MinRequest], in[handshake.MinRequest:]
	out = out[handshake.ResponseSize:]
	checkRecords(t, env.client, records, out)
	checkNotRepeatable(t, handshake.TURN, private, raw, id, records, out)
	// A request belongs to its session.
	responder, err := handshake.NewResponder(wssTestKey, handshake.TURN, private)
	if err != nil {
		t.Fatal(err)
	}
	other := bytes.Clone(id)
	other[0] ^= 1
	if _, err := responder.Accept(raw, other, time.Now()); err == nil {
		t.Error("a request was accepted for another session")
	}
}

// An exit that serves every session without a key: a client with an exit key
// fails there and sends no more than its request.
func TestTURNV2ExitKeyIgnoredByExit(t *testing.T) {
	_, public := testExitKeys(t)
	fake, sessions := nextSession(t)
	env := v2Fixture(t, v2Opts{clientOf: public, fake: fake})
	var seen recording
	go func() {
		c := <-sessions
		id := c.Session()
		env.exit.records(&recordingConn{Conn: c, c: &seen}, func() { c.Close() }, env.exit.v2.recKey, id[:], turnV2Streams)
	}()
	// The exit waits for a record that never ends, so only the deadline ends this.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := env.client.DialContext(ctx, "tcp", "mail.example.org:443")
	if err == nil {
		conn.Close()
		t.Fatal("connected")
	}
	if in, _ := seen.bytes(); len(in) != handshake.MinRequest {
		t.Fatalf("the client sent %d bytes", len(in))
	}
}

// Clients with and without an exit key share an exit, also over a relay that
// loses and reorders, and with two exit keys while one is being replaced.
func TestTURNV2ExitKey(t *testing.T) {
	private, public := testExitKeys(t)
	other, _ := testExitKeys(t)
	for _, loss := range []bool{false, true} {
		env := v2Fixture(t, v2Opts{loss: loss, exitKeys: []handshake.PrivateKey{other, private}, clientOf: public})
		data := bytes.Repeat([]byte("relay"), 40000)
		if err := wssRoundTrip(env.dial(t), data); err != nil {
			t.Fatal(err)
		}
		if err := wssRoundTrip(env.dial(t), []byte("second stream")); err != nil {
			t.Fatal(err)
		}
		old, err := NewTURNV2Client(env.params, nil, TURNV2Options{})
		if err != nil {
			t.Fatal(err)
		}
		defer old.Close()
		sendLine(t, old)
	}
}

// A client with an exit key and an exit without it, or with another one, is
// refused and never falls back.
func TestTURNV2ExitKeyNoFallback(t *testing.T) {
	_, public := testExitKeys(t)
	other, _ := testExitKeys(t)
	for name, keys := range map[string][]handshake.PrivateKey{"exit without keys": nil, "exit with another key": {other}} {
		t.Run(name, func(t *testing.T) {
			env := v2Fixture(t, v2Opts{exitKeys: keys, clientOf: public})
			dialMustFail(t, env.client)
			dialMustFail(t, env.client)
		})
	}
}

// testRelayExit serves the relay transport without an exit key.
func testRelayExit(t *testing.T, serve func(*mpath.Conn)) func(net.PacketConn) {
	srv, err := mpath.NewServer(mpath.ServerConfig{Config: mpath.Config{Key: wssKey(wssTestKey, nil, "turn-v2 mpath")}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	go func() {
		for {
			c, err := srv.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
	return func(socket net.PacketConn) {
		cloak := newSealedCloak(newSealedKeys(wssTestKey))
		var seq atomic.Uint32
		for {
			b := make([]byte, turnMaxPacket)
			n, addr, err := socket.ReadFrom(b)
			if err != nil {
				return
			}
			inner, ok := cloak.Unwrap(b[:n])
			if !ok {
				continue
			}
			srv.Input(inner, addr, func(p []byte) error {
				_, err := socket.WriteTo(cloak.Wrap(seq.Add(1)-1, p), addr)
				return err
			})
		}
	}
}

// The client sends nothing but the request until the exit has proved its key.
func TestTURNV2ExitKeyBadResponse(t *testing.T) {
	_, public := testExitKeys(t)
	var received atomic.Int64
	env := v2Fixture(t, v2Opts{clientOf: public, fake: testRelayExit(t, func(c *mpath.Conn) {
		if !c.Keyed() {
			t.Error("the hello did not name the protocol")
		}
		c.Write(badResponse())
		b := make([]byte, 4096)
		for {
			n, err := c.Read(b)
			received.Add(int64(n))
			if err != nil {
				return
			}
		}
	})})
	dialMustFail(t, env.client)
	time.Sleep(300 * time.Millisecond)
	if n := received.Load(); n != int64(handshake.MinRequest) {
		t.Fatalf("the client sent %d bytes", n)
	}
}

// The exit never serves the other protocol than the hello names.
func TestTURNV2ProtocolFollowsTheHello(t *testing.T) {
	private, _ := testExitKeys(t)
	env := v2Fixture(t, v2Opts{cloak: "none", exitKeys: []handshake.PrivateKey{private}})
	relayless := func(keyed bool) *mpath.Conn {
		c, err := mpath.Dial(mpath.Config{Key: wssKey(wssTestKey, nil, "turn-v2 mpath"), Paths: 1, Keyed: keyed, Dial: func() (mpath.Path, error) {
			return net.Dial("udp4", env.params.Exit)
		}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.Abort)
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		return c
	}
	// Without the flag the exit speaks first, with a salt.
	if _, err := io.ReadFull(relayless(false), make([]byte, wssSalt)); err != nil {
		t.Fatal(err)
	}
	// With it, a stream that does not start with a request is closed unanswered.
	c := relayless(true)
	c.Write(bytes.Repeat([]byte{0xff}, handshake.MinRequest))
	if n, err := c.Read(make([]byte, 64)); n != 0 || err != io.EOF {
		t.Fatal(n, err)
	}
}

func TestTURNConstructorsExitKey(t *testing.T) {
	_, public := testExitKeys(t)
	v1 := links.TURNParams{Relay: "turn:turn.example.com", Exit: "198.51.100.1:34780", Key: wssTestKey, Secret: "s"}
	if _, err := NewTURNClient(v1, public); err == nil {
		t.Error("turn-v1 took an exit key")
	}
	if _, err := NewTURNClient(v1, links.ExitKey{}); err == nil {
		t.Error("turn-v1 took an empty exit key")
	}
	v2 := v2Fixture(t, v2Opts{}).params
	for _, key := range []links.ExitKey{{}, public[:31]} {
		if _, err := NewTURNV2Client(v2, key, TURNV2Options{}); err == nil {
			t.Error("accepted a key of", len(key), "bytes")
		}
	}
}

// The newer wire needs the same trust as turn-v2.
func TestTURNV3NeedsTrustedAuthor(t *testing.T) {
	_, public := testExitKeys(t)
	for _, wire := range []string{"turn-v2", "turn-v3"} {
		r := exitTestRoute("relay", "turn", wire, public)
		if needsTrustedAuthor(r) {
			t.Error(wire, "with a plain provider needs a trusted author")
		}
		r.Params["providers"] = []any{map[string]any{"kind": "service-guest"}}
		if !needsTrustedAuthor(r) {
			t.Error(wire, "installed without a trusted author")
		}
	}
}

func TestTURNExitAnswersARequestOnce(t *testing.T) {
	private, public := testExitKeys(t)
	exit, err := NewTURNExit(wssTestKey, []handshake.PrivateKey{private}, func(string, uint16) (net.Conn, byte) { return nil, 1 })
	if err != nil {
		t.Fatal(err)
	}
	defer exit.Close()
	id := bytes.Repeat([]byte{7}, 16)
	_, request, err := handshake.Start(wssTestKey, handshake.PublicKey(public), handshake.TURN, id, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	answer := func() error {
		_, _, err := exit.answer(streamConn{r: bytes.NewReader(request)}, id)
		return err
	}
	if err := answer(); err != nil {
		t.Fatal(err)
	}
	if err := answer(); err != errRepeatedRequest {
		t.Fatal(err)
	}
	// Each of the two looks at the table holds by itself: one before the key
	// agreement, which a request for another session would otherwise reach,
	// and one after it.
	if _, _, err := exit.answer(streamConn{r: bytes.NewReader(request)}, bytes.Repeat([]byte{8}, 16)); err != errRepeatedRequest {
		t.Error("an answered request was looked at again:", err)
	}
	responder, err := handshake.NewResponder(wssTestKey, handshake.TURN, private)
	if err != nil {
		t.Fatal(err)
	}
	_, second, err := handshake.Start(wssTestKey, handshake.PublicKey(public), handshake.TURN, id, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := responder.Accept(second, id, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !exit.remember(accepted) || exit.remember(accepted) {
		t.Error("a request is remembered once")
	}
	for _, expires := range exit.answered {
		if left := time.Until(expires); left <= handshake.MaxSkew-time.Second || left > handshake.MaxSkew+time.Second {
			t.Fatal("kept for", left)
		}
	}
}

// A session that names the handshake and then does not go on is let go; one
// that did stays.
func TestTURNExitDropsSilentKeyedSession(t *testing.T) {
	private, public := testExitKeys(t)
	env := v2Fixture(t, v2Opts{cloak: "none", exitKeys: []handshake.PrivateKey{private}, clientOf: public, wait: time.Second})
	conn := env.dial(t)
	dial := func() *mpath.Conn {
		c, err := mpath.Dial(mpath.Config{Key: wssKey(wssTestKey, nil, "turn-v2 mpath"), Paths: 1, Keyed: true, Dial: func() (mpath.Path, error) {
			return net.Dial("udp4", env.params.Exit)
		}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.Abort)
		c.SetReadDeadline(time.Now().Add(8 * time.Second))
		return c
	}
	closed := func(c *mpath.Conn, what string) {
		t.Helper()
		if _, err := io.Copy(io.Discard, c); err != nil {
			t.Error(what+":", err)
		}
	}
	closed(dial(), "no request")
	c := dial()
	id := c.Session()
	_, request, err := handshake.Start(wssTestKey, handshake.PublicKey(public), handshake.TURN, id[:], nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	c.Write(request)
	closed(c, "no record")
	time.Sleep(1500 * time.Millisecond)
	if err := wssRoundTrip(conn, []byte("still there")); err != nil {
		t.Fatal(err)
	}
}

func TestTURNExitCountsSessionsByProtocol(t *testing.T) {
	private, public := testExitKeys(t)
	env := v2Fixture(t, v2Opts{exitKeys: []handshake.PrivateKey{private}, clientOf: public})
	sendLine(t, env.client)
	sendLine(t, env.client) // another stream of the same session
	old, err := NewTURNV2Client(env.params, nil, TURNV2Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	sendLine(t, old)
	v1, err := NewTURNClient(links.TURNParams{Relay: env.params.Providers[0].Relays[0], Exit: env.params.Exit, Key: wssTestKey, Secret: turnTestSecret, DialIP: env.params.Providers[0].DialIP}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer v1.Close()
	sendLine(t, v1)
	if got := env.exit.Sessions(); got != (TURNExitSessions{V1: 1, V2: 1, V2Keyed: 1}) {
		t.Fatalf("%+v", got)
	}
}

// With the old protocol switched off only clients that use the exit key get in.
func TestTURNExitRequireExitKey(t *testing.T) {
	private, public := testExitKeys(t)
	env := v2Fixture(t, v2Opts{exitKeys: []handshake.PrivateKey{private}, clientOf: public, require: true})
	sendLine(t, env.client)
	old, err := NewTURNV2Client(env.params, nil, TURNV2Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	dialMustFail(t, old)
	v1, err := NewTURNClient(links.TURNParams{Relay: env.params.Providers[0].Relays[0], Exit: env.params.Exit, Key: wssTestKey, Secret: turnTestSecret, DialIP: env.params.Providers[0].DialIP}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer v1.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if conn, err := v1.DialContext(ctx, "tcp", "mail.example.org:443"); err == nil {
		conn.Close()
		t.Fatal("turn-v1 connected")
	}
	if got := env.exit.Sessions(); got != (TURNExitSessions{V2Keyed: 1}) {
		t.Fatalf("%+v", got)
	}
	plain, err := NewTURNExit(wssTestKey, nil, func(string, uint16) (net.Conn, byte) { return nil, 1 })
	if err != nil {
		t.Fatal(err)
	}
	defer plain.Close()
	if plain.RequireExitKey() == nil {
		t.Fatal("required a key it does not have")
	}
}
