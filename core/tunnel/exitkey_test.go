package tunnel

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	links "github.com/mrgluek/passage-link/link"
	"github.com/mrgluek/passage/core/internal/handshake"
)

func testExitKeys(t *testing.T) (handshake.PrivateKey, links.ExitKey) {
	t.Helper()
	key, err := handshake.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	public := key.Public()
	return key, links.ExitKey(public[:])
}

// recording is what was recorded of one session: the token and the bytes of both
// directions.
type recording struct {
	mu      sync.Mutex
	token   string
	in, out []byte
}

func (c *recording) bytes() (in, out []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return bytes.Clone(c.in), bytes.Clone(c.out)
}

type recordingConn struct {
	net.Conn
	c *recording
}

func (c *recordingConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.c.mu.Lock()
	c.c.in = append(c.c.in, b[:n]...)
	c.c.mu.Unlock()
	return n, err
}

func (c *recordingConn) Write(b []byte) (int, error) {
	c.c.mu.Lock()
	c.c.out = append(c.c.out, b...)
	c.c.mu.Unlock()
	return c.Conn.Write(b)
}

type streamConn struct {
	net.Conn
	r io.Reader
}

func (c streamConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// openAll is the plaintext of stream, every byte of which has to belong to a
// record that aead opens.
func openAll(t *testing.T, aead cipher.AEAD, stream []byte) []byte {
	t.Helper()
	rest := bytes.NewReader(stream)
	r := &wssRecords{conn: streamConn{r: rest}, open: aead}
	var out []byte
	for rest.Len() > 0 {
		plain, err := r.read()
		if err != nil {
			t.Fatal("a recorded byte is not under the session's keys:", err)
		}
		out = append(out, plain...)
	}
	return out
}

// opensNothing fails when key opens the first record of stream.
func opensNothing(t *testing.T, key, stream []byte) {
	t.Helper()
	r := &wssRecords{conn: streamConn{r: bytes.NewReader(stream)}, open: wssAEAD(key)}
	if _, err := r.read(); err == nil {
		t.Error("a record opened under other keys")
	}
}

var lineData = []byte("a line of data in the stream")

const lineHost = "mail.example.org"

func sendLine(t *testing.T, client *WSSClient) {
	t.Helper()
	conn := dialTest(t, client, lineHost+":443")
	if err := wssRoundTrip(conn, lineData); err != nil {
		t.Fatal(err)
	}
}

// checkRecords wants all that follows the exchange to be under the keys the
// client agreed, and none of it in the clear. in and out start after the
// request and the response.
func checkRecords(t *testing.T, client *WSSClient, in, out []byte) {
	t.Helper()
	client.mu.Lock()
	rec := client.sessions[0].rec
	client.mu.Unlock()
	plain := append(openAll(t, rec.seal, in), openAll(t, rec.open, out)...)
	for _, part := range [][]byte{[]byte(lineHost), lineData} {
		if !bytes.Contains(plain, part) {
			t.Errorf("%q is not in the records", part)
		}
		if bytes.Contains(in, part) || bytes.Contains(out, part) {
			t.Errorf("%q was sent in the clear", part)
		}
	}
}

// checkNotRepeatable answers a recorded request again with the exit's key: it
// leads to new keys, which open nothing of what was recorded.
func checkNotRepeatable(t *testing.T, transport handshake.Transport, exit handshake.PrivateKey, raw, context, in, out []byte) {
	t.Helper()
	responder, err := handshake.NewResponder(wssTestKey, transport, exit)
	if err != nil {
		t.Fatal(err)
	}
	request, err := responder.Accept(raw, context, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	_, keys, err := request.Reply()
	if err != nil {
		t.Fatal(err)
	}
	opensNothing(t, keys.ClientToExit[:], in)
	opensNothing(t, keys.ExitToClient[:], out)
}

func TestWSSRecordsUnderExitKey(t *testing.T) {
	private, public := testExitKeys(t)
	client, exit := wssFixtureWith(t, 6, wssOptions{exitKeys: []handshake.PrivateKey{private}, clientOf: public}, echo)
	sendLine(t, client)
	c := exit.recordings[0]
	in, out := c.bytes()
	out = out[handshake.ResponseSize:]
	checkRecords(t, client, in, out)
	raw, err := base64.RawURLEncoding.DecodeString(c.token)
	if err != nil {
		t.Fatal(err)
	}
	checkNotRepeatable(t, handshake.WSS, private, raw, nil, in, out)
}

// httpRecording records the sessions of an HTTP exit.
type httpRecording struct {
	mu      sync.Mutex
	token   string
	uploads map[uint64][]byte
	down    []byte // chunks as sent
}

func (h *httpRecording) wrap(w http.ResponseWriter, r *http.Request) http.ResponseWriter {
	h.mu.Lock()
	defer h.mu.Unlock()
	if r.URL.RawQuery == "" {
		h.token = r.Header.Get(httpSessionHeader)
		return &recordedResponse{ResponseWriter: w, h: h}
	}
	n, _ := strconv.ParseUint(r.URL.Query().Get("n"), 10, 64)
	data, _ := base64.RawURLEncoding.DecodeString(r.URL.Query().Get("d"))
	if h.uploads == nil {
		h.uploads = map[uint64][]byte{}
	}
	h.uploads[n] = data
	return w
}

func (h *httpRecording) recording() *recording {
	h.mu.Lock()
	defer h.mu.Unlock()
	c := &recording{token: h.token}
	for n := uint64(0); h.uploads[n] != nil; n++ {
		c.in = append(c.in, h.uploads[n]...)
	}
	for rest := h.down; len(rest) >= 2; {
		n := int(binary.BigEndian.Uint16(rest))
		c.out = append(c.out, rest[2:2+n]...)
		rest = rest[2+n:]
	}
	return c
}

type recordedResponse struct {
	http.ResponseWriter
	h *httpRecording
}

func (w *recordedResponse) Write(b []byte) (int, error) {
	w.h.mu.Lock()
	w.h.down = append(w.h.down, b...)
	w.h.mu.Unlock()
	return w.ResponseWriter.Write(b)
}

func (w *recordedResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func TestHTTPRecordsUnderExitKey(t *testing.T) {
	private, public := testExitKeys(t)
	var seen httpRecording
	client, _, _ := httpFixtureKeyed(t, []handshake.PrivateKey{private}, public, nil, seen.wrap)
	sendLine(t, client)
	c := seen.recording()
	if len(c.in) == 0 || len(c.out) <= handshake.ResponseSize {
		t.Fatalf("recorded %d and %d bytes", len(c.in), len(c.out))
	}
	out := c.out[handshake.ResponseSize:]
	checkRecords(t, client, c.in, out)
	raw, err := base64.RawURLEncoding.DecodeString(c.token)
	if err != nil {
		t.Fatal(err)
	}
	checkNotRepeatable(t, handshake.HTTP, private, raw, nil, c.in, out)
}

func TestWSSExitKey(t *testing.T) {
	private, public := testExitKeys(t)
	client, exit := wssFixtureWith(t, 6, wssOptions{exitKeys: []handshake.PrivateKey{private}, clientOf: public, pieces: true}, echo)
	conn := dialTest(t, client, "mail.example.org:443")
	// Larger than the window, so it needs window updates both ways.
	if err := wssRoundTrip(conn, bytes.Repeat([]byte("stream"), 200000)); err != nil {
		t.Fatal(err)
	}
	if len(exit.tokens) != 1 || len(exit.tokens[0]) != base64.RawURLEncoding.EncodedLen(handshake.MinRequest) {
		t.Fatalf("tokens %q", exit.tokens)
	}
}

func TestHTTPExitKey(t *testing.T) {
	private, public := testExitKeys(t)
	other, _ := testExitKeys(t)
	// The exit holds two keys while one is being replaced.
	client, _, _ := httpFixtureKeyed(t, []handshake.PrivateKey{other, private}, public, nil, nil)
	conn := dialTest(t, client, "mail.example.org:443")
	if err := wssRoundTrip(conn, bytes.Repeat([]byte("http"), 150000)); err != nil {
		t.Fatal(err)
	}
}

// Clients of routes without an exit key still work with an exit that has one.
func TestExitKeepsClientsWithoutKey(t *testing.T) {
	private, _ := testExitKeys(t)
	keys := []handshake.PrivateKey{private}
	wss, _ := wssFixtureWith(t, 6, wssOptions{exitKeys: keys}, echo)
	sendLine(t, wss)
	web, _, _ := httpFixtureKeyed(t, keys, nil, nil, nil)
	sendLine(t, web)
}

// dialMustFail wants a refusal, not a wait for the deadline.
func dialMustFail(t *testing.T, client *WSSClient) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := client.DialContext(ctx, "tcp", "mail.example.org:443")
	if err == nil {
		conn.Close()
		t.Fatal("connected")
	}
	if ctx.Err() != nil {
		t.Fatal("no answer until the deadline:", err)
	}
}

// A client with an exit key and an exit without it, or with another one, fails
// and never falls back.
func TestExitKeyNoFallback(t *testing.T) {
	_, public := testExitKeys(t)
	other, _ := testExitKeys(t)
	keyedToken := base64.RawURLEncoding.EncodedLen(handshake.MinRequest)
	for name, keys := range map[string][]handshake.PrivateKey{"exit without keys": nil, "exit with another key": {other}} {
		t.Run("wss, "+name, func(t *testing.T) {
			client, exit := wssFixtureWith(t, 6, wssOptions{exitKeys: keys, clientOf: public}, echo)
			dialMustFail(t, client)
			dialMustFail(t, client)
			exit.mu.Lock()
			defer exit.mu.Unlock()
			if len(exit.tokens) == 0 || len(exit.sessions) != 0 || slices.ContainsFunc(exit.tokens, func(s string) bool { return len(s) != keyedToken }) {
				t.Fatalf("tokens %q, %d sessions", exit.tokens, len(exit.sessions))
			}
		})
		t.Run("http, "+name, func(t *testing.T) {
			var mu sync.Mutex
			var tokens []string
			client, _, _ := httpFixtureKeyed(t, keys, public, func(r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				tokens = append(tokens, r.Header.Get(httpSessionHeader))
			}, nil)
			dialMustFail(t, client)
			mu.Lock()
			defer mu.Unlock()
			if len(tokens) == 0 || slices.ContainsFunc(tokens, func(s string) bool { return len(s) != keyedToken }) {
				t.Fatalf("tokens %q", tokens)
			}
		})
	}
}

// badResponse is what no exit key leads to: random bytes for a response, then
// the first record of an exit under an all-zero key, which is what a client
// would hold if it went on after a failed exchange.
func badResponse() []byte {
	response := make([]byte, handshake.ResponseSize)
	rand.Read(response)
	var out bytes.Buffer
	r := &wssRecords{conn: bufferConn{w: &out}, seal: wssAEAD(make([]byte, handshake.KeySize))}
	r.write([]byte{frameHello, 0, 0, 0, 0, 0, 6})
	return append(response, out.Bytes()...)
}

type bufferConn struct {
	net.Conn
	w io.Writer
}

func (c bufferConn) Write(b []byte) (int, error) { return c.w.Write(b) }

// The client sends nothing until the exit has proved its key.
func TestExitKeyBadResponse(t *testing.T) {
	_, public := testExitKeys(t)
	t.Run("wss", func(t *testing.T) {
		var received atomic.Int64
		closed := make(chan struct{})
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token := r.Header.Get("Sec-WebSocket-Protocol")
			ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{token}})
			if err != nil {
				return
			}
			defer close(closed)
			defer ws.CloseNow()
			ws.Write(r.Context(), websocket.MessageBinary, badResponse())
			for {
				_, data, err := ws.Read(r.Context())
				if err != nil {
					return
				}
				received.Add(int64(len(data)))
			}
		}))
		defer server.Close()
		client, err := NewWSSClient(links.WSSParams{Endpoint: "wss" + strings.TrimPrefix(server.URL, "https"), Key: wssTestKey}, public)
		if err != nil {
			t.Fatal(err)
		}
		client.httpClient = server.Client()
		defer client.Close()
		dialMustFail(t, client)
		<-closed
		if n := received.Load(); n != 0 {
			t.Fatalf("the client sent %d bytes", n)
		}
	})
	t.Run("http", func(t *testing.T) {
		var uploads atomic.Int64
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.RawQuery != "" {
				uploads.Add(1)
				return
			}
			data := badResponse()
			w.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(data))), data...))
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		}))
		defer server.Close()
		client, err := NewHTTPClient(links.HTTPParams{Endpoint: server.URL + "/passage", Key: wssTestKey}, public)
		if err != nil {
			t.Fatal(err)
		}
		client.httpClient = server.Client()
		defer client.Close()
		dialMustFail(t, client)
		if n := uploads.Load(); n != 0 {
			t.Fatalf("the client uploaded %d times", n)
		}
	})
}

func TestHTTPExitKeyReplayAndBadToken(t *testing.T) {
	private, public := testExitKeys(t)
	var mu sync.Mutex
	var token string
	client, _, server := httpFixtureKeyed(t, []handshake.PrivateKey{private}, public, func(r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.RawQuery == "" && token == "" {
			token = r.Header.Get(httpSessionHeader)
		}
	}, nil)
	sendLine(t, client)
	mu.Lock()
	first := token
	mu.Unlock()
	raw, _ := base64.RawURLEncoding.DecodeString(first)
	raw[len(raw)-1] ^= 1
	for name, value := range map[string]string{"replay": first, "changed": base64.RawURLEncoding.EncodeToString(raw), "cut": first[:len(first)-4]} {
		req, _ := http.NewRequest(http.MethodGet, server.URL+"/passage", nil)
		req.Header.Set(httpSessionHeader, value)
		resp, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s: status %d", name, resp.StatusCode)
		}
	}
}

func TestClientRefusesUnusableExitKey(t *testing.T) {
	for name, key := range map[string]links.ExitKey{"empty": {}, "short": make(links.ExitKey, 31), "long": make(links.ExitKey, 33), "zeros": make(links.ExitKey, 32)} {
		if _, err := NewWSSClient(links.WSSParams{Endpoint: "wss://example.org/passage", Key: wssTestKey}, key); err == nil {
			t.Error("wss", name)
		}
		if _, err := NewHTTPClient(links.HTTPParams{Endpoint: "https://example.org/passage", Key: wssTestKey}, key); err == nil {
			t.Error("http", name)
		}
	}
}

func exitTestRoute(id, kind, wire string, exit links.ExitKey) links.Route {
	key := base64.StdEncoding.EncodeToString(wssTestKey)
	r := links.Route{ID: id, Type: kind, Wire: wire, Priority: 100}
	switch kind {
	case "wss":
		r.Params = map[string]any{"endpoint": "wss://example.org/route", "key": key}
	case "http":
		r.Params = map[string]any{"endpoint": "https://example.org/passage", "key": key}
	case "turn":
		r.Params = map[string]any{"exit": "198.51.100.1:34780", "key": key, "cloak": "srtp",
			"providers": []any{map[string]any{"kind": "secret", "cfg": map[string]any{"secret": "s"}, "relays": []any{"turn:turn.example.com:3478"}}}}
		if wire == "turn-v1" {
			r.Params = map[string]any{"relay": "turn:turn.example.com", "exit": "198.51.100.1:34780", "key": key, "secret": "s"}
		}
	}
	if exit != nil {
		r.ExitPub, r.ExitSuite = exit, links.ExitSuite1
	}
	return r
}

func TestRoutePoolExitKeys(t *testing.T) {
	_, public := testExitKeys(t)
	suiteOnly := exitTestRoute("suite", "http", "http-v1", nil)
	suiteOnly.ExitSuite = links.ExitSuite1
	noKey := exitTestRoute("nokey", "wss", "wss-v3", nil)
	cfg := Config{Routes: []links.Route{
		exitTestRoute("wss2", "wss", "wss-v2", public),
		exitTestRoute("wss3", "wss", "wss-v3", public),
		exitTestRoute("web1", "http", "http-v1", public),
		exitTestRoute("web2", "http", "http-v2", public),
		exitTestRoute("plain", "wss", "wss-v2", nil),
		exitTestRoute("relay2", "turn", "turn-v2", public),
		exitTestRoute("relay3", "turn", "turn-v3", public),
		// None of these may run, with the key or without.
		exitTestRoute("short", "wss", "wss-v2", public[:31]),
		exitTestRoute("relay1", "turn", "turn-v1", public),
		suiteOnly, noKey, exitTestRoute("nokey3", "turn", "turn-v3", nil),
	}}
	client, err := newRoutePool(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	p := client.(*routePool)
	got := map[string]bool{}
	for _, s := range p.states() {
		got[s.ID] = s.ExitKey
	}
	want := map[string]bool{"wss2": true, "wss3": true, "web1": true, "web2": true, "plain": false, "relay2": true, "relay3": true}
	if len(got) != len(want) {
		t.Fatalf("routes %v", got)
	}
	for id, keyed := range want {
		if k, ok := got[id]; !ok || k != keyed {
			t.Errorf("%s: exit key %v, present %v", id, k, ok)
		}
	}
	// The sessions of the network test use the key too.
	for i, c := range p.clients {
		wc := c.(*WSSClient)
		if (wc.exit != nil) != want[p.ids[i]] {
			t.Errorf("%s: client key %v", p.ids[i], wc.exit != nil)
		}
		if wc.turnV2 != nil {
			continue // it has no sessions of its own for the network test
		}
		session, err := p.servers[i].fresh()
		if err != nil || session.dial == nil {
			t.Fatal(p.ids[i], err)
		}
		session.close()
	}
	// And Normalize installs nothing that cannot run.
	for _, r := range cfg.Routes[7:] {
		got, err := (Config{Routes: []links.Route{r}}).Normalize()
		if err != nil || len(got.Routes) != 0 || !slices.Equal(got.Unsupported, []string{r.ID}) {
			t.Errorf("%s: installed %v %v", r.ID, got.Routes, err)
		}
	}
}

// The staged check opens its own sessions: they must not fall back either.
func TestRouteCheckUsesExitKey(t *testing.T) {
	_, public := testExitKeys(t)
	_, exit := wssFixtureWith(t, 6, wssOptions{}, echo)
	params := links.WSSParams{Endpoint: "wss" + strings.TrimPrefix(exit.URL, "https") + "/passage", Key: wssTestKey}
	client, err := NewWSSClient(params, public)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	opened := 0
	s := sessionServer(routeServer{}, client, func() (*WSSClient, error) {
		c, err := NewWSSClient(params, public)
		if err == nil {
			opened++
			c.httpClient = exit.Client()
		}
		return c, err
	})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := s.app(ctx); err == nil || opened != 1 || exit.count() != 0 {
		t.Fatalf("error %v, %d clients, %d sessions", err, opened, exit.count())
	}
}

func TestSubscriptionExitKeys(t *testing.T) {
	_, public := testExitKeys(t)
	s, _, b := subFixture(t)
	old := AuthorKey
	AuthorKey = base64.RawURLEncoding.EncodeToString(s.Signer)
	t.Cleanup(func() { AuthorKey = old })
	plain := []links.Route{exitTestRoute("web", "wss", "wss-v2", nil), exitTestRoute("relay", "turn", "turn-v2", nil)}
	b.Routes = plain
	cfg, err := ApplySubFile(Config{Subscriptions: []Subscription{s}}, s, b)
	if err != nil || len(cfg.Routes) != 2 {
		t.Fatal(cfg.Routes, err)
	}
	// A copy stored by the release before this one applies the same revision again.
	cfg.Subscriptions[0].Schema = 8
	b.Routes = []links.Route{exitTestRoute("web", "wss", "wss-v2", public), exitTestRoute("relay", "turn", "turn-v2", public)}
	next, err := ApplySubFile(cfg, cfg.Subscriptions[0], b)
	if err != nil {
		t.Fatal(err)
	}
	if len(next.Routes) != 2 || next.Subscriptions[0].Schema != 9 {
		t.Fatalf("routes %+v, schema %d", next.Routes, next.Subscriptions[0].Schema)
	}
	for _, r := range next.Routes {
		if !bytes.Equal(r.ExitPub, public) {
			t.Fatalf("%s: exit key %x", r.ID, r.ExitPub)
		}
	}
	if !slices.Equal(next.Subscriptions[0].RouteIDs, []string{"web", "relay"}) {
		t.Fatal(next.Subscriptions[0].RouteIDs)
	}
}

func TestImportLinkExitKeys(t *testing.T) {
	_, public := testExitKeys(t)
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	for _, mode := range []string{"merge", "replace"} {
		routes := []links.Route{exitTestRoute("web", "wss", "wss-v2", public), exitTestRoute("relay", "turn", "turn-v2", public)}
		raw, err := links.Encode(links.Bundle{V: 2, Kind: "routes", Mode: mode, Routes: routes}, key)
		if err != nil {
			t.Fatal(err)
		}
		uri, _ := links.URI(raw, "")
		result, err := ImportLink(Config{}, uri, false)
		if err != nil {
			t.Fatal(mode, err)
		}
		got := result.Config.Routes
		if len(got) != 2 {
			t.Fatalf("%s: %+v", mode, got)
		}
		for _, r := range got {
			if !bytes.Equal(r.ExitPub, public) || r.ExitSuite != links.ExitSuite1 {
				t.Fatalf("%s: %+v", mode, r)
			}
		}
	}
}

// A route whose key cannot work is left out; the others run.
func TestRoutePoolSkipsUnusableExitKey(t *testing.T) {
	_, public := testExitKeys(t)
	client, err := newRoutePool(Config{Routes: []links.Route{
		exitTestRoute("zeros", "wss", "wss-v2", make(links.ExitKey, 32)),
		exitTestRoute("web", "http", "http-v1", make(links.ExitKey, 32)),
		exitTestRoute("good", "wss", "wss-v2", public),
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if ids := client.(*routePool).ids; !slices.Equal(ids, []string{"good"}) {
		t.Fatal(ids)
	}
}

// An older release reads the stored state, drops the fields it does not know
// and writes it back. The next run applies the same revision again.
func TestExitKeySurvivesAnOlderRelease(t *testing.T) {
	_, public := testExitKeys(t)
	s, _, b := subFixture(t)
	old := AuthorKey
	AuthorKey = base64.RawURLEncoding.EncodeToString(s.Signer)
	t.Cleanup(func() { AuthorKey = old })
	b.Routes = []links.Route{exitTestRoute("web", "wss", "wss-v2", public)}
	start := Config{Subscriptions: []Subscription{s}}
	applied, err := ApplySubFile(start, s, b)
	if err != nil {
		t.Fatal(err)
	}
	path := PlainState(filepath.Join(t.TempDir(), "state.json"))
	restore := func() Config {
		t.Helper()
		cfg, err := RestoreSubscriptionStateFrom(start, path)
		if err != nil || len(cfg.Routes) != 1 {
			t.Fatal(cfg.Routes, err)
		}
		return cfg
	}
	if err := SaveSubscriptionStateTo(path, applied); err != nil {
		t.Fatal(err)
	}
	kept := restore()
	if !kept.Subscriptions[0].current() || !bytes.Equal(kept.Routes[0].ExitPub, public) {
		t.Fatalf("schema %d, key %x", kept.Subscriptions[0].Schema, kept.Routes[0].ExitPub)
	}
	if _, err := ApplySubFile(kept, kept.Subscriptions[0], b); err == nil {
		t.Fatal("the same revision was applied twice")
	}

	raw, err := path.Read()
	if err != nil {
		t.Fatal(err)
	}
	var state map[string]any
	if err := json.Unmarshal(raw, &state); err != nil {
		t.Fatal(err)
	}
	for _, sub := range state["subscriptions"].([]any) {
		delete(sub.(map[string]any), "exit_fields")
	}
	for _, route := range state["routes"].([]any) {
		delete(route.(map[string]any), "exit_pub")
		delete(route.(map[string]any), "exit_suite")
	}
	if raw, err = json.Marshal(state); err != nil {
		t.Fatal(err)
	}
	if err := path.Write(raw); err != nil {
		t.Fatal(err)
	}
	back := restore()
	if back.Routes[0].ExitPub != nil || back.Subscriptions[0].current() {
		t.Fatalf("schema %d, key %x", back.Subscriptions[0].Schema, back.Routes[0].ExitPub)
	}
	again, err := ApplySubFile(back, back.Subscriptions[0], b)
	if err != nil || len(again.Routes) != 1 || !bytes.Equal(again.Routes[0].ExitPub, public) || again.Subscriptions[0].Schema != subscriptionSchema {
		t.Fatalf("%+v %v", again.Routes, err)
	}
}

// A token is good once, with and without an exit key.
func TestHTTPExitTokenReplay(t *testing.T) {
	private, public := testExitKeys(t)
	for name, clientOf := range map[string]links.ExitKey{"plain": nil, "keyed": public} {
		var mu sync.Mutex
		var token string
		client, _, server := httpFixtureKeyed(t, []handshake.PrivateKey{private}, clientOf, func(r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			if r.URL.RawQuery == "" && token == "" {
				token = r.Header.Get(httpSessionHeader)
			}
		}, nil)
		sendLine(t, client)
		mu.Lock()
		req, _ := http.NewRequest(http.MethodGet, server.URL+"/passage", nil)
		req.Header.Set(httpSessionHeader, token)
		mu.Unlock()
		resp, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s: status %d", name, resp.StatusCode)
		}
	}
}

func TestHTTPExitTokenTable(t *testing.T) {
	private, public := testExitKeys(t)
	for name, c := range map[string]struct {
		left time.Duration
		ok   bool
	}{"full": {time.Hour, false}, "full of expired tokens": {-time.Second, true}} {
		t.Run(name, func(t *testing.T) {
			client, exit, _ := httpFixtureKeyed(t, []handshake.PrivateKey{private}, public, nil, nil)
			exit.mu.Lock()
			for i := range httpExitTokens {
				exit.used[strconv.Itoa(i)] = time.Now().Add(c.left)
			}
			if got := !exit.refusedLocked("new"); got != c.ok {
				t.Error("room for a token:", got)
			}
			for i := range httpExitTokens {
				exit.used[strconv.Itoa(i)] = time.Now().Add(c.left)
			}
			exit.mu.Unlock()
			if c.ok {
				sendLine(t, client)
			} else {
				dialMustFail(t, client)
			}
		})
	}
}

func TestHTTPExitCountsAndRequireExitKey(t *testing.T) {
	private, public := testExitKeys(t)
	keys := []handshake.PrivateKey{private}
	client, exit, _ := httpFixtureKeyed(t, keys, public, nil, nil)
	sendLine(t, client)
	exit.mu.Lock()
	for _, expires := range exit.used {
		// Until the request expires, a second past the allowed difference.
		if left := time.Until(expires); left <= handshake.MaxSkew-time.Second || left > handshake.MaxSkew+time.Second {
			t.Error("token kept for", left)
		}
	}
	exit.mu.Unlock()
	if got := exit.Sessions(); got != (HTTPExitSessions{Keyed: 1}) {
		t.Fatalf("%+v", got)
	}
	old, exit, _ := httpFixtureKeyed(t, keys, nil, nil, nil)
	sendLine(t, old)
	if got := exit.Sessions(); got != (HTTPExitSessions{Plain: 1}) {
		t.Fatalf("%+v", got)
	}

	old, exit, _ = httpFixtureKeyed(t, keys, nil, nil, nil)
	if err := exit.RequireExitKey(); err != nil {
		t.Fatal(err)
	}
	dialMustFail(t, old)
	if got := exit.Sessions(); got != (HTTPExitSessions{}) {
		t.Fatalf("%+v", got)
	}
	client, exit, _ = httpFixtureKeyed(t, keys, public, nil, nil)
	if err := exit.RequireExitKey(); err != nil {
		t.Fatal(err)
	}
	sendLine(t, client)
	_, exit, _ = httpFixtureKeyed(t, nil, nil, nil, nil)
	if exit.RequireExitKey() == nil {
		t.Fatal("required a key it does not have")
	}
}
