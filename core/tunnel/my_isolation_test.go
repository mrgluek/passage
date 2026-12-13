package tunnel

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type upstreamSeen struct {
	user, pass string
	atyp       byte
	host       string
}

// recordingUpstream is a SOCKS5 proxy that accepts any credentials, records
// what each connection offered and requested, and answers like echoServer.
func recordingUpstream(t *testing.T) (string, func() []upstreamSeen) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	var seen []upstreamSeen
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				head := make([]byte, 3)
				io.ReadFull(c, head)
				var s upstreamSeen
				if head[2] == 2 {
					c.Write([]byte{5, 2})
					b := make([]byte, 2)
					io.ReadFull(c, b)
					u := make([]byte, b[1])
					io.ReadFull(c, u)
					io.ReadFull(c, b[:1])
					p := make([]byte, b[0])
					io.ReadFull(c, p)
					s.user, s.pass = string(u), string(p)
					c.Write([]byte{1, 0})
				} else {
					c.Write([]byte{5, 0})
				}
				req := make([]byte, 4)
				io.ReadFull(c, req)
				s.atyp = req[3]
				switch req[3] {
				case 3:
					n := make([]byte, 1)
					io.ReadFull(c, n)
					h := make([]byte, n[0])
					io.ReadFull(c, h)
					s.host = string(h)
				case 1:
					h := make([]byte, 4)
					io.ReadFull(c, h)
					s.host = net.IP(h).String()
				case 4:
					h := make([]byte, 16)
					io.ReadFull(c, h)
					s.host = net.IP(h).String()
				}
				io.ReadFull(c, make([]byte, 2))
				mu.Lock()
				seen = append(seen, s)
				mu.Unlock()
				c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				b := make([]byte, 64)
				n, _ := c.Read(b)
				c.Write(append([]byte("echo:"), b[:n]...))
			}()
		}
	}()
	return ln.Addr().String(), func() []upstreamSeen {
		mu.Lock()
		defer mu.Unlock()
		return append([]upstreamSeen(nil), seen...)
	}
}

func isoTunnel(t *testing.T, cfg Config) *Tunnel {
	t.Helper()
	cfg.Listen = "127.0.0.1:0"
	tun, err := Start(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tun.Close)
	return tun
}

func TestPassSeparatorIsolatesMyConnections(t *testing.T) {
	for _, tc := range []struct {
		name  string
		sites []SiteGroup
	}{
		{"normal path", nil},
		{"listed site path", []SiteGroup{{Via: "tunnel", Hosts: []string{"hidden.onion"}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstream, seen := recordingUpstream(t)
			// The route's own credential differs from every id.
			tun := isoTunnel(t, Config{My: "fixed:cred@" + upstream, Mode: "my", User: "u", Pass: "p", PassSep: "_", Sites: tc.sites})
			for _, id := range []string{"alpha", "beta", "a_b"} {
				c, rep := socksConnect(t, tun.Addr(), "u_"+id, "p", "hidden.onion:443")
				if rep != 0 {
					t.Fatalf("id %q: reply %d", id, rep)
				}
				if got := roundTrip(t, c); got != "echo:hi" {
					t.Errorf("id %q: got %q", id, got)
				}
				c.Close()
			}
			got := seen()
			if len(got) != 3 {
				t.Fatalf("upstream saw %d connections: %+v", len(got), got)
			}
			for i, id := range []string{"alpha", "beta", "a_b"} {
				if want := (upstreamSeen{id, id, 3, "hidden.onion"}); got[i] != want {
					t.Errorf("connection %d: upstream saw %+v, want %+v (name, never an address)", i, got[i], want)
				}
			}
		})
	}
}

func TestPassSeparatorRefusals(t *testing.T) {
	upstream, seen := recordingUpstream(t)
	tun := isoTunnel(t, Config{My: upstream, Mode: "my", User: "u", Pass: "p", PassSep: "_"})
	for _, tc := range []struct{ user, pass string }{
		{"u", "p"},       // no separator
		{"u_", "p"},      // empty id
		{"x_a", "p"},     // wrong user
		{"u_a", "wrong"}, // wrong password
		{"", ""},
		{"_a", "p"},
	} {
		c, rep := socksConnect(t, tun.Addr(), tc.user, tc.pass, "example.org:443")
		c.Close()
		if rep != 0xff {
			t.Errorf("user %q pass %q: reply %d, want the auth refusal", tc.user, tc.pass, rep)
		}
	}
	if got := seen(); len(got) != 0 {
		t.Errorf("upstream saw %+v after refused logins", got)
	}
}

func TestWithoutPassSeparatorNothingChanges(t *testing.T) {
	upstream, seen := recordingUpstream(t)
	tun := isoTunnel(t, Config{My: "fixed:cred@" + upstream, Mode: "my", User: "u", Pass: "p"})
	c, rep := socksConnect(t, tun.Addr(), "u", "p", "example.org:443")
	if rep != 0 {
		t.Fatalf("reply %d", rep)
	}
	roundTrip(t, c)
	c.Close()
	c, rep = socksConnect(t, tun.Addr(), "u_alpha", "p", "example.org:443")
	c.Close()
	if rep != 0xff {
		t.Errorf("an id without -pass-separator: reply %d, want refusal", rep)
	}
	if got := seen(); len(got) != 1 || got[0].user != "fixed" || got[0].pass != "cred" {
		t.Errorf("upstream saw %+v, want the route's own credential", got)
	}
}

func TestPassSeparatorConfig(t *testing.T) {
	for _, tc := range []struct {
		cfg Config
		ok  bool
	}{
		{Config{User: "u", Pass: "p", PassSep: "_"}, true},
		{Config{User: "u", Pass: "p", PassSep: "::"}, true},
		{Config{User: "u", Pass: "p"}, true},
		{Config{PassSep: "_"}, false},                         // without user and password
		{Config{User: "u_x", Pass: "p", PassSep: "_"}, false}, // user holds the separator
		{Config{User: "u", Pass: "p", PassSep: " "}, false},
		{Config{User: "u", Pass: "p", PassSep: "a\nb"}, false},
	} {
		_, err := tc.cfg.Normalize()
		if (err == nil) != tc.ok {
			t.Errorf("%+v: err = %v", tc.cfg, err)
		}
	}
}

func TestSocksHandshakeIso(t *testing.T) {
	long := strings.Repeat("i", 255-2)
	for _, tc := range []struct {
		user, pass, sep string
		u, p            string
		ok              bool
		id              string
	}{
		{"u", "p", "_", "u_alpha", "p", true, "alpha"},
		{"u", "p", "_", "u_a_b", "p", true, "a_b"},
		{"u", "p", "::", "u::x", "p", true, "x"},
		{"u", "p", "_", "u_" + long, "p", true, long},
		{"u", "p", "_", "u", "p", false, ""},
		{"u", "p", "_", "u_", "p", false, ""},
		{"u", "p", "_", "v_a", "p", false, ""},
		{"u", "p", "_", "u_a", "q", false, ""},
		{"u", "p", "", "u", "p", true, ""},
		{"u", "p", "", "u_a", "p", false, ""},
	} {
		var in bytes.Buffer
		in.Write([]byte{5, 1, 2, 1, byte(len(tc.u))})
		in.WriteString(tc.u)
		in.WriteByte(byte(len(tc.p)))
		in.WriteString(tc.p)
		in.Write([]byte{5, 1, 0, 3, 3, 'a', 'b', 'c', 1, 187})
		rw := struct {
			io.Reader
			io.Writer
		}{&in, io.Discard}
		addr, id, err := socksHandshakeIso(rw, tc.user, tc.pass, tc.sep)
		if (err == nil) != tc.ok || id != tc.id || tc.ok && addr != "abc:443" {
			t.Errorf("%+v: addr %q id %q err %v", tc, addr, id, err)
		}
	}
}

func TestIsolationIdReachesOnlyTheMyClient(t *testing.T) {
	// Only my.go may read the id: every other client kind (http, wss, turn,
	// iroh, soar) is built from other files and so cannot see it.
	files, _ := filepath.Glob("*.go")
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") || f == "my.go" {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(b, []byte("isolationOf(")) || bytes.Contains(b, []byte("isolationKey")) {
			t.Errorf("%s reads the isolation id", f)
		}
	}
	// A pool whose my route is down hands the dial to a later route with the
	// id still in the context; that route's own credential is unchanged.
	var got atomic.Value
	other := &poolFixture{dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		got.Store(isolationOf(ctx))
		a, b := net.Pipe()
		b.Close()
		return a, nil
	}}
	pool := &routePool{clients: []soarClient{other}, ipv6: []bool{true}, kinds: []string{"wss"}, ids: []string{"w"}}
	conn, err := pool.DialContext(withIsolation(context.Background(), "alpha"), "tcp", "example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if got.Load() == nil {
		t.Fatal("route not dialled")
	}
}

func TestProbesKeepTheRouteCredential(t *testing.T) {
	upstream, seen := recordingUpstream(t)
	my, err := newMyClient("fixed:cred@" + upstream)
	if err != nil {
		t.Fatal(err)
	}
	pool := &routePool{clients: []soarClient{my}, ipv6: []bool{true}, kinds: []string{"my"}, ids: []string{"my"}}
	ctx := withIsolation(context.Background(), "alpha")
	for _, dial := range []dialFunc{pool.probeDialContext, pool.maintenanceDialContext} {
		c, err := dial(ctx, "tcp", "example.org:443")
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
	}
	time.Sleep(50 * time.Millisecond)
	got := seen()
	if len(got) != 2 {
		t.Fatalf("upstream saw %+v", got)
	}
	for _, s := range got {
		if s.user != "fixed" || s.pass != "cred" {
			t.Errorf("probe sent %q/%q, want the route's credential", s.user, s.pass)
		}
	}
}

func TestPinnedMyNeverFallsBackToDirect(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().String()
	ln.Close()
	var accepted atomic.Int32
	direct, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer direct.Close()
	go func() {
		for {
			c, err := direct.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			c.Close()
		}
	}()
	tun := isoTunnel(t, Config{My: closed, User: "u", Pass: "p"})
	if err := tun.SetMode("my"); err != nil {
		t.Fatal(err)
	}
	tun.mu.Lock()
	for _, g := range tun.groupsLocked() {
		g.slow.until = time.Now().Add(time.Hour) // a slow period for direct
	}
	tun.mu.Unlock()
	c, rep := socksConnect(t, tun.Addr(), "u", "p", direct.Addr().String())
	c.Close()
	if rep != repHostUnreachable {
		t.Errorf("reply %d, want host unreachable", rep)
	}
	time.Sleep(50 * time.Millisecond)
	if n := accepted.Load(); n != 0 {
		t.Errorf("a pinned my route dialled direct %d times", n)
	}
}

func TestSetModeClearsSlowPeriod(t *testing.T) {
	upstream, _ := recordingUpstream(t)
	tun := isoTunnel(t, Config{My: upstream})
	tun.mu.Lock()
	for _, g := range tun.groupsLocked() {
		g.slow.until = time.Now().Add(time.Hour)
	}
	tun.mu.Unlock()
	if err := tun.SetMode("my"); err != nil {
		t.Fatal(err)
	}
	tun.mu.Lock()
	defer tun.mu.Unlock()
	for _, g := range tun.groupsLocked() {
		if g.slow.active(time.Now()) {
			t.Errorf("group %s still in a slow period after pinning my", g.name)
		}
	}
}

func TestPinnedMyWithoutMyRouteIsAnError(t *testing.T) {
	tun := isoTunnel(t, Config{})
	if err := tun.SetMode("my"); err == nil {
		t.Error("SetMode(my) without a my route succeeded")
	}
	if tun.mode != ModeAuto {
		t.Errorf("mode %q after the refused switch", tun.mode)
	}
}

func TestIsolationIdStaysOutOfLogsAndStatus(t *testing.T) {
	const id = "SeCrEtIsoId7"
	// One upstream that works, then one that is down, so errors are logged too.
	upstream, _ := recordingUpstream(t)
	tun := isoTunnel(t, Config{My: upstream, Mode: "my", User: "u", Pass: "p", PassSep: "_"})
	c, rep := socksConnect(t, tun.Addr(), "u_"+id, "p", "example.org:443")
	if rep != 0 {
		t.Fatalf("reply %d", rep)
	}
	roundTrip(t, c)
	c.Close()
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := ln.Addr().String()
	ln.Close()
	down := isoTunnel(t, Config{My: closed, Mode: "my", User: "u", Pass: "p", PassSep: "_"})
	c, _ = socksConnect(t, down.Addr(), "u_"+id, "p", "example.org:443")
	c.Close()
	c, _ = socksConnect(t, down.Addr(), "u_"+id, "wrongpass", "example.org:443")
	c.Close()
	time.Sleep(100 * time.Millisecond)
	for _, tt := range []*Tunnel{tun, down} {
		st := tt.Status(200)
		b, err := json.Marshal(st)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(b, []byte(id)) {
			t.Errorf("status holds the isolation id: %s", b)
		}
		for _, e := range tt.log.last(200) {
			if strings.Contains(e.Msg, id) {
				t.Errorf("log holds the isolation id: %s", e.Msg)
			}
		}
	}
}
