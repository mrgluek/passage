package tunnel

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func shortFreeze(t *testing.T) {
	t.Helper()
	old := freezeQuiet
	freezeQuiet = 60 * time.Millisecond
	t.Cleanup(func() { freezeQuiet = old })
}

// tlsStream is records of body bytes each (type 23), cut after n bytes.
func tlsStream(n, body int) []byte {
	var out []byte
	for len(out) < n {
		out = append(out, 0x17, 3, 3, byte(body>>8), byte(body))
		out = append(out, make([]byte, body)...)
	}
	return out[:n]
}

func TestFreezeWatchTable(t *testing.T) {
	shortFreeze(t)
	rec := 4096 + 5
	cases := []struct {
		name   string
		chunks [][]byte
		old    time.Duration // age of the connection at the last bytes
		want   bool
	}{
		{"mid-record", [][]byte{tlsStream(3*rec+1000, 4096)}, 0, true},
		{"split across reads", [][]byte{tlsStream(100, 4096)[:3], tlsStream(100, 4096)[3:]}, 0, true},
		{"cut inside a header", [][]byte{tlsStream(rec+3, 4096)}, 0, true},
		{"record boundary", [][]byte{tlsStream(3*rec, 4096)}, 0, false},
		{"not TLS", [][]byte{[]byte("HTTP/1.1 200 OK\r\nContent-Length: 99999\r\n\r\nxx")}, 0, false},
		{"unknown first bytes", [][]byte{{0x00, 0x03, 0x03, 0x10, 0x00, 1, 2, 3}}, 0, false},
		{"past 64 KB", [][]byte{tlsStream(70<<10+10, 16000)}, 0, false},
		{"older than a minute", [][]byte{tlsStream(rec+500, 4096)}, 2 * time.Minute, false},
		{"absurd record length", [][]byte{{0x17, 3, 3, 0xff, 0xff, 1}}, 0, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fired := make(chan int64, 4)
			f := newFreezeWatch(func(kb int64) { fired <- kb })
			defer f.stop()
			f.started = time.Now().Add(-c.old)
			for _, b := range c.chunks {
				f.feed(b)
			}
			select {
			case <-fired:
				if !c.want {
					t.Fatal("fired")
				}
				time.Sleep(3 * freezeQuiet)
				if len(fired) != 0 {
					t.Fatal("fired twice")
				}
			case <-time.After(5 * freezeQuiet):
				if c.want {
					t.Fatal("did not fire")
				}
			}
		})
	}
}

func TestFreezeWatchSlowButMovingStreamDoesNotFire(t *testing.T) {
	shortFreeze(t)
	var n atomic.Int32
	f := newFreezeWatch(func(int64) { n.Add(1) })
	defer f.stop()
	s := tlsStream(4101, 4096)
	for i := 0; i < len(s); i += 700 { // mid-record, but bytes keep coming
		f.feed(s[i:min(i+700, len(s))])
		time.Sleep(freezeQuiet / 3)
	}
	time.Sleep(3 * freezeQuiet) // finished at a boundary
	if n.Load() != 0 {
		t.Fatal("fired on a stream that kept coming")
	}
}

// frozenServer sends n bytes of TLS records and stops, as a path that drops
// everything after a while. It keeps reading so the client's writes pass.
func frozenServer(n, body int, closed *atomic.Bool) dialFunc {
	return func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			b.Read(make([]byte, 4096))
			b.Write(tlsStream(n, body))
			io.Copy(io.Discard, b)
			closed.Store(true)
		}()
		return a, nil
	}
}

func TestSiteFrozenMidRecordIsClosedAndMarked(t *testing.T) {
	shortFreeze(t)
	var closed atomic.Bool
	tt := newBrowserTunnel(t, testSites, failDialer(new(atomic.Int32)), echoDialer("t:", new(atomic.Int32)))
	tt.strategies = []strategy{{"tlsfrag:1", frozenServer(16<<10+700, 4096, &closed)}}
	c, rep := browserSocks(t, tt, "example.org", nil)
	if rep != 0 {
		t.Fatal(rep)
	}
	c.Write([]byte("GET / first"))
	got, err := io.ReadAll(c) // the browser's side is closed, not left hanging
	if err != nil && !strings.Contains(err.Error(), "reset") {
		t.Fatal(err)
	}
	if len(got) < 16<<10 || len(got) > 17<<10+100 {
		t.Fatalf("browser got %d bytes", len(got))
	}
	waitFor(t, closed.Load)
	e := tt.sites.match("example.org")
	if !e.strategyBadUntil("tlsfrag:1").After(time.Now()) {
		t.Fatal("the frozen way was not marked")
	}
	found := false
	for _, l := range tt.log.last(50) {
		if strings.Contains(l.Msg, "frozen: site #1 (smart) smart:tlsfrag:1 after 16 KB") {
			found = true
		}
	}
	if !found {
		t.Fatal("no log line")
	}
	f := tt.Status(0).Frozen
	if f == nil || f.Total != 1 || f.Ways["smart"] != 1 || f.Groups["site"] != 1 || f.KB["12-20"] != 1 {
		t.Fatalf("%+v", f)
	}
}

func TestTunnelSiteFreezesTwiceGoTunnelOnly(t *testing.T) {
	shortFreeze(t)
	var now atomic.Int64
	now.Store(time.Now().UnixNano())
	var closed atomic.Bool
	tt := newBrowserTunnel(t, testSites, failDialer(new(atomic.Int32)), echoDialer("t:", new(atomic.Int32)))
	tt.now = func() time.Time { return time.Unix(0, now.Load()) }
	tt.strategies = []strategy{{"tlsfrag:1", frozenServer(8<<10+100, 4096, &closed)}}
	useFakeSiteTimer(tt)
	e := tt.sites.match("example.net")
	for i := 0; i < 2; i++ {
		c, _ := browserSocks(t, tt, "example.net", nil)
		c.Write([]byte("GET / first"))
		io.ReadAll(c)
		waitFor(t, func() bool {
			e.mu.Lock()
			defer e.mu.Unlock()
			return len(e.badStrategy) > 0
		})
		e.mu.Lock()
		e.badStrategy = nil
		e.mu.Unlock()
		closed.Store(false)
	}
	waitFor(t, func() bool { return e.tunnelOnlyNow(time.Unix(0, now.Load())) })
}

func TestSiteStoppedAtRecordBoundaryIsNoFreeze(t *testing.T) {
	shortFreeze(t)
	var closed atomic.Bool
	tt := newBrowserTunnel(t, testSites, failDialer(new(atomic.Int32)), echoDialer("t:", new(atomic.Int32)))
	tt.strategies = []strategy{{"tlsfrag:1", frozenServer(3*(4096+5), 4096, &closed)}}
	c, _ := browserSocks(t, tt, "example.org", nil)
	defer c.Close()
	c.Write([]byte("GET / first"))
	io.ReadFull(c, make([]byte, 3*(4096+5)))
	time.Sleep(5 * freezeQuiet)
	if _, err := c.Write([]byte("still open")); err != nil || closed.Load() || tt.Status(0).Frozen != nil {
		t.Fatal("an idle connection at a record boundary was cut")
	}
}

func TestSiteLongPollIsNoFreeze(t *testing.T) {
	shortFreeze(t)
	// Each answer is complete; the next one comes after a long wait.
	dial := func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			b.Read(make([]byte, 4096))
			for i := 0; i < 3; i++ {
				time.Sleep(3 * freezeQuiet)
				if _, err := b.Write(tlsStream(500, 495)); err != nil {
					return
				}
			}
		}()
		return a, nil
	}
	tt := newBrowserTunnel(t, testSites, failDialer(new(atomic.Int32)), echoDialer("t:", new(atomic.Int32)))
	tt.strategies = []strategy{{"tlsfrag:1", dial}}
	c, _ := browserSocks(t, tt, "example.org", nil)
	defer c.Close()
	c.Write([]byte("GET / poll"))
	if _, err := io.ReadFull(c, make([]byte, 1500)); err != nil {
		t.Fatal(err)
	}
	if tt.Status(0).Frozen != nil {
		t.Fatal("a long poll counted as a freeze")
	}
}

func TestSiteNonTLSStopIsNoFreeze(t *testing.T) {
	shortFreeze(t)
	var closed atomic.Bool
	dial := func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			b.Read(make([]byte, 4096))
			b.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 99999\r\n\r\n" + strings.Repeat("x", 3000)))
			io.Copy(io.Discard, b)
			closed.Store(true)
		}()
		return a, nil
	}
	tt := newBrowserTunnel(t, testSites, failDialer(new(atomic.Int32)), echoDialer("t:", new(atomic.Int32)))
	tt.strategies = []strategy{{"tlsfrag:1", dial}}
	c, _ := browserSocks(t, tt, "example.org", nil)
	defer c.Close()
	c.Write([]byte("GET / first"))
	io.ReadFull(c, make([]byte, 3000))
	time.Sleep(5 * freezeQuiet)
	if closed.Load() || tt.Status(0).Frozen != nil {
		t.Fatal("a plain stream was cut")
	}
}

func TestGroupFrozenConnectionIsClosedAndCounted(t *testing.T) {
	shortFreeze(t)
	var closed atomic.Bool
	tt := newTestTunnel(t, ModeAuto, frozenServer(16<<10+700, 4096, &closed), echoDialer("t:", new(atomic.Int32)))
	c, code := socksConnect(t, tt.Addr(), "u", "p", "192.0.2.10:443")
	if code != repSucceeded {
		t.Fatalf("code %d", code)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write([]byte("GET / first"))
	got, _ := io.ReadAll(c)
	if len(got) < 16<<10 {
		t.Fatalf("client got %d bytes", len(got))
	}
	waitFor(t, closed.Load)
	f := tt.Status(0).Frozen
	if f == nil || f.Total != 1 || f.Ways["direct"] != 1 || f.Groups["other"] != 1 {
		t.Fatalf("%+v", f)
	}
	found := false
	for _, l := range tt.log.last(50) {
		if l.Msg == "frozen: other direct after 16 KB" {
			found = true
		}
	}
	if !found {
		t.Fatal("no log line")
	}
}

func TestGroupBoundaryAndPlainStreamsAreNotFrozen(t *testing.T) {
	shortFreeze(t)
	for name, payload := range map[string][]byte{
		"boundary": tlsStream(2*(4096+5), 4096),
		"plain":    []byte(strings.Repeat("x", 9000)),
	} {
		t.Run(name, func(t *testing.T) {
			var closed atomic.Bool
			dial := func(context.Context, string, string) (net.Conn, error) {
				a, b := net.Pipe()
				go func() {
					b.Read(make([]byte, 4096))
					b.Write(payload)
					io.Copy(io.Discard, b)
					closed.Store(true)
				}()
				return a, nil
			}
			tt := newTestTunnel(t, ModeAuto, dial, echoDialer("t:", new(atomic.Int32)))
			c, _ := socksConnect(t, tt.Addr(), "u", "p", "192.0.2.10:443")
			defer c.Close()
			c.Write([]byte("GET /"))
			io.ReadFull(c, make([]byte, len(payload)))
			time.Sleep(5 * freezeQuiet)
			if closed.Load() || tt.Status(0).Frozen != nil {
				t.Fatal("cut")
			}
		})
	}
}

type addrConn struct {
	net.Conn
	addr net.Addr
}

func (c addrConn) RemoteAddr() net.Addr { return c.addr }

func TestFreezeCountersLogLimitAndReportRoundTrip(t *testing.T) {
	tt := newTestTunnel(t, ModeAuto, nil, nil)
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	c := addrConn{a, &net.TCPAddr{IP: net.ParseIP("192.0.2.77"), Port: 443}}
	v6 := addrConn{a, &net.TCPAddr{IP: net.ParseIP("2001:db8:1:2::9"), Port: 443}}
	for i := 0; i < 5; i++ {
		tt.noteFreeze("telegram", "direct", 16, c, false)
	}
	tt.noteFreeze("site", "smart", 3, v6, false)
	tt.noteFreeze("site", "tunnel", 30, c, true) // the tunnel's address is not a network
	lines := 0
	for _, l := range tt.log.last(50) {
		if strings.HasPrefix(l.Msg, "frozen: telegram direct") {
			lines++
		}
	}
	if lines != 1 {
		t.Fatalf("%d log lines for 5 freezes in a minute", lines)
	}
	f := tt.Status(0).Frozen
	if f.Total != 7 || f.Ways["direct"] != 5 || f.Groups["telegram"] != 5 || f.KB["12-20"] != 5 || f.KB["<4"] != 1 || f.KB["20-64"] != 1 {
		t.Fatalf("%+v", f)
	}
	if len(f.Networks) != 2 || f.Networks[0] != (FreezeNet{"192.0.2.0/24", 5}) || f.Networks[1].Net != "2001:db8:1::/48" {
		t.Fatalf("%+v", f.Networks)
	}
	raw, err := json.Marshal(tt.Status(0))
	if err != nil {
		t.Fatal(err)
	}
	var back Status
	if err := json.Unmarshal(raw, &back); err != nil || back.Frozen == nil || back.Frozen.Total != 7 || back.Frozen.Networks[0].Count != 5 {
		t.Fatalf("%v %+v", err, back.Frozen)
	}
	if strings.Contains(string(raw), "192.0.2.77") {
		t.Fatal("an address in the report")
	}
}

func TestReportWithoutFrozenStillParses(t *testing.T) {
	var s Status
	if err := json.Unmarshal([]byte(`{"mode":"auto","route":"direct","stats":{},"groups":{}}`), &s); err != nil || s.Frozen != nil {
		t.Fatal(err, s.Frozen)
	}
	raw, _ := json.Marshal(Status{})
	if strings.Contains(string(raw), `"frozen"`) {
		t.Fatal("empty field written")
	}
}

func TestFreezeWatchIsConstantSize(t *testing.T) {
	f := newFreezeWatch(func(int64) {})
	defer f.stop()
	s := tlsStream(32<<10, 4096)
	if allocs := testing.AllocsPerRun(20, func() {
		f.mu.Lock()
		f.off, f.total, f.remaining, f.hdrN = false, 0, 0, 0
		f.mu.Unlock()
		f.feed(s[:len(s)/2])
		f.stop()
	}); allocs > 1 {
		t.Fatalf("%v allocations per feed", allocs)
	}
}

// A stall and a freeze of one connection count as one early stall, and the
// freeze is logged once.
func TestOneConnectionCountsOnceTowardTunnelOnly(t *testing.T) {
	tt := newBrowserTunnel(t, testSites, failDialer(new(atomic.Int32)), echoDialer("t:", new(atomic.Int32)))
	e := tt.sites.match("example.net")
	now := time.Now()
	way := siteWay{route: RouteDirect}
	relay := func() *siteRelay { return &siteRelay{t: tt, entry: e} }
	first := relay()
	if !first.claimEarly() || !e.tunnel || e.noteEarlyStall(now) {
		t.Fatal("first early stall")
	}
	a, b := net.Pipe()
	defer b.Close()
	first.frozenOn(a, way, 16) // the same connection freezes after its stall
	if e.tunnelOnlyNow(now) {
		t.Fatal("one connection started tunnel-only")
	}
	lines := 0
	for _, l := range tt.log.last(50) {
		if strings.Contains(l.Msg, "frozen:") {
			lines++
		}
	}
	if lines != 1 {
		t.Fatalf("%d frozen lines", lines)
	}
	// A second connection does count.
	c, d := net.Pipe()
	defer d.Close()
	relay().frozenOn(c, way, 16)
	if !e.tunnelOnlyNow(now) {
		t.Fatal("two connections did not start tunnel-only")
	}
}

// The soft network path (NetworkChanged without a router restart) keeps the
// freeze counters and the event log.
func TestNetworkChangedKeepsFreezeCounters(t *testing.T) {
	shortFreeze(t)
	var closed atomic.Bool
	tt := newTestTunnel(t, ModeAuto, frozenServer(16<<10+700, 4096, &closed), echoDialer("t:", new(atomic.Int32)))
	c, code := socksConnect(t, tt.Addr(), "u", "p", "192.0.2.10:443")
	if code != repSucceeded {
		t.Fatalf("code %d", code)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write([]byte("GET / first"))
	io.ReadAll(c)
	waitFor(t, closed.Load)
	before := tt.Status(0).Frozen
	if before == nil || before.Total != 1 {
		t.Fatalf("%+v", before)
	}
	tt.NetworkChanged()
	after := tt.Status(0).Frozen
	if after == nil || after.Total != before.Total || after.Ways["direct"] != 1 || after.Groups["other"] != 1 {
		t.Fatalf("freeze counters changed: %+v", after)
	}
}
