package tunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func switchWait(t *testing.T, d time.Duration) {
	t.Helper()
	old := siteSwitchWait
	siteSwitchWait = d
	t.Cleanup(func() { siteSwitchWait = old })
}

// silentServer accepts the connection, reads what comes and never answers,
// as when DPI drops the ClientHello.
func silentServer(calls *atomic.Int32) dialFunc {
	return func(context.Context, string, string) (net.Conn, error) {
		calls.Add(1)
		a, b := net.Pipe()
		go io.Copy(io.Discard, b)
		return a, nil
	}
}

// recordingEcho answers each read with prefix+data and keeps what it got.
type recordingEcho struct {
	mu    sync.Mutex
	got   []byte
	calls atomic.Int32
}

func (r *recordingEcho) dial(prefix string) dialFunc {
	return func(context.Context, string, string) (net.Conn, error) {
		r.calls.Add(1)
		a, b := net.Pipe()
		go func() {
			buf := make([]byte, 1024)
			for {
				n, err := b.Read(buf)
				if n > 0 {
					r.mu.Lock()
					r.got = append(r.got, buf[:n]...)
					r.mu.Unlock()
					b.Write(append([]byte(prefix), buf[:n]...))
					b.Close() // one answer, as echoDialer
					return
				}
				if err != nil {
					return
				}
			}
		}()
		return a, nil
	}
}

func TestSiteSwitchesToAStrategyWhenDirectNeverAnswers(t *testing.T) {
	switchWait(t, 100*time.Millisecond)
	var d atomic.Int32
	smart := &recordingEcho{}
	tt := newBrowserTunnel(t, testSites, silentServer(&d), echoDialer("t:", new(atomic.Int32)))
	tt.strategies = []strategy{{"tlsfrag", smart.dial("s:")}}
	c, rep := browserSocks(t, tt, "example.org", nil)
	if rep != 0 {
		t.Fatal(rep)
	}
	start := time.Now()
	if got := tlsRoundTrip(t, c); got != "s:"+string(helloHi) {
		t.Fatalf("%q", got)
	}
	if took := time.Since(start); took < 100*time.Millisecond || took > 2*time.Second {
		t.Fatalf("switched after %v", took)
	}
	smart.mu.Lock()
	if string(smart.got) != string(helloHi) {
		t.Fatalf("replayed %q", smart.got)
	}
	smart.mu.Unlock()
	e := tt.sites.match("example.org")
	if !e.badUntil(RouteDirect).After(time.Now()) {
		t.Fatal("the silent way was not marked")
	}
	// The next connection starts on the strategy that answered.
	waitFor(t, func() bool {
		w, ok := e.winner(time.Now())
		return ok && w.route == RouteSmart && w.strategy == "tlsfrag"
	})
	c2, _ := browserSocks(t, tt, "example.org", nil)
	if got := roundTrip(t, c2); got != "s:hi" || d.Load() != 1 {
		t.Fatalf("%q, direct dials %d", got, d.Load())
	}
}

func TestSiteThatAnswersDoesNotSwitch(t *testing.T) {
	switchWait(t, 50*time.Millisecond)
	smart := &recordingEcho{}
	tt := newBrowserTunnel(t, testSites, echoDialer("d:", new(atomic.Int32)), echoDialer("t:", new(atomic.Int32)))
	tt.strategies = []strategy{{"tlsfrag", smart.dial("s:")}}
	c, _ := browserSocks(t, tt, "example.org", nil)
	if got := roundTrip(t, c); got != "d:hi" {
		t.Fatalf("%q", got)
	}
	time.Sleep(150 * time.Millisecond)
	if smart.calls.Load() != 0 {
		t.Fatal("switched although the site answered")
	}
}

// After the site's first byte the connection stays where it is, even if
// the site then goes quiet.
func TestSiteNeverSwitchesAfterTheFirstByte(t *testing.T) {
	switchWait(t, 50*time.Millisecond)
	once := func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			buf := make([]byte, 64)
			b.Read(buf)
			b.Write([]byte("x"))
			io.Copy(io.Discard, b) // then silence
		}()
		return a, nil
	}
	smart := &recordingEcho{}
	tt := newBrowserTunnel(t, testSites, once, echoDialer("t:", new(atomic.Int32)))
	tt.strategies = []strategy{{"tlsfrag", smart.dial("s:")}}
	c, _ := browserSocks(t, tt, "example.org", nil)
	c.Write([]byte("hi"))
	one := make([]byte, 1)
	if _, err := io.ReadFull(c, one); err != nil || one[0] != 'x' {
		t.Fatal(err)
	}
	c.Write([]byte("more"))
	time.Sleep(200 * time.Millisecond)
	if smart.calls.Load() != 0 {
		t.Fatal("switched after the first byte")
	}
	c.Close()
}

// A tunnel site whose first way gets no reply goes to the tunnel next,
// not through the other strategies first.
func TestTunnelSiteGoesToTheTunnelAfterNoReply(t *testing.T) {
	switchWait(t, 50*time.Millisecond)
	var d, s atomic.Int32
	tun := &recordingEcho{}
	tt := newBrowserTunnel(t, testSites, silentServer(&d), tun.dial("t:"))
	tt.strategies = []strategy{{"split", silentServer(&s)}, {"other", silentServer(&s)}}
	useFakeSiteTimer(tt) // the dial race is not what is tested here
	c, rep := browserSocks(t, tt, "example.net", nil)
	if rep != 0 {
		t.Fatal(rep)
	}
	start := time.Now()
	if got := tlsRoundTrip(t, c); got != "t:"+string(helloHi) || time.Since(start) > time.Second {
		t.Fatalf("%q after %v", got, time.Since(start))
	}
	if s.Load() > 1 {
		t.Fatalf("%d strategy dials before the tunnel", s.Load())
	}
}

// Sites use the strategies even when the router chose none for the apps.
func TestSitesUseStrategiesWithoutTheRoutersChoice(t *testing.T) {
	smart := &recordingEcho{}
	tt := newBrowserTunnel(t, testSites, failDialer(new(atomic.Int32)), echoDialer("t:", new(atomic.Int32)))
	tt.ways[RouteSmart] = way{}
	tt.strategies = []strategy{{"disorder", smart.dial("s:")}}
	c, rep := browserSocks(t, tt, "example.org", nil)
	if rep != 0 || roundTrip(t, c) != "s:hi" {
		t.Fatal(rep)
	}
}

func stallWait(t *testing.T, d time.Duration) {
	t.Helper()
	old := siteStallWait
	siteStallWait = d
	t.Cleanup(func() { siteStallWait = old })
}

// answerOnce replies to the first request and then never again.
func answerOnce(context.Context, string, string) (net.Conn, error) {
	a, b := net.Pipe()
	go func() {
		buf := make([]byte, 4096)
		b.Read(buf)
		b.Write(make([]byte, 3000))
		io.Copy(io.Discard, b)
	}()
	return a, nil
}

func stallLines(tt *Tunnel) (n int) {
	for _, e := range tt.log.last(50) {
		if strings.Contains(e.Msg, "stalled on") {
			n++
		}
	}
	return
}

func TestSiteStallAfterTheFirstReplyMarksTheWay(t *testing.T) {
	stallWait(t, 50*time.Millisecond)
	tt := newBrowserTunnel(t, testSites, answerOnce, echoDialer("t:", new(atomic.Int32)))
	c, _ := browserSocks(t, tt, "example.org", nil)
	defer c.Close()
	c.Write([]byte("GET / first"))
	io.ReadFull(c, make([]byte, 3000))
	c.Write(make([]byte, 200)) // a second request that never gets an answer
	// The way is marked bad before the line is logged: wait for the line.
	waitFor(t, func() bool { return stallLines(tt) == 1 })
	if !tt.sites.match("example.org").badUntil(RouteDirect).After(time.Now()) {
		t.Fatal("the way was not marked")
	}
	for _, e := range tt.log.last(50) {
		if strings.Contains(e.Msg, "stalled on") && !strings.Contains(e.Msg, "site #1 (smart) stalled on direct after 2 KB") {
			t.Fatal(e.Msg)
		}
	}
	if _, err := c.Write([]byte("still open")); err != nil {
		t.Fatal("the stalled connection was cut")
	}
}

func TestQuietSiteConnectionIsNoStall(t *testing.T) {
	stallWait(t, 30*time.Millisecond)
	tt := newBrowserTunnel(t, testSites, answerOnce, echoDialer("t:", new(atomic.Int32)))
	c, _ := browserSocks(t, tt, "example.org", nil)
	defer c.Close()
	c.Write([]byte("GET / first"))
	io.ReadFull(c, make([]byte, 3000))
	c.Write(make([]byte, 30)) // an acknowledgement, not a request
	time.Sleep(200 * time.Millisecond)
	if tt.sites.match("example.org").badUntil(RouteDirect).After(time.Now()) || stallLines(tt) != 0 {
		t.Fatal("an idle connection counted as a stall")
	}
}

// answerN replies to the first request with n bytes and then never again.
func answerN(n int) dialFunc {
	return func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			b.Read(make([]byte, 4096))
			b.Write(make([]byte, n))
			io.Copy(io.Discard, b)
		}()
		return a, nil
	}
}

// stallAfter opens a connection to host, takes n reply bytes, sends a second
// request and waits for the stall line.
func stallAfter(t *testing.T, tt *Tunnel, host string, n int) string {
	t.Helper()
	c, rep := browserSocks(t, tt, host, nil)
	if rep != 0 {
		t.Fatal(rep)
	}
	t.Cleanup(func() { c.Close() })
	c.Write([]byte("GET / first"))
	if _, err := io.ReadFull(c, make([]byte, n)); err != nil {
		t.Fatal(err)
	}
	c.Write(make([]byte, 200))
	var line string
	waitFor(t, func() bool {
		for _, e := range tt.log.last(50) {
			if strings.Contains(e.Msg, "stalled on") {
				line = e.Msg
				return true
			}
		}
		return false
	})
	return line
}

func TestTunnelStallIsNotMarked(t *testing.T) {
	stallWait(t, 50*time.Millisecond)
	tt := newBrowserTunnel(t, testSites, failDialer(new(atomic.Int32)), answerN(3000))
	useFakeSiteTimer(tt)
	line := stallAfter(t, tt, "example.net", 3000)
	if !strings.HasSuffix(line, "(not marked)") || tt.sites.match("example.net").badUntil(RouteTunnel).After(time.Now()) {
		t.Fatalf("%q", line)
	}
}

func TestEarlySmartStallIsMarked(t *testing.T) {
	stallWait(t, 50*time.Millisecond)
	tt := newBrowserTunnel(t, testSites, failDialer(new(atomic.Int32)), echoDialer("t:", new(atomic.Int32)))
	tt.strategies = []strategy{{"tlsfrag:1", answerN(20 << 10)}}
	line := stallAfter(t, tt, "example.org", 20<<10)
	if strings.Contains(line, "not marked") || !strings.Contains(line, "stalled on smart:tlsfrag:1 after 20 KB") ||
		!tt.sites.match("example.org").strategyBadUntil("tlsfrag:1").After(time.Now()) {
		t.Fatalf("%q", line)
	}
}

func TestLateSmartStallNamesTheStrategy(t *testing.T) {
	stallWait(t, 50*time.Millisecond)
	old := siteStallEarlyAge
	siteStallEarlyAge = 10 * time.Millisecond
	t.Cleanup(func() { siteStallEarlyAge = old })
	tt := newBrowserTunnel(t, testSites, failDialer(new(atomic.Int32)), echoDialer("t:", new(atomic.Int32)))
	tt.strategies = []strategy{{"tlsfrag:1", answerN(3000)}}
	line := stallAfter(t, tt, "example.org", 3000)
	if !strings.Contains(line, "stalled on smart:tlsfrag:1 after") || !strings.HasSuffix(line, "(not marked)") {
		t.Fatalf("%q", line)
	}
	// The statistics count the route, not the strategy.
	l := tt.siteDiag()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.stats) == 0 {
		t.Fatal("no statistics")
	}
	for k := range l.stats {
		if strings.HasPrefix(k.route, "smart:") {
			t.Fatalf("row %q", k.route)
		}
	}
}

func TestLateQuietIsNotMarked(t *testing.T) {
	stallWait(t, 50*time.Millisecond)
	// After 200 KB.
	tt := newBrowserTunnel(t, testSites, answerN(200<<10), echoDialer("t:", new(atomic.Int32)))
	if line := stallAfter(t, tt, "example.org", 200<<10); !strings.HasSuffix(line, "(not marked)") || tt.sites.match("example.org").badUntil(RouteDirect).After(time.Now()) {
		t.Fatalf("after 200 KB: %q", line)
	}
	// After the early phase (two minutes, shortened here).
	old := siteStallEarlyAge
	siteStallEarlyAge = 10 * time.Millisecond
	t.Cleanup(func() { siteStallEarlyAge = old })
	tt2 := newBrowserTunnel(t, testSites, answerN(3000), echoDialer("t:", new(atomic.Int32)))
	if line := stallAfter(t, tt2, "example.org", 3000); !strings.HasSuffix(line, "(not marked)") || tt2.sites.match("example.org").badUntil(RouteDirect).After(time.Now()) {
		t.Fatalf("late: %q", line)
	}
}

func TestTunnelSiteGoesToTheTunnelAfterAnEarlyStall(t *testing.T) {
	stallWait(t, 50*time.Millisecond)
	var now atomic.Int64
	now.Store(time.Now().UnixNano())
	var d, s atomic.Int32
	strat := answerN(20 << 10)
	counted := func(context.Context, string, string) (net.Conn, error) {
		s.Add(1)
		return strat(context.Background(), "", "")
	}
	tu := &recordingEcho{}
	tt := newBrowserTunnel(t, testSites, failDialer(&d), tu.dial("t:"))
	tt.now = func() time.Time { return time.Unix(0, now.Load()) }
	tt.strategies = []strategy{{"tlsfrag:1", counted}}
	clock := useFakeSiteTimer(tt)
	line := stallAfter(t, tt, "example.net", 20<<10)
	if strings.Contains(line, "not marked") {
		t.Fatal(line)
	}
	e := tt.sites.match("example.net")
	if e.tunnelOnlyNow(time.Unix(0, now.Load())) {
		t.Fatal("one stall was enough for 24 h")
	}
	// A second early stall soon after: now the tunnel only.
	e.mu.Lock()
	e.badStrategy = nil
	e.mu.Unlock()
	stallAgain(t, tt, "example.net", 20<<10)
	waitFor(t, func() bool {
		for _, e := range tt.log.last(50) {
			if strings.Contains(e.Msg, "site #2 (tunnel) uses the tunnel for 24 h after a stall on smart:tlsfrag:1") {
				return true
			}
		}
		return false
	})
	// The next connection goes to the tunnel at once.
	d0, s0, timers := d.Load(), s.Load(), len(clock.asked)
	res := <-dialSiteAsync(tt, "example.net")
	if res.err != nil || res.route != RouteTunnel || d.Load() != d0 || s.Load() != s0 || len(clock.asked) != timers {
		t.Fatalf("%+v; direct %d->%d, smart %d->%d", res, d0, d.Load(), s0, s.Load())
	}
	res.conn.Close()
	// 24 hours later the race is back.
	now.Add(int64(siteTunnelOnlyFor + time.Minute))
	tt.sites.match("example.net").clear(RouteDirect)
	res = <-dialSiteAsync(tt, "example.net")
	// The direct attempt runs beside the others: wait for it to show up.
	waitFor(t, func() bool { return d.Load() > d0 })
	if res.conn != nil {
		res.conn.Close()
	}
}

func TestTunnelOnlyEndsOnNetworkChangeAndTunnelFailure(t *testing.T) {
	tt := newBrowserTunnel(t, testSites, failDialer(new(atomic.Int32)), echoDialer("t:", new(atomic.Int32)))
	e := tt.sites.match("example.net")
	e.useTunnelOnly(time.Now())
	tt.NetworkChanged()
	if e.tunnelOnlyNow(time.Now()) {
		t.Fatal("kept after a network change")
	}
	e.useTunnelOnly(time.Now())
	e.markBad(RouteTunnel, time.Now().Add(siteBadFor))
	if e.tunnelOnlyNow(time.Now()) {
		t.Fatal("kept after the tunnel failed")
	}
}

func TestSmartSiteStallKeepsTodaysRule(t *testing.T) {
	stallWait(t, 50*time.Millisecond)
	tt := newBrowserTunnel(t, testSites, failDialer(new(atomic.Int32)), echoDialer("t:", new(atomic.Int32)))
	tt.strategies = []strategy{{"tlsfrag:1", answerN(20 << 10)}}
	stallAfter(t, tt, "example.org", 20<<10)
	e := tt.sites.match("example.org")
	if e.tunnelOnlyNow(time.Now()) || !e.strategyBadUntil("tlsfrag:1").After(time.Now()) {
		t.Fatal("smart site rule changed")
	}
	for _, l := range tt.log.last(50) {
		if strings.Contains(l.Msg, "uses the tunnel") {
			t.Fatal(l.Msg)
		}
	}
}

// stallAgain is stallAfter for a later connection: it waits for a new stall line.
func stallAgain(t *testing.T, tt *Tunnel, host string, n int) {
	t.Helper()
	// The line limit allows one stall line a minute per site: wait for the mark instead.
	c, rep := browserSocks(t, tt, host, nil)
	if rep != 0 {
		t.Fatal(rep)
	}
	t.Cleanup(func() { c.Close() })
	c.Write([]byte("GET / first"))
	if _, err := io.ReadFull(c, make([]byte, n)); err != nil {
		t.Fatal(err)
	}
	c.Write(make([]byte, 200))
	e := tt.sites.match(host)
	waitFor(t, func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		return len(e.badStrategy) > 0
	})
}

// slowServer answers each first read after delay.
func slowServer(delay time.Duration) dialFunc {
	return func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			buf := make([]byte, 64<<10)
			n, _ := b.Read(buf)
			for m := n; m > 0 && m == len(buf); m, _ = b.Read(buf) {
			}
			time.Sleep(delay)
			b.Write([]byte("late"))
			b.Close()
		}()
		return a, nil
	}
}

// A slow site with nowhere to switch to is waited for, not cut, not marked.
func TestSlowSiteWithNoOtherWayIsWaitedFor(t *testing.T) {
	switchWait(t, 30*time.Millisecond)
	tt := newBrowserTunnel(t, testSites, slowServer(200*time.Millisecond), echoDialer("t:", new(atomic.Int32)))
	c, _ := browserSocks(t, tt, "example.org", nil)
	if got := roundTrip(t, c); got != "late" {
		t.Fatalf("%q", got)
	}
	if tt.sites.match("example.org").badUntil(RouteDirect).After(time.Now()) {
		t.Fatal("a slow site marked its only way")
	}
}

// More than the replay buffer before the reply: no switch, no mark, the reply comes.
func TestBigFirstFlightIsNotSwitched(t *testing.T) {
	switchWait(t, 30*time.Millisecond)
	var s atomic.Int32
	tt := newBrowserTunnel(t, testSites, slowServer(200*time.Millisecond), echoDialer("t:", new(atomic.Int32)))
	tt.strategies = []strategy{{"split", silentServer(&s)}}
	c, _ := browserSocks(t, tt, "example.org", nil)
	c.Write(make([]byte, siteReplayMax+1000))
	got, _ := io.ReadAll(c)
	if string(got) != "late" || s.Load() != 0 || tt.sites.match("example.org").badUntil(RouteDirect).After(time.Now()) {
		t.Fatalf("%q, strategy dials %d", got, s.Load())
	}
}

// Small writes after the reply do not add up to a waiting request.
func TestSmallWritesAfterTheReplyAreNoStall(t *testing.T) {
	stallWait(t, 30*time.Millisecond)
	tt := newBrowserTunnel(t, testSites, answerN(3000), echoDialer("t:", new(atomic.Int32)))
	c, _ := browserSocks(t, tt, "example.org", nil)
	defer c.Close()
	c.Write([]byte("GET / first"))
	io.ReadFull(c, make([]byte, 3000))
	for range 4 {
		c.Write(make([]byte, 30))
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(150 * time.Millisecond)
	if tt.sites.match("example.org").badUntil(RouteDirect).After(time.Now()) || stallLines(tt) != 0 {
		t.Fatal("small writes counted as a request")
	}
}

// A browser that leaves before any reply frees its connection at once and
// marks nothing, even when the last way never answers.
func TestBrowserLeavingBeforeAReplyEndsTheConnection(t *testing.T) {
	switchWait(t, 30*time.Millisecond)
	tt := newBrowserTunnel(t, testSites, silentServer(new(atomic.Int32)), echoDialer("t:", new(atomic.Int32)))
	c, rep := browserSocks(t, tt, "example.org", nil)
	if rep != 0 {
		t.Fatal(rep)
	}
	c.Write([]byte("hello"))
	time.Sleep(100 * time.Millisecond) // past the switch wait: waiting on the last way
	c.Close()
	waitFor(t, func() bool { return tt.siteOpen.Load() == 0 && tt.browserOpen.Load() == 0 })
	e := tt.sites.match("example.org")
	if e.badUntil(RouteDirect).After(time.Now()) {
		t.Fatal("a way was marked for a browser that left")
	}
}

// slowCloseConn reports the close to its reader at once, but returns from
// Close only later: the remote's end shows before the browser's departure.
type slowCloseConn struct {
	net.Conn
	delay time.Duration
}

func (c slowCloseConn) Close() error {
	err := c.Conn.Close()
	time.Sleep(c.delay)
	return err
}

// The way closing because the browser left is not the way failing.
func TestWayClosedByTheBrowserLeavingIsNotMarked(t *testing.T) {
	switchWait(t, 30*time.Millisecond)
	silent := func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		go io.Copy(io.Discard, b)
		return slowCloseConn{a, 100 * time.Millisecond}, nil
	}
	tt := newBrowserTunnel(t, testSites, silent, echoDialer("t:", new(atomic.Int32)))
	c, rep := browserSocks(t, tt, "example.org", nil)
	if rep != 0 {
		t.Fatal(rep)
	}
	c.Write([]byte("hello"))
	waitFor(t, func() bool { return tt.siteOpen.Load() == 1 })
	c.Close()
	waitFor(t, func() bool { return tt.siteOpen.Load() == 0 && tt.browserOpen.Load() == 0 })
	if tt.sites.match("example.org").badUntil(RouteDirect).After(time.Now()) {
		t.Fatal("a way was marked for a browser that left")
	}
}

// helloHi is a tiny TLS handshake record: kept bytes are replayed on another
// way only when they start one.
var helloHi = []byte{0x16, 3, 1, 0, 2, 'h', 'i'}

func tlsRoundTrip(t *testing.T, c net.Conn) string {
	t.Helper()
	c.Write(helloHi)
	b, _ := io.ReadAll(c)
	return string(b)
}

// alertServer answers the first record with a TLS alert.
func alertServer(context.Context, string, string) (net.Conn, error) {
	a, b := net.Pipe()
	go func() {
		b.Read(make([]byte, 4096))
		b.Write([]byte{0x15, 3, 3, 0, 2, 2, 40})
		io.Copy(io.Discard, b)
	}()
	return a, nil
}

// An alert in answer to a hello is the way failing: the connection moves on
// and the way is marked, instead of the alert counting as the site's reply.
func TestAlertReplyMovesToTheNextWay(t *testing.T) {
	switchWait(t, time.Second)
	smart := &recordingEcho{}
	tt := newBrowserTunnel(t, testSites, alertServer, echoDialer("t:", new(atomic.Int32)))
	tt.strategies = []strategy{{"tlsfrag", smart.dial("s:")}}
	c, _ := browserSocks(t, tt, "example.org", nil)
	if got := tlsRoundTrip(t, c); got != "s:"+string(helloHi) {
		t.Fatalf("%q", got)
	}
	if !tt.sites.match("example.org").badUntil(RouteDirect).After(time.Now()) {
		t.Fatal("the way that answered with an alert was not marked")
	}
}

// A slow setup of the relay does not let an early alert reach the browser.
func TestAlertBeforeSetupFinishesMovesToTheNextWay(t *testing.T) {
	siteSetupHook = func() { time.Sleep(100 * time.Millisecond) }
	t.Cleanup(func() { siteSetupHook = nil })
	TestAlertReplyMovesToTheNextWay(t)
}

// Plain data is not sent again on another way: the first server may have
// acted on it already.
func TestPlainDataIsNotReplayed(t *testing.T) {
	switchWait(t, 30*time.Millisecond)
	var s atomic.Int32
	tt := newBrowserTunnel(t, testSites, silentServer(new(atomic.Int32)), echoDialer("t:", new(atomic.Int32)))
	tt.strategies = []strategy{{"tlsfrag", silentServer(&s)}}
	c, _ := browserSocks(t, tt, "example.org", nil)
	defer c.Close()
	c.Write([]byte("POST /form HTTP/1.1\r\n\r\n"))
	time.Sleep(200 * time.Millisecond)
	if s.Load() != 0 {
		t.Fatal("a plain request was sent again on another way")
	}
}

// Two connections without a reply on the direct way put a tunnel site on
// the tunnel only, like two early stalls.
func TestNoReplyTwiceGoesToTheTunnelOnly(t *testing.T) {
	switchWait(t, 30*time.Millisecond)
	var d atomic.Int32
	tun := &recordingEcho{}
	tt := newBrowserTunnel(t, testSites, silentServer(&d), tun.dial("t:"))
	useFakeSiteTimer(tt)
	for range 2 {
		c, _ := browserSocks(t, tt, "example.net", nil)
		if got := tlsRoundTrip(t, c); got != "t:"+string(helloHi) {
			t.Fatalf("%q", got)
		}
		e := tt.sites.match("example.net")
		e.clear(RouteDirect)
		e.forget() // else the next connection starts on the tunnel it remembers
	}
	if !tt.sites.match("example.net").tunnelOnlyNow(time.Now()) {
		t.Fatal("not tunnel only after two connections without a reply")
	}
}

// A plain request that ends without a reply cannot move to another way, but
// the way it used is not remembered as the winner afterwards.
func TestNoReplyOnPlainDataForgetsTheWay(t *testing.T) {
	switchWait(t, 30*time.Millisecond)
	closing := func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			b.Read(make([]byte, 64))
			b.Close()
		}()
		return a, nil
	}
	tt := newBrowserTunnel(t, testSites, closing, echoDialer("t:", new(atomic.Int32)))
	c, _ := browserSocks(t, tt, "example.org", nil)
	defer c.Close()
	c.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	e := tt.sites.match("example.org")
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !e.badUntil(RouteDirect).After(time.Now()) {
		time.Sleep(10 * time.Millisecond)
	}
	if _, ok := e.winner(time.Now()); ok || !e.badUntil(RouteDirect).After(time.Now()) {
		t.Fatalf("the silent way is still remembered: %+v", e.win)
	}
}

// The tunnel is never marked bad: a tunnel way that ends without a reply is
// only forgotten as the winner.
func TestNoReplyOnTheTunnelLeavesItUnmarked(t *testing.T) {
	switchWait(t, 30*time.Millisecond)
	refused := func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("refused") }
	closing := func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			b.Read(make([]byte, 64))
			b.Close()
		}()
		return a, nil
	}
	tt := newBrowserTunnel(t, testSites, refused, closing)
	c, _ := browserSocks(t, tt, "example.net", nil)
	defer c.Close()
	c.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	e := tt.sites.match("example.net")
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := e.winner(time.Now()); !ok {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if _, ok := e.winner(time.Now()); ok || e.badUntil(RouteTunnel).After(time.Now()) {
		t.Fatalf("winner %+v, tunnel bad until %v", e.win, e.badUntil(RouteTunnel))
	}
}
