package tunnel

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	links "github.com/mrgluek/passage-link/link"
	"github.com/mrgluek/passage/core/internal/reporttext"
)

var ladderTestSizes = map[string]int{"64k.bin": 64 << 10, "256k.bin": 256 << 10, "1m.bin": 1 << 20, "2m.bin": 2 << 20, "4m.bin": 4 << 20}

// ladderSite serves exact-size files under /files/. spoil, when it returns
// true, has answered the request its own way; release ends a held handler.
func ladderSite(t *testing.T, spoil func(w http.ResponseWriter, r *http.Request, size int, release <-chan struct{}) bool) (base string, requests *atomic.Int32) {
	t.Helper()
	requests = new(atomic.Int32)
	release := make(chan struct{})
	addr := tlsSite(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		size, ok := ladderTestSizes[strings.TrimPrefix(r.URL.Path, "/files/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if spoil != nil && spoil(w, r, size, release) {
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(size))
		w.Write(make([]byte, size))
	}, 0)
	t.Cleanup(func() { close(release) }) // before the server's Close
	return "https://" + addr + "/files/", requests
}

// ladderTunnel has no ordinary targets, so a test sees the ladder alone. Its
// paths are direct and, when route is set, a WSS route.
func ladderTunnel(t *testing.T, base string, direct, route dialFunc) *Tunnel {
	t.Helper()
	tt := newTestTunnel(t, ModeAuto, direct, nil)
	if route != nil {
		tt.client = &routePool{clients: []soarClient{&poolFixture{dial: route}}, ipv6: []bool{false}, kinds: []string{"wss"}, ids: []string{"first"}}
	}
	tt.cfg.Canaries, tt.cfg.References, tt.cfg.LadderURL = nil, nil, base
	saved := diagTelegramDCs
	diagTelegramDCs = nil
	t.Cleanup(func() { diagTelegramDCs = saved })
	return tt
}

func ladderVars(t *testing.T, idle, step time.Duration, budget int) {
	t.Helper()
	i, s, b := ladderIdle, ladderStepLimit, ladderBudget
	ladderIdle, ladderStepLimit, ladderBudget = idle, step, budget
	t.Cleanup(func() { ladderIdle, ladderStepLimit, ladderBudget = i, s, b })
}

func ladderRows(d Diagnosis) (rows []DiagRow) {
	for _, r := range d.Rows {
		if r.Kind == "ladder" {
			rows = append(rows, r)
		}
	}
	return rows
}

var plainDial = (&net.Dialer{}).DialContext

// shortBody declares the whole file and sends half of it.
func shortBody(w http.ResponseWriter, size int) {
	w.Header().Set("Content-Length", strconv.Itoa(size))
	w.Write(make([]byte, size/2))
}

func TestSizeLadder(t *testing.T) {
	const at = 1 << 20
	for _, c := range []struct {
		name  string
		spoil func(http.ResponseWriter, *http.Request, int, <-chan struct{}) bool
		idle  time.Duration
		step  time.Duration

		passed, failed int
		stop, class    string
		bytes          int // of the failed step
	}{
		{name: "all sizes pass", passed: 4 << 20},
		{name: "cut body", passed: 256 << 10, failed: at, class: "cut", bytes: at / 2,
			spoil: func(w http.ResponseWriter, _ *http.Request, size int, _ <-chan struct{}) bool {
				if size < at {
					return false
				}
				shortBody(w, size)
				return true
			}},
		{name: "cut without a length", passed: 256 << 10, failed: at, class: "cut", bytes: at / 2,
			spoil: func(w http.ResponseWriter, _ *http.Request, size int, _ <-chan struct{}) bool {
				if size < at {
					return false
				}
				w.Write(make([]byte, size/2)) // ends as a complete chunked reply
				return true
			}},
		{name: "stall", idle: 500 * time.Millisecond, passed: 256 << 10, failed: at, class: "stall", bytes: at / 2,
			spoil: func(w http.ResponseWriter, r *http.Request, size int, release <-chan struct{}) bool {
				if size < at {
					return false
				}
				shortBody(w, size)
				w.(http.Flusher).Flush()
				select {
				case <-r.Context().Done():
				case <-release:
				}
				return true
			}},
		{name: "no reply", idle: 500 * time.Millisecond, failed: 64 << 10, class: "stall",
			spoil: func(_ http.ResponseWriter, r *http.Request, _ int, release <-chan struct{}) bool {
				select {
				case <-r.Context().Done():
				case <-release:
				}
				return true
			}},
		{name: "slow", idle: 500 * time.Millisecond, step: time.Second, failed: 64 << 10, class: "slow", bytes: -1,
			spoil: func(w http.ResponseWriter, r *http.Request, size int, release <-chan struct{}) bool {
				w.Header().Set("Content-Length", strconv.Itoa(size))
				for {
					w.Write(make([]byte, 100))
					w.(http.Flusher).Flush()
					select {
					case <-r.Context().Done():
						return true
					case <-release:
						return true
					case <-time.After(50 * time.Millisecond):
					}
				}
			}},
		{name: "no files", stop: LadderStopUnavailable, class: "unavailable",
			spoil: func(w http.ResponseWriter, r *http.Request, _ int, _ <-chan struct{}) bool {
				http.NotFound(w, r)
				return true
			}},
		{name: "larger files missing", passed: 256 << 10, stop: LadderStopUnavailable, class: "unavailable",
			spoil: func(w http.ResponseWriter, r *http.Request, size int, _ <-chan struct{}) bool {
				if size < at {
					return false
				}
				w.WriteHeader(http.StatusGone)
				return true
			}},
		{name: "server error", failed: 64 << 10, class: "http 500",
			spoil: func(w http.ResponseWriter, _ *http.Request, _ int, _ <-chan struct{}) bool {
				w.WriteHeader(http.StatusInternalServerError)
				return true
			}},
		{name: "another file", failed: 64 << 10, class: "size",
			spoil: func(w http.ResponseWriter, _ *http.Request, _ int, _ <-chan struct{}) bool {
				w.Header().Set("Content-Length", "5")
				w.Write([]byte("hello"))
				return true
			}},
		{name: "too long", failed: 64 << 10, class: "size", bytes: -1,
			spoil: func(w http.ResponseWriter, _ *http.Request, size int, _ <-chan struct{}) bool {
				w.(http.Flusher).Flush() // no length
				w.Write(make([]byte, 2*size))
				return true
			}},
	} {
		t.Run(c.name, func(t *testing.T) {
			idle, step := c.idle, c.step
			if idle == 0 {
				idle = 5 * time.Second
			}
			if step == 0 {
				step = 10 * time.Second
			}
			ladderVars(t, idle, step, ladderBudget)
			base, requests := ladderSite(t, c.spoil)
			tt := ladderTunnel(t, base, plainDial, nil)
			d := tt.DiagnoseExtended(context.Background(), nil)
			rows := ladderRows(d)
			if len(rows) != 1 || rows[0].Target != "ladder direct own" || rows[0].Ladder.Source != "own" {
				t.Fatalf("rows %+v", rows)
			}
			l := rows[0].Ladder
			if l.Passed != c.passed || l.Failed != c.failed || l.Stop != c.stop || l.Way != "direct" {
				t.Fatalf("%+v", l)
			}
			tried := len(ladderSizes)
			switch {
			case c.failed > 0:
				tried = slices.Index(ladderSizes, c.failed) + 1
			case c.stop != "":
				tried = slices.Index(ladderSizes, c.passed) + 2
			}
			// Nothing is tried after the first failure.
			if len(l.Steps) != tried || int(requests.Load()) != tried {
				t.Fatalf("%d steps, %d requests, want %d: %+v", len(l.Steps), requests.Load(), tried, l.Steps)
			}
			last, cell := l.Steps[tried-1], rows[0].Results[0]
			if last.Error != c.class || last.OK != (c.class == "") {
				t.Fatalf("%+v", last)
			}
			if c.stop != "" {
				// Missing files are not a blocked path.
				if !cell.Skip || cell.Error != "test files not available" {
					t.Fatalf("%+v", cell)
				}
				return
			}
			if c.class == "" {
				if last.Bytes != last.Size || !cell.OK || cell.KB != c.passed/1024 {
					t.Fatalf("%+v %+v", last, cell)
				}
				return
			}
			if c.bytes >= 0 && last.Bytes != c.bytes {
				t.Fatalf("%d bytes, want %d", last.Bytes, c.bytes)
			}
			if cell.OK || !strings.HasPrefix(cell.Error, c.class+" at ") {
				t.Fatalf("%+v", cell)
			}
		})
	}
}

// Each path has its own row and column, and a path's failure is its own.
func TestSizeLadderPerPath(t *testing.T) {
	base, _ := ladderSite(t, nil)
	route := func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := plainDial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return &cutConn{Conn: c, left: 600 << 10}, nil
	}
	tt := ladderTunnel(t, base, plainDial, route)
	var progress []LadderProgress
	d := tt.DiagnoseExtended(context.Background(), func(p LadderProgress) { progress = append(progress, p) })
	rows := ladderRows(d)
	if len(rows) != 2 || rows[1].Target != "ladder wss own" || rows[1].Ladder.Way != "wss" || !slices.Equal(d.Ways, []string{"direct", "wss"}) {
		t.Fatalf("%v %+v", d.Ways, rows)
	}
	if l := rows[0].Ladder; l.Passed != 4<<20 || l.Failed != 0 {
		t.Fatalf("direct %+v", l)
	}
	if l := rows[1].Ladder; l.Passed != 256<<10 || l.Failed != 1<<20 || l.Steps[2].Error != "cut" {
		t.Fatalf("route %+v", l)
	}
	if !rows[0].Results[1].Skip || !rows[1].Results[0].Skip || rows[1].Results[1].Error != "cut at 1024KB, passed 256KB" {
		t.Fatalf("%+v %+v", rows[0].Results, rows[1].Results)
	}
	// The usual test, then each size on each path still climbing.
	if len(progress) != 1+3+3+2 || progress[0] != (LadderProgress{}) ||
		progress[2] != (LadderProgress{Way: "wss", Source: "own", Path: 2, Paths: 2, Size: 64 << 10}) {
		t.Fatalf("%+v", progress)
	}
}

// cutConn closes itself after left bytes.
type cutConn struct {
	net.Conn
	left int
}

func (c *cutConn) Read(b []byte) (int, error) {
	if c.left <= 0 {
		c.Conn.Close()
		return 0, net.ErrClosed
	}
	n, err := c.Conn.Read(b[:min(len(b), c.left)])
	c.left -= n
	return n, err
}

func TestSizeLadderConnectFails(t *testing.T) {
	base, requests := ladderSite(t, nil)
	tt := ladderTunnel(t, base, failDialer(new(atomic.Int32)), nil)
	l := ladderRows(tt.DiagnoseExtended(context.Background(), nil))[0].Ladder
	if l.Passed != 0 || l.Failed != 64<<10 || l.Steps[0].Stage != "connect" || l.Steps[0].Error != "filtered" || requests.Load() != 0 {
		t.Fatalf("%+v", l)
	}
}

// A failed connect or handshake says what happened and never names the server.
func TestSizeLadderConnectionErrors(t *testing.T) {
	ladderVars(t, 300*time.Millisecond, 5*time.Second, ladderBudget)
	connect := ladderConnect
	ladderConnect = 300 * time.Millisecond
	t.Cleanup(func() { ladderConnect = connect })
	errDial := func(err error) dialFunc {
		return func(context.Context, string, string) (net.Conn, error) { return nil, err }
	}
	// The other end of the pipe answers the hello with answer.
	answering := func(answer func(net.Conn)) dialFunc {
		return func(context.Context, string, string) (net.Conn, error) {
			a, b := net.Pipe()
			go func() {
				b.Read(make([]byte, 4096))
				answer(b)
			}()
			t.Cleanup(func() { b.Close() })
			return a, nil
		}
	}
	for name, c := range map[string]struct {
		dial         dialFunc
		stage, class string
	}{
		"refused":          {errDial(errors.New("dial tcp 192.0.2.1:443: connect: connection refused")), "connect", "refused"},
		"reset":            {errDial(errors.New("read tcp: connection reset by peer")), "connect", "reset"},
		"timeout":          {errDial(context.DeadlineExceeded), "connect", "timeout"},
		"a route's cause":  {errDial(failed(errWSSUpgrade, syscall.ECONNREFUSED)), "connect", "refused"},
		"a route's lookup": {errDial(failed(errWSSUpgrade, &net.DNSError{Err: "server misbehaving"})), "connect", "no such host"},
		"an address":       {errDial(errors.New("no path to 192.0.2.7")), "connect", "no path to " + reporttext.Address},
		"a hanging dial": {func(ctx context.Context, _, _ string) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}, "connect", "timeout"},
		"a silent handshake": {answering(func(net.Conn) {}), "tls", "timeout"},
		"a closed handshake": {answering(func(c net.Conn) { c.Close() }), "tls", "EOF"},
	} {
		t.Run(name, func(t *testing.T) {
			tt := ladderTunnel(t, "https://files.example.org/x", c.dial, nil)
			l := ladderRows(tt.DiagnoseExtended(context.Background(), nil))[0].Ladder
			if s := l.Steps[0]; s.Stage != c.stage || s.Error != c.class || l.Failed != 64<<10 {
				t.Fatalf("%+v", s)
			}
		})
	}
	// A certificate nobody vouches for.
	base, _ := ladderSite(t, nil)
	probeRoots = x509.NewCertPool()
	tt := ladderTunnel(t, base, plainDial, nil)
	l := ladderRows(tt.DiagnoseExtended(context.Background(), nil))[0].Ladder
	if s := l.Steps[0]; s.Stage != "tls" || s.Error != "bad certificate" {
		t.Fatalf("%+v", s)
	}
	// The name in a lookup error is masked.
	got := ladderDialError(errors.New("lookup files.example.org: broken"), "files.example.org")
	if strings.Contains(got, "example.org") {
		t.Fatal(got)
	}
}

// openConn notes that it was closed.
type openConn struct {
	net.Conn
	open *atomic.Int32
	once sync.Once
}

func (c *openConn) Close() error {
	c.once.Do(func() { c.open.Add(-1) })
	return c.Conn.Close()
}

// Every step closes its connection before the next one dials.
func TestSizeLadderClosesEachConnection(t *testing.T) {
	const at = 1 << 20
	base, _ := ladderSite(t, func(w http.ResponseWriter, _ *http.Request, size int, _ <-chan struct{}) bool {
		if size < at {
			return false
		}
		shortBody(w, size)
		return true
	})
	var open, dials, early atomic.Int32
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if open.Load() != 0 {
			early.Add(1)
		}
		c, err := plainDial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		dials.Add(1)
		open.Add(1)
		return &openConn{Conn: c, open: &open}, nil
	}
	tt := ladderTunnel(t, base, dial, dial)
	tt.DiagnoseExtended(context.Background(), nil)
	if dials.Load() != 6 || early.Load() != 0 || open.Load() != 0 {
		t.Fatalf("%d dials, %d while one was open, %d left open", dials.Load(), early.Load(), open.Load())
	}
}

// A route over DNS is listed and never downloaded through.
func TestSizeLadderLeavesOutDNSRoutes(t *testing.T) {
	base, requests := ladderSite(t, nil)
	var dials atomic.Int32
	tt := ladderTunnel(t, base, plainDial, nil)
	tt.ways[RouteTunnel] = way{failDialer(&dials), time.Second} // the soar way
	d := tt.DiagnoseExtended(context.Background(), nil)
	rows := ladderRows(d)
	if len(rows) != 2 || dials.Load() != 0 || int(requests.Load()) != len(ladderSizes) {
		t.Fatalf("%d dials, %d requests, %+v", dials.Load(), requests.Load(), rows)
	}
	if l := rows[1].Ladder; l.Way != "soar" || l.Stop != LadderStopDNS || len(l.Steps) != 0 || !rows[1].Results[1].Skip {
		t.Fatalf("%+v %+v", l, rows[1].Results)
	}
}

// A run can be stopped from outside, before it starts too, and ends when the
// router is closed.
func TestExtendedRunStops(t *testing.T) {
	held := func(w http.ResponseWriter, r *http.Request, _ int, release <-chan struct{}) bool {
		select {
		case <-r.Context().Done():
		case <-release:
		}
		return true
	}
	for name, stop := range map[string]func(*ExtendedRun, *Tunnel){
		"stop":  func(r *ExtendedRun, _ *Tunnel) { r.Stop() },
		"close": func(_ *ExtendedRun, tt *Tunnel) { tt.Close() },
	} {
		t.Run(name, func(t *testing.T) {
			base, _ := ladderSite(t, held)
			tt := ladderTunnel(t, base, plainDial, nil)
			run := NewExtendedRun()
			done := make(chan Diagnosis, 1)
			go func() { done <- run.Run(tt) }()
			for run.Progress().Size == 0 {
				time.Sleep(time.Millisecond)
			}
			stop(run, tt)
			select {
			case d := <-done:
				if l := ladderRows(d)[0].Ladder; !d.Stopped || l.Stop != LadderStopCancelled || l.Failed != 0 {
					t.Fatalf("%v %+v", d.Stopped, l)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("did not stop")
			}
		})
	}
	base, requests := ladderSite(t, nil)
	tt := ladderTunnel(t, base, plainDial, nil)
	run := NewExtendedRun()
	run.Stop()
	if d := run.Run(tt); !d.Stopped || requests.Load() != 0 {
		t.Fatalf("%v, %d requests", d.Stopped, requests.Load())
	}
}

// The budget is for the run, and every path takes a size before any path
// takes the next one.
func TestSizeLadderBudget(t *testing.T) {
	ladderVars(t, ladderIdle, ladderStepLimit, 2*(64<<10+256<<10)+1<<20)
	base, _ := ladderSite(t, nil)
	tt := ladderTunnel(t, base, plainDial, plainDial)
	rows := ladderRows(tt.DiagnoseExtended(context.Background(), nil))
	total := 0
	for _, r := range rows {
		for _, s := range r.Ladder.Steps {
			total += s.Bytes
		}
	}
	if total > ladderBudget {
		t.Fatalf("%d bytes over the budget %d", total, ladderBudget)
	}
	for i, passed := range []int{1 << 20, 256 << 10} {
		left := ladderSizes[slices.Index(ladderSizes, passed)+1:]
		if l := rows[i].Ladder; l.Passed != passed || l.Failed != 0 || l.Stop != "budget" || !slices.Equal(l.Left, left) {
			t.Fatalf("path %d: %+v", i, l)
		}
		if !rows[i].Results[i].OK {
			t.Fatalf("path %d: %+v", i, rows[i].Results[i])
		}
	}
}

func TestSizeLadderDefaultSizes(t *testing.T) {
	sum := 0
	for _, s := range ladderSizes {
		sum += s
		if ladderTestSizes[ladderFile(s)] != s {
			t.Errorf("file %q for %d", ladderFile(s), s)
		}
	}
	if !slices.IsSorted(ladderSizes) || sum != 7_667_712 || ladderBudget != 100_000_000 {
		t.Fatalf("sizes %v (%d), budget %d", ladderSizes, sum, ladderBudget)
	}
	// The most climbs there can be: four sources directly, and one through each
	// of 32 routes and the own one. All of them get up to 1 MB, and even if
	// each download takes its whole limit the run is not cut off.
	const most = 4 + 32 + 1
	if upTo1MB := most * (64<<10 + 256<<10 + 1<<20); upTo1MB > ladderBudget {
		t.Fatalf("%d bytes up to 1 MB, budget %d", upTo1MB, ladderBudget)
	}
	if worst := DiagnoseTimeout + time.Duration(most*len(ladderSizes))*ladderStepLimit; worst > ExtendedTimeout {
		t.Fatalf("a run may take %v, the limit is %v", worst, ExtendedTimeout)
	}
}

// With 15 routes and two sources every path gets 2 MB, and 4 MB goes in path
// order until the data limit. A path that failed below is not tried above.
func TestSizeLadderManyRoutes(t *testing.T) {
	first, firstRequests := ladderSite(t, nil)
	second, secondRequests := ladderSite(t, nil)
	const routes, broken = 15, 2
	pool := &routePool{}
	want := []string{"direct cdn", "direct cf"}
	for i := range routes {
		dial := dialFunc(plainDial)
		if i == broken {
			dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
				c, err := plainDial(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				return &cutConn{Conn: c, left: 600 << 10}, nil
			}
		}
		id := fmt.Sprintf("r%d", i)
		pool.clients = append(pool.clients, &poolFixture{dial: dial})
		pool.ipv6 = append(pool.ipv6, false)
		pool.kinds = append(pool.kinds, "wss")
		pool.ids = append(pool.ids, id)
		want = append(want, id+" cdn")
	}
	tt := ladderTunnel(t, "", plainDial, nil)
	tt.client = pool
	tt.cfg.Subscriptions = []Subscription{{ID: strings.Repeat("01", 16), TestSources: []links.TestSource{{Label: "cdn", URL: first}, {Label: "cf", URL: second}}}}
	asked := map[int][]string{}
	rows := ladderRows(tt.DiagnoseExtended(context.Background(), func(p LadderProgress) {
		if p.Size > 0 {
			asked[p.Size] = append(asked[p.Size], p.Way+" "+p.Source)
		}
	}))
	working := slices.DeleteFunc(slices.Clone(want), func(s string) bool { return s == "r2 cdn" })
	for size, paths := range map[int][]string{64 << 10: want, 256 << 10: want, 1 << 20: want, 2 << 20: working, 4 << 20: working[:10]} {
		if !slices.Equal(asked[size], paths) {
			t.Errorf("%s asked of %v, want %v", ladderFile(size), asked[size], paths)
		}
	}
	total := 0
	var got []string
	for _, r := range rows {
		l := r.Ladder
		name := l.Way + " " + l.Source
		got = append(got, name)
		for _, s := range l.Steps {
			total += s.Bytes
		}
		switch i := slices.Index(working, name); {
		case i < 0:
			if l.Passed != 256<<10 || l.Failed != 1<<20 || l.Stop != "" || len(l.Left) != 0 {
				t.Errorf("broken route: %+v", l)
			}
		case i < 10:
			if l.Passed != 4<<20 || l.Stop != "" {
				t.Errorf("%s: %+v", name, l)
			}
		default:
			if l.Passed != 2<<20 || l.Stop != LadderStopBudget || !slices.Equal(l.Left, []int{4 << 20}) {
				t.Errorf("%s: %+v", name, l)
			}
		}
	}
	if !slices.Equal(got, want) {
		t.Fatalf("rows %v", got)
	}
	if total > 100_000_000 || total < 95_000_000 {
		t.Errorf("%d bytes", total)
	}
	// The second source is measured directly only, the first by every path:
	// five sizes for nine, three for the broken route, four for seven.
	if a, b := firstRequests.Load(), secondRequests.Load(); a != 9*5+3+6*4 || b != 5 {
		t.Errorf("%d and %d requests", a, b)
	}
}

func TestSizeLadderCancel(t *testing.T) {
	held := make(chan struct{})
	var once sync.Once
	base, requests := ladderSite(t, func(w http.ResponseWriter, r *http.Request, size int, release <-chan struct{}) bool {
		if size < 256<<10 {
			return false
		}
		shortBody(w, size)
		w.(http.Flusher).Flush()
		once.Do(func() { close(held) })
		select {
		case <-r.Context().Done():
		case <-release:
		}
		return true
	})
	tt := ladderTunnel(t, base, plainDial, plainDial)
	before := runtime.NumGoroutine()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		<-held
		cancel()
	}()
	start := time.Now()
	rows := ladderRows(tt.DiagnoseExtended(ctx, nil))
	if took := time.Since(start); took > 4*time.Second {
		t.Fatalf("returned after %v", took)
	}
	if len(rows) != 2 || requests.Load() != 3 {
		t.Fatalf("%d requests, rows %+v", requests.Load(), rows)
	}
	for i, r := range rows {
		if l := r.Ladder; l.Passed != 64<<10 || l.Failed != 0 || l.Stop != "cancelled" || r.Results[i].Error != "cancelled, passed 64KB" {
			t.Fatalf("path %d: %+v %+v", i, l, r.Results[i])
		}
	}
	for deadline := time.Now().Add(5 * time.Second); runtime.NumGoroutine() > before; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<20)
			t.Fatalf("%d goroutines, %d before:\n%s", runtime.NumGoroutine(), before, buf[:runtime.Stack(buf, true)])
		}
	}
}

// The ordinary test is the same with a ladder URL set or not, and the
// extended one only adds the ladder to it.
func TestSizeLadderOffByDefault(t *testing.T) {
	base, requests := ladderSite(t, nil)
	run := func(url string, extended bool) string {
		tt := newTestTunnel(t, ModeAuto, plainDial, failDialer(new(atomic.Int32)))
		tt.cfg.LadderURL = url
		tt.probeTLS = func(context.Context, string, string) error { return nil }
		tt.probeMT = func(context.Context, string) error { return nil }
		test := tt.Diagnose
		if extended {
			test = func(ctx context.Context) Diagnosis { return tt.DiagnoseExtended(ctx, nil) }
		}
		d := test(context.Background())
		d.Time = time.Time{}
		for i := range d.Rows {
			for j := range d.Rows[i].Results {
				d.Rows[i].Results[j].MS = 0
			}
		}
		for i := range d.Checks {
			for j := range d.Checks[i].Stages {
				d.Checks[i].Stages[j].MS = 0
			}
		}
		if extended && url != "" {
			d.Rows = slices.DeleteFunc(d.Rows, func(r DiagRow) bool { return r.Kind == "ladder" })
		}
		b, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	off := run("", false)
	if set := run(base, false); set != off || requests.Load() != 0 {
		t.Fatalf("%d requests\n%s\n%s", requests.Load(), off, set)
	}
	if strings.Contains(off, "ladder") {
		t.Fatal(off)
	}
	for _, url := range []string{"", base} {
		if got := run(url, true); got != off {
			t.Fatalf("extended changed the ordinary part:\n%s\n%s", off, got)
		}
	}
	if requests.Load() == 0 {
		t.Fatal("the extended test made no requests")
	}
}

// The direct path downloads from every source, a route only from the first,
// one download at a time, every climb taking a size before any takes the next.
func TestSizeLadderSources(t *testing.T) {
	first, firstRequests := ladderSite(t, nil)
	second, secondRequests := ladderSite(t, nil)
	var open, early atomic.Int32
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if open.Load() != 0 {
			early.Add(1)
		}
		c, err := plainDial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		open.Add(1)
		return &openConn{Conn: c, open: &open}, nil
	}
	tt := ladderTunnel(t, "", dial, dial)
	tt.cfg.Subscriptions = []Subscription{{ID: strings.Repeat("01", 16), TestSources: []links.TestSource{{Label: "cdn", URL: first}, {Label: "cf", URL: second}}}}
	var order []string
	rows := ladderRows(tt.DiagnoseExtended(context.Background(), func(p LadderProgress) {
		if p.Size == 64<<10 {
			order = append(order, p.Way+" "+p.Source)
		}
	}))
	var got []string
	for _, r := range rows {
		got = append(got, r.Ladder.Way+" "+r.Ladder.Source)
		if r.Ladder.Passed != 4<<20 {
			t.Errorf("%+v", r.Ladder)
		}
	}
	want := []string{"direct cdn", "direct cf", "wss cdn"}
	if !slices.Equal(got, want) || !slices.Equal(order, want) {
		t.Fatalf("rows %v, order %v", got, order)
	}
	// Two climbs from the first source, one from the second.
	if n := len(ladderSizes); int(firstRequests.Load()) != 2*n || int(secondRequests.Load()) != n || early.Load() != 0 || open.Load() != 0 {
		t.Fatalf("%d and %d requests, %d while one was open, %d open", firstRequests.Load(), secondRequests.Load(), early.Load(), open.Load())
	}
}

// Large steps have a speed after the first byte, small ones only a time, and a
// failed step says how much arrived.
func TestSizeLadderSpeed(t *testing.T) {
	const wait = 100 * time.Millisecond
	base, _ := ladderSite(t, func(w http.ResponseWriter, _ *http.Request, size int, _ <-chan struct{}) bool {
		w.Header().Set("Content-Length", strconv.Itoa(size))
		w.Write(make([]byte, 64<<10))
		if size == 64<<10 {
			return true
		}
		w.(http.Flusher).Flush()
		time.Sleep(wait)
		if size == 4<<20 {
			w.Write(make([]byte, 100<<10)) // and cut
			return true
		}
		w.Write(make([]byte, size-64<<10))
		return true
	})
	tt := ladderTunnel(t, base, plainDial, nil)
	l := ladderRows(tt.DiagnoseExtended(context.Background(), nil))[0].Ladder
	for _, s := range l.Steps {
		if (s.KBps > 0) != (s.Size == 2<<20) {
			t.Errorf("speed of %d: %d", s.Size, s.KBps)
		}
	}
	// About 2 MB in the wait or a little longer.
	if s := l.Steps[3]; s.KBps > 21_000 || s.KBps < 1_000 {
		t.Errorf("%d KB/s", s.KBps)
	}
	if s := l.Steps[4]; s.OK || s.Error != "cut" || s.Bytes != 164<<10 || s.KBps != 0 {
		t.Errorf("%+v", s)
	}
	if ladderRate(1<<20, time.Second) != 1024 || ladderRate(0, time.Second) != 0 || ladderRate(1, 0) != 0 {
		t.Error("rate")
	}
}

// An exit that does not allow the source's host is not a blocked path: the
// route says so and tries nothing larger. One that cannot reach it failed.
func TestSizeLadderRefusedByTheExit(t *testing.T) {
	base, _ := ladderSite(t, nil)
	for name, c := range map[string]struct {
		err         error
		stop, class string
		failed      int
		tries       int32
	}{
		"not allowed": {errDestinationRefused, LadderStopDenied, "denied", 0, 1},
		"wrapped":     {failed(errDestinationRefused, errDestinationRefused), LadderStopDenied, "denied", 0, 1},
		"unreachable": {errDestinationUnreachable, "", "refused", 64 << 10, 1},
	} {
		t.Run(name, func(t *testing.T) {
			var tries atomic.Int32
			route := func(context.Context, string, string) (net.Conn, error) {
				tries.Add(1)
				return nil, c.err
			}
			tt := ladderTunnel(t, base, plainDial, route)
			rows := ladderRows(tt.DiagnoseExtended(context.Background(), nil))
			l := rows[1].Ladder
			if l.Stop != c.stop || l.Failed != c.failed || len(l.Steps) != 1 || l.Steps[0].Error != c.class || tries.Load() != c.tries {
				t.Fatalf("%d tries, %+v", tries.Load(), l)
			}
			if cell := rows[1].Results[1]; c.stop == LadderStopDenied && (!cell.Skip || cell.Error != "not allowed by this exit") {
				t.Fatalf("%+v", cell)
			}
			// The direct path is its own.
			if rows[0].Ladder.Passed != 4<<20 {
				t.Fatalf("%+v", rows[0].Ladder)
			}
		})
	}
}

// Every step is a full request: no condition and no cached copy asked for.
func TestSizeLadderAsksPastCaches(t *testing.T) {
	var bad, requests atomic.Int32
	base, _ := ladderSite(t, func(w http.ResponseWriter, r *http.Request, _ int, _ <-chan struct{}) bool {
		requests.Add(1)
		if r.Header.Get("Cache-Control") != "no-cache, no-store" || r.Header.Get("If-None-Match") != "" ||
			r.Header.Get("If-Modified-Since") != "" || r.Header.Get("Range") != "" || r.URL.RawQuery != "" || !r.Close {
			bad.Add(1)
		}
		w.Header().Set("ETag", `"one"`)
		return false
	})
	tt := ladderTunnel(t, base, plainDial, nil)
	for range 2 {
		tt.DiagnoseExtended(context.Background(), nil)
	}
	if n := int32(2 * len(ladderSizes)); requests.Load() != n || bad.Load() != 0 {
		t.Fatalf("%d requests, %d with conditions", requests.Load(), bad.Load())
	}
}
