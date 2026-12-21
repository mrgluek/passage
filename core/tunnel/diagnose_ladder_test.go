package tunnel

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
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
// paths are direct and, when tun is set, the soar route.
func ladderTunnel(t *testing.T, base string, direct, tun dialFunc) *Tunnel {
	t.Helper()
	tt := newTestTunnel(t, ModeAuto, direct, tun)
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
		class          string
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
		{name: "not found", failed: 64 << 10, class: "http 404",
			spoil: func(w http.ResponseWriter, r *http.Request, _ int, _ <-chan struct{}) bool {
				http.NotFound(w, r)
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
			d := tt.DiagnoseExtended(context.Background())
			rows := ladderRows(d)
			if d.LadderNote != "" || len(rows) != 1 || rows[0].Target != "ladder direct" {
				t.Fatalf("note %q, rows %+v", d.LadderNote, rows)
			}
			l := rows[0].Ladder
			if l.Passed != c.passed || l.Failed != c.failed || l.Stop != "" {
				t.Fatalf("%+v", l)
			}
			tried := len(ladderSizes)
			if c.failed > 0 {
				tried = slices.Index(ladderSizes, c.failed) + 1
			}
			// Nothing is tried after the first failure.
			if len(l.Steps) != tried || int(requests.Load()) != tried {
				t.Fatalf("%d steps, %d requests, want %d: %+v", len(l.Steps), requests.Load(), tried, l.Steps)
			}
			last, cell := l.Steps[tried-1], rows[0].Results[0]
			if last.Error != c.class || last.OK != (c.class == "") {
				t.Fatalf("%+v", last)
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
	tun := func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := plainDial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return &cutConn{Conn: c, left: 600 << 10}, nil
	}
	tt := ladderTunnel(t, base, plainDial, tun)
	d := tt.DiagnoseExtended(context.Background())
	rows := ladderRows(d)
	if len(rows) != 2 || rows[1].Target != "ladder soar" || !slices.Equal(d.Ways, []string{"direct", "soar"}) {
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
	l := ladderRows(tt.DiagnoseExtended(context.Background()))[0].Ladder
	if l.Passed != 0 || l.Failed != 64<<10 || l.Steps[0].Error != "connect" || requests.Load() != 0 {
		t.Fatalf("%+v", l)
	}
}

// The budget is for the run, and every path takes a size before any path
// takes the next one.
func TestSizeLadderBudget(t *testing.T) {
	ladderVars(t, ladderIdle, ladderStepLimit, 2*(64<<10+256<<10)+1<<20)
	base, _ := ladderSite(t, nil)
	tt := ladderTunnel(t, base, plainDial, plainDial)
	rows := ladderRows(tt.DiagnoseExtended(context.Background()))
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
		if l := rows[i].Ladder; l.Passed != passed || l.Failed != 0 || l.Stop != "budget" {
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
	if !slices.IsSorted(ladderSizes) || sum > 8<<20 || ladderBudget > 32<<20 {
		t.Fatalf("sizes %v (%d), budget %d", ladderSizes, sum, ladderBudget)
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
	rows := ladderRows(tt.DiagnoseExtended(ctx))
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

func TestSizeLadderNotConfigured(t *testing.T) {
	for base, note := range map[string]string{
		"":                             "ladder not configured",
		"http://example.org/files":     "ladder URL is not a plain https URL",
		"https://u:p@example.org/":     "ladder URL is not a plain https URL",
		"https:///files":               "ladder URL is not a plain https URL",
		"https://example.org/\x00file": "ladder URL is not a plain https URL",
	} {
		var dials atomic.Int32
		tt := ladderTunnel(t, base, failDialer(&dials), failDialer(&dials))
		d := tt.DiagnoseExtended(context.Background())
		if d.LadderNote != note || len(ladderRows(d)) != 0 || dials.Load() != 0 {
			t.Errorf("%q: note %q, %d dials, %+v", base, d.LadderNote, dials.Load(), d.Rows)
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
			test = tt.DiagnoseExtended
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
		d.LadderNote = ""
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
