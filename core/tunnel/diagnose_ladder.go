package tunnel

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	links "github.com/mrgluek/passage-link/link"
	"github.com/mrgluek/passage/core/internal/reporttext"
)

// The size ladder downloads files of growing size on each path to find the
// size at which the path stalls or is cut. A test source serves them as
// 64k.bin, 256k.bin, 1m.bin, 2m.bin and 4m.bin, each of exactly that size.
var (
	// ladderSizes is 7.7 MB for one climb: one path from one source.
	ladderSizes = []int{64 << 10, 256 << 10, 1 << 20, 2 << 20, 4 << 20}
	// ladderBudget caps the data of one run. Every path there may be gets up
	// to 1 MB from it, and 17 of them 2 MB as well.
	ladderBudget = 100_000_000
	// ladderConnect bounds the dial (a route may need to start a session),
	// ladderIdle a later wait without progress, ladderStepLimit a whole step.
	ladderConnect   = 15 * time.Second
	ladderIdle      = 8 * time.Second
	ladderStepLimit = 30 * time.Second
)

const (
	// DiagnoseTimeout bounds the usual network test, ExtendedTimeout a
	// whole extended one: every download has its own limits, this one only
	// ends a run that is stuck. It is above the usual test and every size on
	// the most paths a configuration has, each taking ladderStepLimit.
	DiagnoseTimeout = 60 * time.Second
	ExtendedTimeout = 100 * time.Minute
)

// Why a ladder ended early without a failure of its path: LadderResult.Stop.
const (
	LadderStopBudget      = "budget"      // the run's data limit
	LadderStopCancelled   = "cancelled"   // the test was stopped
	LadderStopUnavailable = "unavailable" // the server does not have the file
	LadderStopDNS         = "dns"         // a route over DNS is left out
	LadderStopDenied      = "denied"      // the route's exit does not allow the source
)

// ladderRateFrom is the smallest step whose speed says something.
const ladderRateFrom = 2 << 20

// ladderHeaderRoom is what a reply may take on top of the file.
const ladderHeaderRoom = 64 << 10

// LadderResult is one climb: a path from a source. Sizes are in bytes.
type LadderResult struct {
	Way    string `json:"way"`              // the path's name in Diagnosis.Ways
	Source string `json:"source"`           // the source's label
	Passed int    `json:"passed"`           // largest size that passed, 0 = none
	Failed int    `json:"failed,omitempty"` // first size that failed, 0 = none
	// Stop is one of the LadderStop values when the ladder ended early
	// without a failure of the path.
	Stop string `json:"stop,omitempty"`
	// Left are the sizes the run's data limit left out.
	Left  []int        `json:"left,omitempty"`
	Steps []LadderStep `json:"steps,omitempty"`
}

// LadderStep is one download. Error is the failure class: http <status>,
// size (not the expected file), stall (no progress), slow (still arriving at
// the step limit), cut, unavailable, denied or cancelled. When Stage is
// "connect" or "tls" it is timeout, refused, reset, bad certificate or a
// short reason. Bytes is what arrived of the file.
type LadderStep struct {
	Size  int   `json:"size"`
	OK    bool  `json:"ok"`
	Bytes int   `json:"bytes"`
	MS    int64 `json:"ms"`
	// KBps is the speed after the first byte, for steps of 2 MB and more.
	KBps  int    `json:"kbps,omitempty"`
	Stage string `json:"stage,omitempty"`
	Error string `json:"error,omitempty"`
}

// ladderPath is a way the ladder runs on, with its column in Diagnosis.Ways.
type ladderPath struct {
	col  int
	name string
	dial dialFunc
	ipv6 bool
	dns  bool // a route over DNS: listed, not downloaded through
}

// LadderProgress is what an extended test is doing: the usual test while
// Size is 0, then one download.
type LadderProgress struct {
	Way         string
	Source      string
	Path, Paths int // 1-based climb of the climbs there are
	Size        int
}

// ladderSources is the one rule of which sources a path downloads from: the
// direct path every one of them, a route only the first, the control, so that
// the traffic stays bounded.
func ladderSources(direct bool, sources []links.TestSource) []links.TestSource {
	if direct || len(sources) == 0 {
		return sources
	}
	return sources[:1]
}

// LadderPlan is what an extended test of a configuration downloads at most.
type LadderPlan struct {
	Sources []string // the sources' labels, in order; none: no extended test
	Routes  int      // the routes it downloads through
	Bytes   int      // at most this much
	Capped  bool     // the data limit of a run leaves sizes out
}

// LadderPlan counts the climbs as DiagnoseExtended makes them: every source
// directly and the first through each route, those over DNS left out.
func (c Config) LadderPlan() LadderPlan {
	sources := c.TestSources()
	var p LadderPlan
	for _, s := range sources {
		p.Sources = append(p.Sources, s.Label)
	}
	if len(sources) == 0 {
		return p
	}
	for _, r := range Edited(c.Routes, c.RouteEdits) {
		if ok, err := links.ValidateRoute(r); ok && err == nil && r.Type != "soar" {
			p.Routes++
		}
	}
	if c.My != "" {
		p.Routes++
	}
	each := 0
	for _, size := range ladderSizes {
		each += size
	}
	p.Bytes = each * (len(ladderSources(true, sources)) + p.Routes*len(ladderSources(false, sources)))
	if p.Bytes > ladderBudget {
		p.Bytes, p.Capped = ladderBudget, true
	}
	return p
}

// LadderSizes are the sizes of the files, in order; LadderLimit is the most
// data a run downloads.
func LadderSizes() []int { return slices.Clone(ladderSizes) }
func LadderLimit() int   { return ladderBudget }

// LadderPlan is what DiagnoseExtended downloads at most on this router.
func (t *Tunnel) LadderPlan() LadderPlan {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.cfg.LadderPlan()
}

// testSources are the sources of this router, nil when there is no extended
// test. Each address is https without user info, query or fragment.
func (t *Tunnel) testSources() []links.TestSource {
	t.mu.Lock()
	sources := t.cfg.TestSources()
	t.mu.Unlock()
	if links.ValidateTestSources(sources) != nil {
		return nil
	}
	return sources
}

// ExtendedAvailable says whether a subscription (or -ladder-url) gives test
// sources, without which DiagnoseExtended is the usual test.
func (t *Tunnel) ExtendedAvailable() bool {
	return len(t.testSources()) > 0
}

// DiagnoseExtended is Diagnose followed by the size ladder, with one "ladder"
// row per climb (see ladderSources); without test sources there is no ladder.
// It takes much longer and uses up to ladderBudget of data: give ctx
// ExtendedTimeout. Cancelling ctx stops it with what it has. progress may be
// nil.
func (t *Tunnel) DiagnoseExtended(ctx context.Context, progress func(LadderProgress)) Diagnosis {
	if progress == nil {
		progress = func(LadderProgress) {}
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// A router that is closed or restarted would fail every path.
	stop := context.AfterFunc(t.ctx, cancel)
	defer stop()
	sources := t.testSources()
	progress(LadderProgress{})
	usual, done := context.WithTimeout(ctx, DiagnoseTimeout)
	d, paths := t.diagnose(usual)
	done()
	if len(sources) > 0 {
		used := t.diagLadder(ctx, &d, sources, paths, progress)
		t.log.add("size ladder: %d KB", used/1024)
	}
	d.Stopped = ctx.Err() != nil
	return d
}

// ExtendedRun is one extended test that another goroutine can watch and stop.
type ExtendedRun struct {
	ctx    context.Context
	cancel context.CancelFunc

	mu       sync.Mutex
	progress LadderProgress
}

func NewExtendedRun() *ExtendedRun {
	r := &ExtendedRun{}
	r.ctx, r.cancel = context.WithCancel(context.Background())
	return r
}

// Run runs the test on t and returns when it ends or is stopped. Call it once.
func (r *ExtendedRun) Run(t *Tunnel) Diagnosis {
	ctx, cancel := context.WithTimeout(r.ctx, ExtendedTimeout)
	defer cancel()
	defer r.cancel()
	return t.DiagnoseExtended(ctx, func(p LadderProgress) {
		r.mu.Lock()
		r.progress = p
		r.mu.Unlock()
	})
}

// Stop ends the run, also one that has not started yet.
func (r *ExtendedRun) Stop() { r.cancel() }

// Progress is what the run is doing now.
func (r *ExtendedRun) Progress() LadderProgress {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.progress
}

// ladderClimb is one path downloading from one source.
type ladderClimb struct {
	path ladderPath
	base *url.URL
	res  LadderResult
}

// diagLadder appends the ladder rows and returns the bytes received. One
// download runs at a time, so climbs don't share the link, and every climb
// takes a size before any takes the next, in path order. So every path goes up
// to 1 MB before 2 MB and then 4 MB take what is left of the data limit.
func (t *Tunnel) diagLadder(ctx context.Context, d *Diagnosis, sources []links.TestSource, paths []ladderPath, progress func(LadderProgress)) (used int) {
	var climbs []*ladderClimb
	downloading := 0
	for _, p := range paths {
		if p.dial == nil {
			continue
		}
		for _, source := range ladderSources(p.col == 0, sources) {
			base, err := url.Parse(source.URL)
			// A colon in the host name means an IPv6 literal.
			if err != nil || !p.ipv6 && strings.Contains(base.Hostname(), ":") {
				continue
			}
			c := &ladderClimb{path: p, base: base, res: LadderResult{Way: p.name, Source: source.Label}}
			if p.dns {
				c.res.Stop = LadderStopDNS
			} else {
				downloading++
			}
			climbs = append(climbs, c)
		}
	}
	for _, size := range ladderSizes {
		number := 0
		for _, c := range climbs {
			r := &c.res
			if !c.path.dns {
				number++
			}
			switch {
			case r.Stop == LadderStopBudget:
				r.Left = append(r.Left, size)
			case r.Failed > 0 || r.Stop != "":
			case ctx.Err() != nil:
				r.Stop = LadderStopCancelled
			case used+size > ladderBudget:
				r.Stop, r.Left = LadderStopBudget, []int{size}
			default:
				progress(LadderProgress{Way: r.Way, Source: r.Source, Path: number, Paths: downloading, Size: size})
				start := time.Now()
				got := ladderFetch(ctx, c.path.dial, c.base, size)
				used += got.bytes
				r.Steps = append(r.Steps, LadderStep{Size: size, OK: got.class == "", Bytes: got.bytes, MS: time.Since(start).Milliseconds(), KBps: got.kbps, Stage: got.stage, Error: got.class})
				switch got.class {
				case "":
					r.Passed = size
				case LadderStopCancelled, LadderStopUnavailable, LadderStopDenied:
					r.Stop = got.class
				default:
					r.Failed = size
				}
			}
		}
	}
	for _, c := range climbs {
		row := DiagRow{Target: "ladder " + c.res.Way + " " + c.res.Source, Kind: "ladder", Results: make([]DiagResult, len(d.Ways)), Ladder: &c.res}
		for col := range row.Results {
			row.Results[col] = DiagResult{Skip: true}
		}
		row.Results[c.path.col] = ladderSummary(c.res)
		d.Rows = append(d.Rows, row)
	}
	return used
}

// ladderSummary is a path's ladder as one cell of the table. A path that was
// not tried out is a skip, not a failure.
func ladderSummary(l LadderResult) DiagResult {
	out := DiagResult{KB: l.Passed / 1024}
	switch {
	case l.Failed > 0:
		out.Error = fmt.Sprintf("%s at %dKB", l.Steps[len(l.Steps)-1].Error, l.Failed/1024)
	case l.Stop == LadderStopCancelled:
		out.Error = l.Stop
	case l.Stop == LadderStopUnavailable:
		out.Skip, out.Error = true, "test files not available"
		return out
	case l.Stop == LadderStopDNS:
		return DiagResult{Skip: true, Error: "not tested over DNS"}
	case l.Stop == LadderStopDenied:
		out.Skip, out.Error = true, "not allowed by this exit"
		return out
	case l.Passed == 0:
		return DiagResult{Skip: true}
	default:
		out.OK, out.MS = true, l.Steps[len(l.Steps)-1].MS
		return out
	}
	if l.Passed > 0 {
		out.Error += fmt.Sprintf(", passed %dKB", l.Passed/1024)
	}
	return out
}

func ladderFile(size int) string {
	if size >= 1<<20 && size%(1<<20) == 0 {
		return strconv.Itoa(size>>20) + "m.bin"
	}
	return strconv.Itoa(size>>10) + "k.bin"
}

var errLadderStall = errors.New("stall")

// ladderDialError is why a connect or TLS step failed, in words that never
// name the server.
func ladderDialError(err error, host string) string {
	said := []string{shortError(err)}
	var route *routeFailure
	if errors.As(err, &route) {
		if route.stage == "dns" { // the lookup of the route's own server
			return "no such host"
		}
		if route.cause != nil {
			said = []string{shortError(route.cause), said[0]} // the cause says more
		}
	}
	for _, s := range said {
		switch {
		case strings.Contains(s, "timeout"):
			return "timeout"
		case strings.Contains(s, "refused"):
			return "refused"
		case strings.Contains(s, "reset"):
			return "reset"
		case strings.Contains(s, "certificate"), strings.Contains(s, "untrusted"):
			return "bad certificate"
		case strings.Contains(s, "no such host"):
			return "no such host"
		}
	}
	masked := strings.ReplaceAll(shortError(err), host, "server")
	return reporttext.Addresses(masked, func(netip.Addr) bool { return true })
}

// ladderGot is one download: the bytes of the file that arrived, the stage
// ("connect" or "tls" when it failed there), the failure class, "" when the
// whole file arrived, and then the speed of a large one. None quotes the
// server.
type ladderGot struct {
	bytes, kbps  int
	stage, class string
}

// ladderFetch downloads the size-byte file over a new connection through
// dial, without conditions and past any cache it can ask to.
func ladderFetch(ctx context.Context, dial dialFunc, base *url.URL, size int) ladderGot {
	limited, done := context.WithTimeout(ctx, ladderStepLimit)
	defer done()
	step, cancel := context.WithCancelCause(limited)
	defer cancel(nil)
	idle := time.AfterFunc(ladderConnect, func() { cancel(errLadderStall) })
	defer idle.Stop()

	got := ladderGot{}
	// failed names a failure after the request: the caller's cancel first,
	// then our limits.
	failed := func(otherwise string) ladderGot {
		switch {
		case ctx.Err() != nil:
			got.class = LadderStopCancelled
		case errors.Is(context.Cause(step), errLadderStall):
			got.class = "stall"
		case step.Err() != nil:
			got.class = "slow"
		default:
			got.class = otherwise
		}
		return got
	}
	noConnection := func(stage string, err error) ladderGot {
		switch {
		case ctx.Err() != nil:
			got.class = LadderStopCancelled
		// The exit's own answer: it does not allow this destination. One it
		// merely could not reach is a failure like any other.
		case errors.Is(err, errDestinationRefused) && !errors.Is(err, errDestinationUnreachable):
			got.class = LadderStopDenied
		case step.Err() != nil:
			got.stage, got.class = stage, "timeout"
		default:
			got.stage, got.class = stage, ladderDialError(err, base.Hostname())
		}
		return got
	}

	port := base.Port()
	if port == "" {
		port = "443"
	}
	raw, err := dial(step, "tcp", net.JoinHostPort(base.Hostname(), port))
	if err != nil {
		return noConnection("connect", err)
	}
	defer raw.Close()
	// Closing unblocks a read on any kind of connection, deadlines or not.
	stop := context.AfterFunc(step, func() { raw.Close() })
	defer stop()
	idle.Reset(ladderIdle)
	conn := tls.Client(raw, &tls.Config{ServerName: base.Hostname(), MinVersion: tls.VersionTLS12, RootCAs: probeRoots, NextProtos: []string{"http/1.1"}})
	if err := conn.HandshakeContext(step); err != nil {
		return noConnection("tls", err)
	}
	idle.Reset(ladderIdle)
	target := strings.TrimRight(base.EscapedPath(), "/") + "/" + ladderFile(size)
	if _, err := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nAccept-Encoding: identity\r\nCache-Control: no-cache, no-store\r\nPragma: no-cache\r\nConnection: close\r\n\r\n", target, base.Host); err != nil {
		return failed("cut")
	}
	resp, err := http.ReadResponse(bufio.NewReader(io.LimitReader(conn, int64(size)+ladderHeaderRoom)), nil)
	if err != nil {
		return failed("cut")
	}
	// The body is not closed: that would drain it. raw.Close ends it.
	switch {
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone:
		return failed(LadderStopUnavailable)
	case resp.StatusCode != http.StatusOK:
		return failed("http " + strconv.Itoa(resp.StatusCode))
	case resp.ContentLength >= 0 && resp.ContentLength != int64(size):
		return failed("size")
	}
	buf := make([]byte, 32<<10)
	var firstAt time.Time
	first := 0
	for {
		n, err := resp.Body.Read(buf)
		got.bytes += n
		if n > 0 {
			idle.Reset(ladderIdle)
			if firstAt.IsZero() {
				firstAt, first = time.Now(), n
			}
		}
		switch {
		case got.bytes > size:
			return failed("size")
		case err == nil:
		case got.bytes == size:
			if size >= ladderRateFrom {
				got.kbps = ladderRate(got.bytes-first, time.Since(firstAt))
			}
			return got
		default:
			return failed("cut")
		}
	}
}

// ladderRate is bytes in KB/s, 0 when there is nothing to measure.
func ladderRate(bytes int, took time.Duration) int {
	if bytes <= 0 || took <= 0 {
		return 0
	}
	return int(float64(bytes) / 1024 / took.Seconds())
}
