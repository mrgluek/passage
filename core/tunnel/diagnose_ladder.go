package tunnel

import (
	"bufio"
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mrgluek/passage/core/internal/reporttext"
)

// The size ladder downloads files of growing size on each path to find the
// size at which the path stalls or is cut. The base URL serves them as
// 64k.bin, 256k.bin, 1m.bin, 2m.bin and 4m.bin, each of exactly that size.
var (
	// ladderSizes is 7.7 MB per path. The apps state this and ladderBudget.
	ladderSizes = []int{64 << 10, 256 << 10, 1 << 20, 2 << 20, 4 << 20}
	// ladderBudget caps the data of one run, all paths together.
	ladderBudget = 32_000_000
	// ladderConnect bounds the dial (a route may need to start a session),
	// ladderIdle a later wait without progress, ladderStepLimit a whole step.
	ladderConnect   = 15 * time.Second
	ladderIdle      = 8 * time.Second
	ladderStepLimit = 30 * time.Second
)

// DefaultLadderURL is where the ladder files are when the config names no
// other place. Releases set it at build time from PASSAGE_LADDER_URL; empty =
// not configured.
var DefaultLadderURL = ""

const (
	// DiagnoseTimeout bounds the usual network test, ExtendedTimeout a
	// whole extended one: every download has its own limits, this one only
	// ends a run that is stuck.
	DiagnoseTimeout = 60 * time.Second
	ExtendedTimeout = 20 * time.Minute
)

// The values of Diagnosis.LadderNote.
const (
	LadderNotConfigured = "ladder not configured"
	LadderBadURL        = "ladder URL is not a plain https URL"
)

// Why a ladder ended early without a failure of its path: LadderResult.Stop.
const (
	LadderStopBudget      = "budget"      // the run's data limit
	LadderStopCancelled   = "cancelled"   // the test was stopped
	LadderStopUnavailable = "unavailable" // the server does not have the file
	LadderStopDNS         = "dns"         // a route over DNS is left out
)

// ladderHeaderRoom is what a reply may take on top of the file.
const ladderHeaderRoom = 64 << 10

// LadderResult is the size ladder of one path. Sizes are in bytes.
type LadderResult struct {
	Way    string `json:"way"`              // the path's name in Diagnosis.Ways
	Passed int    `json:"passed"`           // largest size that passed, 0 = none
	Failed int    `json:"failed,omitempty"` // first size that failed, 0 = none
	// Stop is one of the LadderStop values when the ladder ended early
	// without a failure of the path.
	Stop  string       `json:"stop,omitempty"`
	Steps []LadderStep `json:"steps,omitempty"`
}

// LadderStep is one download. Error is the failure class: http <status>,
// size (not the expected file), stall (no progress), slow (still arriving at
// the step limit), cut, unavailable or cancelled. When Stage is "connect" or
// "tls" it is timeout, refused, reset, bad certificate or a short reason.
type LadderStep struct {
	Size  int    `json:"size"`
	OK    bool   `json:"ok"`
	Bytes int    `json:"bytes"`
	MS    int64  `json:"ms"`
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
	Path, Paths int // 1-based path of the paths the ladder runs on
	Size        int
}

// DiagnoseExtended is Diagnose followed by the size ladder, directly and
// through each tunnel route, with one "ladder" row per path. It takes much
// longer and uses up to ladderBudget of data: give ctx ExtendedTimeout.
// Cancelling ctx stops it with what it has. progress may be nil.
func (t *Tunnel) DiagnoseExtended(ctx context.Context, progress func(LadderProgress)) Diagnosis {
	if progress == nil {
		progress = func(LadderProgress) {}
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// A router that is closed or restarted would fail every path.
	stop := context.AfterFunc(t.ctx, cancel)
	defer stop()
	t.mu.Lock()
	raw := cmp.Or(t.cfg.LadderURL, DefaultLadderURL)
	t.mu.Unlock()
	progress(LadderProgress{})
	usual, done := context.WithTimeout(ctx, DiagnoseTimeout)
	d, paths := t.diagnose(usual)
	done()
	switch base, err := url.Parse(raw); {
	case raw == "":
		d.LadderNote = LadderNotConfigured
	case err != nil || base.Scheme != "https" || base.Hostname() == "" || base.User != nil:
		d.LadderNote = LadderBadURL
	default:
		used := t.diagLadder(ctx, &d, base, paths, progress)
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

// diagLadder appends the ladder rows and returns the bytes received. One
// download runs at a time, so paths don't share bandwidth, and every path
// takes a size before any takes the next, so the budget is shared fairly.
func (t *Tunnel) diagLadder(ctx context.Context, d *Diagnosis, base *url.URL, paths []ladderPath, progress func(LadderProgress)) (used int) {
	var run []ladderPath
	for _, p := range paths {
		// A colon in the host name means an IPv6 literal.
		if p.dial != nil && (p.ipv6 || !strings.Contains(base.Hostname(), ":")) {
			run = append(run, p)
		}
	}
	res := make([]LadderResult, len(run))
	downloading := 0
	for i, p := range run {
		res[i].Way = p.name
		if p.dns {
			res[i].Stop = LadderStopDNS
		} else {
			downloading++
		}
	}
	for _, size := range ladderSizes {
		number := 0
		for i, p := range run {
			r := &res[i]
			if !p.dns {
				number++
			}
			switch {
			case r.Failed > 0 || r.Stop != "":
			case ctx.Err() != nil:
				r.Stop = LadderStopCancelled
			case used+size > ladderBudget:
				r.Stop = LadderStopBudget
			default:
				progress(LadderProgress{Way: p.name, Path: number, Paths: downloading, Size: size})
				start := time.Now()
				n, stage, class := ladderFetch(ctx, p.dial, base, size)
				used += n
				r.Steps = append(r.Steps, LadderStep{Size: size, OK: class == "", Bytes: n, MS: time.Since(start).Milliseconds(), Stage: stage, Error: class})
				switch class {
				case "":
					r.Passed = size
				case LadderStopCancelled, LadderStopUnavailable:
					r.Stop = class
				default:
					r.Failed = size
				}
			}
		}
	}
	for i, p := range run {
		row := DiagRow{Target: "ladder " + p.name, Kind: "ladder", Results: make([]DiagResult, len(d.Ways)), Ladder: &res[i]}
		for col := range row.Results {
			row.Results[col] = DiagResult{Skip: true}
		}
		row.Results[p.col] = ladderSummary(res[i])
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
	if errors.As(err, &route) && route.cause != nil {
		said = []string{shortError(route.cause), said[0]} // the cause says more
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
		}
	}
	masked := strings.ReplaceAll(shortError(err), host, "server")
	return reporttext.Addresses(masked, func(netip.Addr) bool { return true })
}

// ladderFetch downloads the size-byte file over a new connection through
// dial. It returns the bytes of the file received, the stage ("connect" or
// "tls" when it failed there) and the failure class, "" when the whole file
// arrived. Neither quotes the server.
func ladderFetch(ctx context.Context, dial dialFunc, base *url.URL, size int) (got int, stage, class string) {
	limited, done := context.WithTimeout(ctx, ladderStepLimit)
	defer done()
	step, cancel := context.WithCancelCause(limited)
	defer cancel(nil)
	idle := time.AfterFunc(ladderConnect, func() { cancel(errLadderStall) })
	defer idle.Stop()

	// failed names a failure after the request: the caller's cancel first,
	// then our limits.
	failed := func(otherwise string) (int, string, string) {
		switch {
		case ctx.Err() != nil:
			return got, "", LadderStopCancelled
		case errors.Is(context.Cause(step), errLadderStall):
			return got, "", "stall"
		case step.Err() != nil:
			return got, "", "slow"
		}
		return got, "", otherwise
	}
	noConnection := func(stage string, err error) (int, string, string) {
		switch {
		case ctx.Err() != nil:
			return got, "", LadderStopCancelled
		case step.Err() != nil:
			return got, stage, "timeout"
		}
		return got, stage, ladderDialError(err, base.Hostname())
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
	if base.RawQuery != "" {
		target += "?" + base.RawQuery
	}
	if _, err := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n", target, base.Host); err != nil {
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
	for {
		n, err := resp.Body.Read(buf)
		got += n
		if n > 0 {
			idle.Reset(ladderIdle)
		}
		switch {
		case got > size:
			return failed("size")
		case err == nil:
		case got == size:
			return got, "", ""
		default:
			return failed("cut")
		}
	}
}
