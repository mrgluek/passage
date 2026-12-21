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
	"net/url"
	"strconv"
	"strings"
	"time"
)

// The size ladder downloads files of growing size on each path to find the
// size at which the path stalls or is cut. The base URL serves them as
// 64k.bin, 256k.bin, 1m.bin, 2m.bin and 4m.bin, each of exactly that size.
var (
	// ladderSizes is about 7.3 MiB per path.
	ladderSizes = []int{64 << 10, 256 << 10, 1 << 20, 2 << 20, 4 << 20}
	// ladderBudget caps the data of one run, all paths together.
	ladderBudget = 32 << 20
	// ladderConnect bounds the dial (a route may need to start a session),
	// ladderIdle a later wait without progress, ladderStepLimit a whole step.
	ladderConnect   = 15 * time.Second
	ladderIdle      = 8 * time.Second
	ladderStepLimit = 30 * time.Second
)

// ladderHeaderRoom is what a reply may take on top of the file.
const ladderHeaderRoom = 64 << 10

// LadderResult is the size ladder of one path. Sizes are in bytes.
type LadderResult struct {
	Passed int `json:"passed"`           // largest size that passed, 0 = none
	Failed int `json:"failed,omitempty"` // first size that failed, 0 = none
	// Stop is "budget" or "cancelled" when the ladder ended early without
	// a failure of the path.
	Stop  string       `json:"stop,omitempty"`
	Steps []LadderStep `json:"steps,omitempty"`
}

// LadderStep is one download. Error is the failure class: connect, tls,
// http <status>, size (not the expected file), stall (no progress), slow
// (still arriving at the step limit), cut or cancelled.
type LadderStep struct {
	Size  int    `json:"size"`
	OK    bool   `json:"ok"`
	Bytes int    `json:"bytes"`
	MS    int64  `json:"ms"`
	Error string `json:"error,omitempty"`
}

// ladderPath is a way the ladder runs on, with its column in Diagnosis.Ways.
type ladderPath struct {
	col  int
	name string
	dial dialFunc
	ipv6 bool
}

// DiagnoseExtended is Diagnose followed by the size ladder, directly and
// through each tunnel route, with one "ladder" row per path. It takes much
// longer and uses up to ladderBudget of data, so give ctx the time.
func (t *Tunnel) DiagnoseExtended(ctx context.Context) Diagnosis {
	t.mu.Lock()
	raw := t.cfg.LadderURL
	t.mu.Unlock()
	d, paths := t.diagnose(ctx)
	if raw == "" {
		d.LadderNote = "ladder not configured"
		return d
	}
	base, err := url.Parse(raw)
	if err != nil || base.Scheme != "https" || base.Hostname() == "" || base.User != nil {
		d.LadderNote = "ladder URL is not a plain https URL"
		return d
	}
	used := t.diagLadder(ctx, &d, base, paths)
	t.log.add("size ladder: %d KB", used/1024)
	return d
}

// diagLadder appends the ladder rows and returns the bytes received. One
// download runs at a time, so paths don't share bandwidth, and every path
// takes a size before any takes the next, so the budget is shared fairly.
func (t *Tunnel) diagLadder(ctx context.Context, d *Diagnosis, base *url.URL, paths []ladderPath) (used int) {
	var run []ladderPath
	for _, p := range paths {
		// A colon in the host name means an IPv6 literal.
		if p.dial != nil && (p.ipv6 || !strings.Contains(base.Hostname(), ":")) {
			run = append(run, p)
		}
	}
	res := make([]LadderResult, len(run))
	for _, size := range ladderSizes {
		for i, p := range run {
			r := &res[i]
			switch {
			case r.Failed > 0 || r.Stop != "":
			case ctx.Err() != nil:
				r.Stop = "cancelled"
			case used+size > ladderBudget:
				r.Stop = "budget"
			default:
				start := time.Now()
				n, class := ladderFetch(ctx, p.dial, base, size)
				used += n
				r.Steps = append(r.Steps, LadderStep{Size: size, OK: class == "", Bytes: n, MS: time.Since(start).Milliseconds(), Error: class})
				switch class {
				case "":
					r.Passed = size
				case "cancelled":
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

// ladderSummary is a path's ladder as one cell of the table.
func ladderSummary(l LadderResult) DiagResult {
	out := DiagResult{KB: l.Passed / 1024}
	switch {
	case l.Failed > 0:
		out.Error = fmt.Sprintf("%s at %dKB", l.Steps[len(l.Steps)-1].Error, l.Failed/1024)
	case l.Stop == "cancelled":
		out.Error = l.Stop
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

// ladderFetch downloads the size-byte file over a new connection through
// dial. It returns the bytes of the file received and the failure class,
// "" when the whole file arrived. The class never quotes the server.
func ladderFetch(ctx context.Context, dial dialFunc, base *url.URL, size int) (got int, class string) {
	limited, done := context.WithTimeout(ctx, ladderStepLimit)
	defer done()
	step, cancel := context.WithCancelCause(limited)
	defer cancel(nil)
	idle := time.AfterFunc(ladderConnect, func() { cancel(errLadderStall) })
	defer idle.Stop()

	// failed names the failure: the caller's cancel first, then our limits.
	failed := func(otherwise string) (int, string) {
		switch {
		case ctx.Err() != nil:
			return got, "cancelled"
		case otherwise == "connect" || otherwise == "tls":
			return got, otherwise
		case errors.Is(context.Cause(step), errLadderStall):
			return got, "stall"
		case step.Err() != nil:
			return got, "slow"
		}
		return got, otherwise
	}

	port := base.Port()
	if port == "" {
		port = "443"
	}
	raw, err := dial(step, "tcp", net.JoinHostPort(base.Hostname(), port))
	if err != nil {
		return failed("connect")
	}
	defer raw.Close()
	// Closing unblocks a read on any kind of connection, deadlines or not.
	stop := context.AfterFunc(step, func() { raw.Close() })
	defer stop()
	idle.Reset(ladderIdle)
	conn := tls.Client(raw, &tls.Config{ServerName: base.Hostname(), MinVersion: tls.VersionTLS12, RootCAs: probeRoots, NextProtos: []string{"http/1.1"}})
	if err := conn.HandshakeContext(step); err != nil {
		return failed("tls")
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
	if resp.StatusCode != http.StatusOK {
		return failed("http " + strconv.Itoa(resp.StatusCode))
	}
	if resp.ContentLength >= 0 && resp.ContentLength != int64(size) {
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
			return got, ""
		default:
			return failed("cut")
		}
	}
}
