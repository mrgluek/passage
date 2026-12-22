package main

import (
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/mrgluek/passage/core/internal/statustext"
	"github.com/mrgluek/passage/core/tunnel"
)

const (
	formatAuto  = "auto"
	formatHuman = "human"
	formatJSON  = "json"
)

// redrawEvery is how often a terminal's status block is refreshed.
const redrawEvery = 2 * time.Second

const deprecation = "passage-cli: when stderr is not a terminal, the status line will become plain text in the next release; use -status-format json to keep the JSON line"

// viewMode is how the status goes to stderr.
type viewMode struct {
	JSON   bool // the old "status {json} session=..." line
	Redraw bool // erase and redraw the block in place (escape codes)
	Color  bool
	Width  int  // terminal columns, 0 = do not truncate
	Notice bool // print the deprecation line once at start
}

// chooseView picks the view for a -status-format value. getenv is os.Getenv
// in the program; stderr is the stream the status goes to.
func chooseView(format string, stderr *os.File, getenv func(string) string) (viewMode, error) {
	switch format {
	case formatAuto, formatHuman, formatJSON:
	default:
		return viewMode{}, fmt.Errorf("-status-format must be auto, human or json, not %q", format)
	}
	tty := isTTY(stderr)
	if format == formatJSON || (format == formatAuto && !tty) {
		return viewMode{JSON: true, Notice: format == formatAuto}, nil
	}
	m := viewMode{}
	if !tty {
		return m, nil // human text asked for, but not on a terminal: plain blocks
	}
	term := getenv("TERM")
	if term == "dumb" || (term == "" && !isWindows()) {
		return m, nil
	}
	if !enableVT(stderr) {
		return m, nil
	}
	m.Redraw = true
	m.Color = getenv("NO_COLOR") == ""
	m.Width = termWidth(stderr)
	return m, nil
}

var isWindows = func() bool { return runtime.GOOS == "windows" }

// viewInfo is what the block shows besides the router's status.
type viewInfo struct {
	Version string
	Listen  string
	Now     time.Time // zero: no clock in the header
	Stale   string    // routes not refreshed, empty when that is not so
}

const (
	sgrReset  = "\x1b[0m"
	sgrGreen  = "\x1b[32m"
	sgrYellow = "\x1b[33m"
	sgrRed    = "\x1b[31m"
)

// render is the status block as lines, without line ends or cursor codes.
// Colour is only the status word; every line is cut to the width.
func render(s tunnel.Status, t statustext.Tr, in viewInfo, m viewMode) []string {
	type row struct{ label, value string }
	header := t.F("cli_header", in.Version, in.Listen)
	if !in.Now.IsZero() {
		header += " · " + in.Now.Format("15:04:05")
	}
	title := t.F(statustext.HealthTitleKey(s.Health))
	if v := statustext.NetworkLine(t, s); v != "" {
		title += " · " + v
	}
	rows := []row{{t.F("cli_status"), title}}
	if in.Stale != "" {
		rows = append(rows, row{t.F("cli_stale"), in.Stale})
	}
	if v := routesText(t, s, in.Now); v != "" {
		rows = append(rows, row{t.F("cli_routes"), v})
	}
	rows = append(rows, row{t.F("cli_tunnel"), statustext.TunnelState(t, s)})
	open, conns, up, down := traffic(s)
	rows = append(rows, row{t.F("cli_traffic"), t.F("cli_traffic_value", open, conns, statustext.Bytes(up), statustext.Bytes(down))})

	labelWidth := 0
	for _, r := range rows {
		labelWidth = max(labelWidth, utf8.RuneCountInString(r.label))
	}
	lines := []string{cut(header, m.Width)}
	for i, r := range rows {
		prefix := r.label + ":" + strings.Repeat(" ", labelWidth-utf8.RuneCountInString(r.label)+1)
		line := cut(prefix+r.value, m.Width)
		if i == 0 && m.Color {
			if rest, ok := strings.CutPrefix(line, prefix); ok {
				word, tail, _ := strings.Cut(rest, " · ")
				if tail != "" {
					tail = " · " + tail
				}
				line = prefix + healthColor(s.Health) + word + sgrReset + tail
			}
		}
		lines = append(lines, line)
	}
	return lines
}

func routesText(t statustext.Tr, s tunnel.Status, now time.Time) string {
	if now.IsZero() {
		now = time.Now()
	}
	if line, _ := statustext.ChannelLines(t, s, now, nil); line != "" {
		return line
	}
	return statustext.RoutesLine(t, s)
}

// traffic sums the connections open now and what each route has carried.
func traffic(s tunnel.Status) (open int, conns, up, down int64) {
	for _, n := range s.Active {
		open += n
	}
	for _, st := range s.Stats {
		conns += st.Conns
		up += st.Up
		down += st.Down
	}
	if b := s.Browser; b != nil { // site-list connections are counted apart
		open += int(b.Open)
		conns += b.Total
	}
	return
}

func healthColor(h tunnel.Health) string {
	switch h.State {
	case "working", "limited":
		return sgrGreen
	case "problem":
		return sgrRed
	}
	return sgrYellow
}

// cut shortens s to width-1 columns, so a line never wraps and breaks the
// line count of an in-place redraw.
func cut(s string, width int) string {
	if width <= 1 || utf8.RuneCountInString(s) < width {
		return s
	}
	r := []rune(s)
	return string(r[:width-2]) + "…"
}

// printer writes the status block and the event lines to one stream. On a
// terminal the block is redrawn in place; events print above it.
type printer struct {
	mu    sync.Mutex
	w     io.Writer
	mode  viewMode
	last  []string // the block on screen, redrawn after an event line
	drawn bool
}

func (p *printer) erase() {
	if p.mode.Redraw && p.drawn {
		fmt.Fprintf(p.w, "\x1b[%dA\x1b[J", len(p.last))
		p.drawn = false
	}
}

func (p *printer) draw() {
	var b strings.Builder
	for _, l := range p.last {
		b.WriteString(l + "\n")
	}
	io.WriteString(p.w, b.String())
	p.drawn = p.mode.Redraw
}

// Line prints one line above the block.
func (p *printer) Line(line string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.erase()
	fmt.Fprintln(p.w, line)
	if p.mode.Redraw && len(p.last) > 0 {
		p.draw()
	}
}

// Write takes warnings from components that write to an io.Writer: each line
// goes above the block, so a redraw does not erase it.
func (p *printer) Write(b []byte) (int, error) {
	for _, line := range strings.Split(strings.TrimRight(string(b), "\r\n"), "\n") {
		p.Line(line)
	}
	return len(b), nil
}

// Block replaces the block on screen; without escape codes it is printed
// below the earlier ones, after an empty line.
func (p *printer) Block(lines []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.erase()
	if !p.mode.Redraw && len(p.last) > 0 {
		fmt.Fprintln(p.w)
	}
	p.last = lines
	p.draw()
}
