package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mrgluek/passage/core/internal/statustext"
	"github.com/mrgluek/passage/core/tunnel"
)

func sampleStatus() tunnel.Status {
	used := time.Unix(1_800_000_000, 0)
	s := tunnel.Status{
		Mode:   tunnel.ModeAuto,
		Route:  "direct",
		State:  "direct",
		Health: tunnel.Health{State: "working"},
		Groups: map[string]tunnel.GroupStatus{
			"relay.example.org": {Kind: "relay", Route: "direct", LastConn: &used},
			"telegram":          {Kind: "telegram", Route: "tunnel", Via: "iroh", Targets: []string{"149.154.167.0:443"}},
		},
		Tunnels: []tunnel.RouteState{{ID: "iroh-1", Type: "iroh", State: "up"}, {ID: "wss-1", Type: "wss", State: "idle"}},
		Active:  map[string]int{"direct": 2, "tunnel": 1},
	}
	// routeStats is not exported: build the counters the way the CLI gets them.
	if err := json.Unmarshal([]byte(`{"direct":{"conns":100,"up":1024,"down":2048},"tunnel":{"conns":48,"up":3145728,"down":42991616}}`), &s.Stats); err != nil {
		panic(err)
	}
	return s
}

func TestRender(t *testing.T) {
	now := time.Date(2026, 12, 7, 14, 32, 10, 0, time.Local)
	info := viewInfo{Version: "0.9.18", Listen: "127.0.0.1:18000"}
	cases := []struct {
		name string
		lang string
		info viewInfo
		mode viewMode
		want []string
	}{
		{"en plain", "en", info, viewMode{}, []string{
			"Passage 0.9.18 · SOCKS5 127.0.0.1:18000",
			"Status:  Proxy works · Network: open",
			"Routes:  Mail: direct · Tg: via iroh tunnel",
			"Tunnel:  Iroh: connected, WSS: standby",
			"Traffic: 3 open · 148 connections · up 3.0 MB · down 41.0 MB",
		}},
		{"en clock", "en", viewInfo{Version: "0.9.18", Listen: "127.0.0.1:18000", Now: now}, viewMode{}, []string{
			"Passage 0.9.18 · SOCKS5 127.0.0.1:18000 · 14:32:10",
		}},
		{"en colour", "en", info, viewMode{Color: true}, []string{
			"Passage 0.9.18 · SOCKS5 127.0.0.1:18000",
			"Status:  \x1b[32mProxy works\x1b[0m · Network: open",
		}},
		{"en narrow", "en", info, viewMode{Width: 20}, []string{
			"Passage 0.9.18 · S…",
			"Status:  Proxy wor…",
			"Routes:  Mail: dir…",
			"Tunnel:  Iroh: con…",
			"Traffic: 3 open · …",
		}},
		{"en narrow colour", "en", info, viewMode{Color: true, Width: 20}, []string{
			"Passage 0.9.18 · S…",
			"Status:  \x1b[32mProxy wor…\x1b[0m",
		}},
		{"ru plain", "ru", info, viewMode{}, []string{
			"Passage 0.9.18 · SOCKS5 127.0.0.1:18000",
			"Состояние: Прокси работает · Сеть: открыта",
			"Маршруты:  Почта: напрямую · Tg: через iroh-туннель",
			"Туннель:   Iroh: подключён, WSS: ожидает",
			"Трафик:    открыто 3 · соединений 148 · отправлено 3.0 MB · получено 41.0 MB",
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := render(sampleStatus(), statustext.CLITable(tc.lang), tc.info, tc.mode)
			if len(got) < len(tc.want) {
				t.Fatalf("got %q", got)
			}
			for i, want := range tc.want {
				if got[i] != want {
					t.Errorf("line %d: got %q, want %q", i, got[i], want)
				}
			}
			if tc.name == "en plain" && len(got) != len(tc.want) {
				t.Errorf("got %d lines, want %d", len(got), len(tc.want))
			}
			if !tc.mode.Color {
				for _, l := range got {
					if strings.Contains(l, "\x1b") {
						t.Errorf("escape code in %q", l)
					}
				}
			}
		})
	}
}

func TestRenderEmptyStatus(t *testing.T) {
	got := render(tunnel.Status{}, statustext.CLITable("en"), viewInfo{Version: "dev", Listen: "127.0.0.1:1"}, viewMode{})
	if len(got) != 5 || got[1] != "Status:  Proxy is on" || got[3] != "Tunnel:  tunnel: no link" || got[4] != "Traffic: 0 open · 0 connections · up 0 B · down 0 B" {
		t.Fatalf("got %q", got)
	}
}

// stubTerm replaces the terminal probes for a test.
func stubTerm(t *testing.T, tty, vt bool, width int) {
	t.Helper()
	oldTTY, oldWidth, oldVT := isTTY, termWidth, enableVT
	isTTY = func(*os.File) bool { return tty }
	termWidth = func(*os.File) int { return width }
	enableVT = func(*os.File) bool { return vt }
	t.Cleanup(func() { isTTY, termWidth, enableVT = oldTTY, oldWidth, oldVT })
}

func TestChooseView(t *testing.T) {
	env := func(kv ...string) func(string) string {
		return func(k string) string {
			for i := 0; i+1 < len(kv); i += 2 {
				if kv[i] == k {
					return kv[i+1]
				}
			}
			return ""
		}
	}
	xterm := env("TERM", "xterm-256color")
	cases := []struct {
		name         string
		format       string
		tty, vt      bool
		env          func(string) string
		want         viewMode
		errSubstring string
		windows      bool
	}{
		{"auto tty", "auto", true, true, xterm, viewMode{Redraw: true, Color: true, Width: 100}, "", false},
		{"auto non-tty", "auto", false, true, xterm, viewMode{JSON: true, Notice: true}, "", false},
		{"json tty", "json", true, true, xterm, viewMode{JSON: true}, "", false},
		{"json non-tty", "json", false, true, xterm, viewMode{JSON: true}, "", false},
		{"human non-tty", "human", false, true, xterm, viewMode{}, "", false},
		{"human tty", "human", true, true, xterm, viewMode{Redraw: true, Color: true, Width: 100}, "", false},
		{"no colour", "auto", true, true, env("TERM", "xterm", "NO_COLOR", "1"), viewMode{Redraw: true, Width: 100}, "", false},
		{"dumb", "auto", true, true, env("TERM", "dumb"), viewMode{}, "", false},
		{"no term", "auto", true, true, env(), viewMode{}, "", false},
		{"no vt", "auto", true, false, xterm, viewMode{}, "", false},
		{"bad format", "fancy", true, true, xterm, viewMode{}, "-status-format", false},
		{"no term windows", "auto", true, true, env(), viewMode{Redraw: true, Color: true, Width: 100}, "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stubTerm(t, tc.tty, tc.vt, 100)
			oldWin := isWindows
			isWindows = func() bool { return tc.windows }
			t.Cleanup(func() { isWindows = oldWin })
			got, err := chooseView(tc.format, os.Stderr, tc.env)
			if tc.errSubstring != "" {
				if err == nil || !strings.Contains(err.Error(), tc.errSubstring) {
					t.Fatalf("err = %v", err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("got %+v, %v; want %+v", got, err, tc.want)
			}
		})
	}
}

func TestPrinterRedrawKeepsBlockIntact(t *testing.T) {
	var buf bytes.Buffer
	p := &printer{w: &buf, mode: viewMode{Redraw: true}}
	p.Block([]string{"a1", "a2"})
	p.Line("12:00:00 event")
	p.Block([]string{"b1", "b2"})
	want := "a1\na2\n" + // first block
		"\x1b[2A\x1b[J" + "12:00:00 event\n" + "a1\na2\n" + // event above the block
		"\x1b[2A\x1b[J" + "b1\nb2\n" // replaced in place
	if buf.String() != want {
		t.Fatalf("got %q\nwant %q", buf.String(), want)
	}
}

func TestPrinterPlainBlocksHaveNoEscapes(t *testing.T) {
	var buf bytes.Buffer
	p := &printer{w: &buf, mode: viewMode{}}
	p.Line("12:00:00 early event")
	p.Block([]string{"a1", "a2"})
	p.Line("12:00:01 event")
	p.Block([]string{"b1", "b2"})
	want := "12:00:00 early event\na1\na2\n12:00:01 event\n\nb1\nb2\n"
	if buf.String() != want {
		t.Fatalf("got %q\nwant %q", buf.String(), want)
	}
	if strings.Contains(buf.String(), "\x1b") {
		t.Fatal("escape code in plain output")
	}
}

func TestDeprecationLineIsNotAStatusLine(t *testing.T) {
	// passage-lab/run.sh greps the log for these.
	for _, pattern := range []string{`"groups"`, `"stats"`, `"telegram":{"route"`, "smart route: "} {
		if strings.Contains(deprecation, pattern) {
			t.Errorf("deprecation matches %s", pattern)
		}
	}
	if !strings.Contains(deprecation, "-status-format json") || !strings.Contains(deprecation, "next release") {
		t.Error(deprecation)
	}
}

func TestTrafficCountsSiteListConnections(t *testing.T) {
	s := sampleStatus()
	s.Browser = &tunnel.BrowserStatus{Open: 2, Total: 10}
	open, conns, _, _ := traffic(s)
	if open != 5 || conns != 158 {
		t.Errorf("open %d, conns %d; want 5, 158", open, conns)
	}
}

// screen applies the cursor-up and erase codes of a printer's output.
func screen(out string) []string {
	var lines []string
	for _, part := range strings.SplitAfter(out, "\n") {
		for strings.HasPrefix(part, "\x1b[") {
			var n int
			if _, err := fmt.Sscanf(part, "\x1b[%dA\x1b[J", &n); err != nil {
				break
			}
			lines = lines[:max(0, len(lines)-n)]
			part = part[strings.Index(part, "J")+1:]
		}
		if part != "" {
			lines = append(lines, strings.TrimRight(part, "\n"))
		}
	}
	return lines
}

func TestWarningsSurviveTheStatusRedraw(t *testing.T) {
	var buf bytes.Buffer
	p := &printer{w: &buf, mode: viewMode{Redraw: true}}
	p.Block([]string{"a1", "a2"})
	// A status file that cannot be written warns once, through the printer.
	sw := &statusWriter{path: filepath.Join(t.TempDir(), "missing", "status.json"), warn: p}
	sw.write([]byte("{}"))
	p.Block([]string{"b1", "b2"})
	p.Block([]string{"c1", "c2"})
	got := strings.Join(screen(buf.String()), "\n")
	if !strings.Contains(got, "status not written") {
		t.Fatalf("warning erased by the redraw:\n%s", got)
	}
	if !strings.HasSuffix(got, "c1\nc2") {
		t.Fatalf("block not at the bottom:\n%s", got)
	}
}
