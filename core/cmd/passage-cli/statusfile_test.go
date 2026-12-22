package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/mrgluek/passage/core/tunnel"
)

func TestStatusDocument(t *testing.T) {
	doc := statusDocument(sampleStatus(), time.Date(2026, 12, 7, 14, 0, 0, 0, time.UTC), "127.0.0.1:18000", 0)
	var got map[string]any
	if err := json.Unmarshal(doc, &got); err != nil {
		t.Fatal(err)
	}
	if got["schema"] != float64(1) || got["listen"] != "127.0.0.1:18000" || got["time"] != "2026-12-07T14:00:00Z" || got["pid"] != float64(os.Getpid()) {
		t.Fatalf("header keys: %s", doc)
	}
	// The keys the old status line has stay at the top level.
	for _, key := range []string{"route", "state", "groups", "active", "stats", "session", "health", "version"} {
		if _, ok := got[key]; !ok {
			t.Errorf("missing %q", key)
		}
	}
	if bytes.Contains(doc, []byte("\n")) {
		t.Error("the document must be one line")
	}
}

func TestStatusTarget(t *testing.T) {
	for _, tc := range []struct{ value, want string }{
		{"", ""},
		{"-", "-"},
		{"auto", filepath.Join("state", "status.json")},
		{"out/status.json", "out/status.json"},
	} {
		if got := statusTarget(tc.value, "state"); got != tc.want {
			t.Errorf("%q: got %q, want %q", tc.value, got, tc.want)
		}
	}
}

func TestStatusFileAtomic(t *testing.T) {
	path := filepath.Join(t.TempDir(), "status.json")
	var warn bytes.Buffer
	w := &statusWriter{path: path, warn: &warn}
	w.write([]byte(`{"n":0}`))

	stop := make(chan struct{})
	var wg sync.WaitGroup
	var bad string
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			b, err := os.ReadFile(path)
			if err != nil && runtime.GOOS == "windows" && strings.Contains(err.Error(), "used by another process") {
				// Windows: opening the file while it is replaced can fail for a
				// moment. A reader retries; it never sees half a file.
				time.Sleep(time.Millisecond)
				continue
			}
			if err != nil {
				bad = "read: " + err.Error()
				return
			}
			if !json.Valid(b) {
				bad = "invalid or truncated: " + string(b[:min(len(b), 40)])
				return
			}
			time.Sleep(time.Millisecond) // leave the writer room to rename on Windows
		}
	}()
	// Documents that grow and shrink: an in-place rewrite would be seen half done.
	for i := 1; i <= 300; i++ {
		w.write([]byte(`{"n":` + strings.Repeat("1", 1+(i%7)*2000) + `}`))
	}
	close(stop)
	wg.Wait()
	if bad != "" {
		t.Fatal(bad)
	}
	if warn.Len() != 0 {
		t.Fatal(warn.String())
	}
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 {
		t.Fatalf("temp files left: %v", entries)
	}
}

func TestStatusFileSecondTickOverwritesWith0600(t *testing.T) {
	path := filepath.Join(t.TempDir(), "status.json")
	w := &statusWriter{path: path, warn: &bytes.Buffer{}}
	w.write([]byte(`{"tick":1}`))
	w.write([]byte(`{"tick":2}`))
	b, err := os.ReadFile(path)
	if err != nil || string(b) != `{"tick":2}` {
		t.Fatalf("%q, %v", b, err)
	}
	if runtime.GOOS != "windows" {
		if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v", info.Mode())
		}
	}
}

func TestStatusFileCleansOldTempFiles(t *testing.T) {
	dir := t.TempDir()
	old, fresh, other := filepath.Join(dir, ".status-111"), filepath.Join(dir, ".status-222"), filepath.Join(dir, "keep.txt")
	for _, p := range []string{old, fresh, other} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	past := time.Now().Add(-time.Hour)
	if err := os.Chtimes(old, past, past); err != nil {
		t.Fatal(err)
	}
	(&statusWriter{path: filepath.Join(dir, "status.json")}).clean()
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Error("old temp file kept")
	}
	for _, p := range []string{fresh, other} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s removed", filepath.Base(p))
		}
	}
}

func TestStatusFileUnwritableDirWarnsOnce(t *testing.T) {
	var warn bytes.Buffer
	w := &statusWriter{path: filepath.Join(blockedDir(t), "status.json"), warn: &warn}
	for range 3 {
		w.write([]byte(`{}`))
	}
	if n := strings.Count(warn.String(), "passage-cli: status not written"); n != 1 {
		t.Fatalf("%d warnings: %q", n, warn.String())
	}
	// A later success re-arms the warning.
	w.path = filepath.Join(t.TempDir(), "status.json")
	w.write([]byte(`{}`))
	w.path = filepath.Join(blockedDir(t), "status.json")
	w.write([]byte(`{}`))
	if n := strings.Count(warn.String(), "status not written"); n != 2 {
		t.Fatalf("%d warnings: %q", n, warn.String())
	}
}

func TestStatusStdoutOneLinePerWrite(t *testing.T) {
	var out bytes.Buffer
	w := &statusWriter{path: "-", stdout: &out, warn: &bytes.Buffer{}}
	w.write(statusDocument(tunnel.Status{}, time.Now(), "127.0.0.1:1", 0))
	w.write(statusDocument(sampleStatus(), time.Now(), "127.0.0.1:1", 0))
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("%d lines", len(lines))
	}
	for _, l := range lines {
		if !json.Valid([]byte(l)) {
			t.Errorf("not JSON: %s", l)
		}
	}
}

// readUntil reads the child's stderr until stop matches a line or the wait ends.
func (r *cliRun) readUntil(t *testing.T, stop func(string) bool) {
	t.Helper()
	timeout := time.After(30 * time.Second)
	for {
		select {
		case line, ok := <-r.lines:
			if !ok {
				t.Fatalf("the CLI exited early:\n%s", r.stderr.String())
			}
			r.stderr.WriteString(line + "\n")
			if stop(line) {
				return
			}
		case <-timeout:
			t.Fatal("no expected line:\n" + r.stderr.String())
		}
	}
}

func (r *cliRun) stop() {
	r.cmd.Process.Signal(syscall.SIGTERM)
	r.cmd.Wait()
}

var oldStatusLine = regexp.MustCompile(`^\d\d:\d\d:\d\d status \{.*\} session=(true|false)$`)

// The lab script (passage-lab/run.sh) takes the last log line holding
// "stats" or "groups" and parses the JSON in it, with these patterns.
func TestNonTerminalKeepsOldStatusLine(t *testing.T) {
	run := startCLI(t, "", nil, "-status", "1s")
	run.readUntil(t, func(l string) bool { return oldStatusLine.MatchString(l) })
	run.stop()
	var status, deprecated []string
	for _, l := range strings.Split(strings.TrimSpace(run.stderr.String()), "\n") {
		switch {
		case strings.HasPrefix(l, "passage-cli: when stderr is not a terminal"):
			deprecated = append(deprecated, l)
		case strings.Contains(l, `"groups"`) || strings.Contains(l, `"stats"`):
			status = append(status, l)
		}
	}
	if len(deprecated) != 1 || deprecated[0] != deprecation {
		t.Fatalf("deprecation lines: %q", deprecated)
	}
	if len(status) == 0 {
		t.Fatal("no status line:\n" + run.stderr.String())
	}
	last := status[len(status)-1]
	if !oldStatusLine.MatchString(last) {
		t.Fatalf("old line format changed: %s", last)
	}
	// run.sh also looks for per-route counters and per-group routes in it.
	for _, pattern := range []string{`"groups":\{`, `"stats":\{`, `"active":`} {
		if !regexp.MustCompile(pattern).MatchString(last) {
			t.Errorf("%s not in %s", pattern, last)
		}
	}
	if strings.Contains(run.stderr.String(), "\x1b") {
		t.Error("escape code on a non-terminal")
	}
	if strings.Contains(deprecated[0], `"groups"`) || strings.Contains(deprecated[0], `"stats"`) {
		t.Error("the deprecation line matches the lab script's patterns")
	}
	// The JSON between "status " and " session=" parses.
	body := strings.TrimSuffix(strings.SplitN(last, " status ", 2)[1], last[strings.LastIndex(last, " session="):])
	var parsed map[string]any
	if err := json.Unmarshal([]byte(body), &parsed); err != nil {
		t.Fatalf("%v: %s", err, body)
	}
}

func TestStatusFormatJSONHasNoNotice(t *testing.T) {
	run := startCLI(t, "", nil, "-status", "1s", "-status-format", "json")
	run.readUntil(t, func(l string) bool { return oldStatusLine.MatchString(l) })
	run.stop()
	if strings.Contains(run.stderr.String(), "next release") {
		t.Fatal("notice with -status-format json:\n" + run.stderr.String())
	}
}

func TestStatusFormatHumanOnPipeIsPlain(t *testing.T) {
	run := startCLI(t, "", nil, "-status", "1s", "-status-format", "human")
	run.readUntil(t, func(l string) bool { return strings.HasPrefix(l, "Traffic: ") })
	run.stop()
	out := run.stderr.String()
	if strings.Contains(out, "\x1b") || strings.Contains(out, "next release") || strings.Contains(out, " status {") {
		t.Fatalf("unexpected output:\n%s", out)
	}
	if !strings.Contains(out, "Status:  ") {
		t.Fatalf("no status block:\n%s", out)
	}
}

func TestStatusFormatInvalid(t *testing.T) {
	code, out := startCLI(t, "", nil, "-status-format", "fancy").finish(t)
	if code != 2 || !strings.Contains(out, "-status-format must be auto, human or json") {
		t.Fatalf("code %d: %s", code, out)
	}
}

func TestStatusJSONAutoUsesStateDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	run := startCLI(t, "", nil, "-state-dir", dir, "-status-json", "auto")
	path := filepath.Join(dir, "status.json")
	deadline := time.Now().Add(20 * time.Second)
	var b []byte
	for time.Now().Before(deadline) {
		if b, _ = os.ReadFile(path); len(b) > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	run.stop()
	if !json.Valid(b) || !strings.Contains(string(b), `"schema":1`) {
		t.Fatalf("status.json: %q", b)
	}
	if runtime.GOOS != "windows" {
		if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v", info.Mode())
		}
	}
}
