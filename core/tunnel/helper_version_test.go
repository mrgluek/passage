package tunnel

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func fakeHelper(t *testing.T, script string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell script helper")
	}
	path := filepath.Join(t.TempDir(), "passage-iroh")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestParseHelperVersion(t *testing.T) {
	got, ok := ParseHelperVersion("dumbpipe 0.41.0 (9bcf26b), iroh 0.35.0, patches 2\n")
	if !ok || !got.Read || got.Version != "0.41.0" || got.Commit != "9bcf26b" || got.Iroh != "0.35.0" || got.Patches != "2" {
		t.Fatalf("parsed %+v ok=%v", got, ok)
	}
	if got.Label != "0.41.0 (9bcf26b), iroh 0.35.0, patches 2" || !got.Matches() {
		t.Fatalf("label %q matches=%v (expected %q)", got.Label, got.Matches(), ExpectedHelper())
	}
	for _, bad := range []string{"", "dumbpipe", "dumbpipe 0.41.0", "dumbpipe 0.41.0 (9bcf26b)", "usage: dumbpipe [OPTIONS]", "dumbpipe 0.41.0 (xyz), iroh 0.35.0, patches 1"} {
		if _, ok := ParseHelperVersion(bad); ok {
			t.Errorf("%q parsed", bad)
		}
	}
}

func TestExpectedHelperIsParseable(t *testing.T) {
	if _, ok := ParseHelperVersion("dumbpipe " + ExpectedHelper()); !ok {
		t.Fatalf("expected line %q does not parse", ExpectedHelper())
	}
}

func TestReadHelper(t *testing.T) {
	good := fakeHelper(t, `echo "dumbpipe `+ExpectedHelper()+`"`)
	h := ReadHelper(good)
	if !h.Found || !h.Read || h.Problem() != "" || h.Expected != ExpectedHelper() {
		t.Fatalf("good helper: %+v problem %q", h, h.Problem())
	}

	old := fakeHelper(t, `echo "dumbpipe 0.40.0 (1234567), iroh 0.35.0, patches 1"`)
	h = ReadHelper(old)
	if !h.Found || !h.Read || h.Problem() != "differs" || h.Version != "0.40.0" {
		t.Fatalf("stale helper: %+v problem %q", h, h.Problem())
	}

	junk := fakeHelper(t, `echo "something else"; exit 3`)
	if h = ReadHelper(junk); !h.Found || h.Read || h.Problem() != "unreadable" {
		t.Fatalf("junk helper: %+v problem %q", h, h.Problem())
	}

	for _, path := range []string{"", filepath.Join(t.TempDir(), "absent"), t.TempDir()} {
		if h = ReadHelper(path); h.Found || h.Problem() != "missing" || h.Expected != ExpectedHelper() {
			t.Fatalf("path %q: %+v problem %q", path, h, h.Problem())
		}
	}
}

func TestReadHelperHang(t *testing.T) {
	path := fakeHelper(t, "sleep 30")
	old := helperVersionTimeout
	helperVersionTimeout = 200 * time.Millisecond
	defer func() { helperVersionTimeout = old }()
	start := time.Now()
	h := ReadHelper(path)
	if h.Read || !h.Found || h.Problem() != "unreadable" {
		t.Fatalf("hanging helper: %+v", h)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("took %v", d)
	}
}

func TestReadHelperAsksOncePerFile(t *testing.T) {
	counter := filepath.Join(t.TempDir(), "runs")
	path := fakeHelper(t, `echo x >> "`+counter+`"; echo "dumbpipe `+ExpectedHelper()+`"`)
	ReadHelper(path)
	ReadHelper(path)
	runs, _ := os.ReadFile(counter)
	if n := strings.Count(string(runs), "x"); n != 1 {
		t.Fatalf("helper ran %d times", n)
	}
	// A replaced file, as after a partial update, is asked again.
	if err := os.WriteFile(path, []byte("#!/bin/sh\n# newer\necho \"dumbpipe 0.40.0 (1234567), iroh 0.35.0, patches 1\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if h := ReadHelper(path); h.Problem() != "differs" {
		t.Fatalf("replaced helper still reads as %+v", h)
	}
}

func TestStatusReportsHelper(t *testing.T) {
	path := fakeHelper(t, `echo "dumbpipe 0.40.0 (1234567), iroh 0.35.0, patches 1"`)
	tun, err := Start(Config{Mode: ModeOff, IrohBinary: path})
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()
	waitFor(t, func() bool { return tun.Status(50).Helper != nil })
	st := tun.Status(50)
	if st.Helper.Problem() != "differs" {
		t.Fatalf("helper %+v", st.Helper)
	}
	logged := false
	for _, e := range st.Events {
		logged = logged || strings.Contains(e.Msg, "differs from this build")
	}
	if !logged {
		t.Fatal("mismatch is not in the event log")
	}
}

// A helper that did not answer once is asked again, not given up for good.
func TestReadHelperRetriesAfterFailure(t *testing.T) {
	flag := filepath.Join(t.TempDir(), "ready")
	path := fakeHelper(t, `[ -e "`+flag+`" ] || exit 1; echo "dumbpipe `+ExpectedHelper()+`"`)
	if h := ReadHelper(path); h.Read {
		t.Fatalf("read %+v", h)
	}
	if err := os.WriteFile(flag, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if h := ReadHelper(path); !h.Read {
		t.Fatalf("not asked again: %+v", h)
	}
}

func TestReadHelperStopsWithContext(t *testing.T) {
	path := fakeHelper(t, "sleep 30")
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	start := time.Now()
	ReadHelperContext(ctx, path)
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("took %v", d)
	}
}
