package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestHelperClass(t *testing.T) {
	private := filepath.Join("home", "someone", "passage-iroh")
	for _, c := range []struct {
		err  error
		want string
	}{
		{nil, "unexpected output"},
		{context.Canceled, ""},
		{context.DeadlineExceeded, "timeout"},
		{&helperExitError{"exit 0xC0000135"}, "exit 0xC0000135"},
		{&fs.PathError{Op: "fork/exec", Path: private, Err: syscall.Errno(225)}, "start error 225"},
		{fmt.Errorf("exec: %q: not found", private), "start error"},
	} {
		got := helperClass(c.err)
		if got != c.want {
			t.Errorf("helperClass(%v) = %q, want %q", c.err, got, c.want)
		}
		if strings.Contains(got, "someone") {
			t.Errorf("path in %q", got)
		}
	}
}

func TestStartErrorHasNoPath(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "someone", "passage-iroh")
	_, _, err := startHelper(context.Background(), missing, nil, nil, t.TempDir(), nil)
	if err == nil {
		t.Fatal("started a missing helper")
	}
	got := startError(err)
	if strings.Contains(got.Error(), "someone") || !strings.HasPrefix(got.Error(), "helper failed (start error") {
		t.Fatal(got)
	}
	// Windows reports a missing program differently: compare with the cause itself.
	if !errors.Is(got, err) {
		t.Fatal("cause is lost")
	}
	if s := shortError(got); s != got.Error() {
		t.Fatalf("network test shows %q", s)
	}
	if e := exitedError("exit 0xC0000135"); !errors.Is(e, errIrohExited) || shortError(e) != "transport exited (exit 0xC0000135)" {
		t.Fatal(shortError(e))
	}
}

func TestReadHelperSaysWhy(t *testing.T) {
	old := helperVersionTimeout
	helperVersionTimeout = 500 * time.Millisecond
	defer func() { helperVersionTimeout = old }()
	for script, want := range map[string]string{
		`exit 3`:        "exit 0x00000003",
		`echo nonsense`: "unexpected output",
		`exec sleep 30`: "timeout",
		`kill -9 $$`:    "signal 9",
	} {
		if h := ReadHelper(fakeHelper(t, script)); h.Read || h.Error != want {
			t.Errorf("%q: %+v, want %q", script, h, want)
		}
	}
	path := filepath.Join(t.TempDir(), "passage-iroh")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if h := ReadHelper(path); !strings.HasPrefix(h.Error, "start error") {
		t.Errorf("not executable: %+v", h)
	}
}
