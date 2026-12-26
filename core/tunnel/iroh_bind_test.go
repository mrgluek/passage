//go:build !android && !windows

package tunnel

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	links "github.com/mrgluek/passage-link/link"
)

// A helper that cannot bind its port exits at once (and with status 0): the
// core starts it again on a new port.
func TestStartIrohRetriesWhenBindFails(t *testing.T) {
	irohTCP, irohBindWait = true, 300*time.Millisecond
	t.Cleanup(func() { irohTCP, irohBindWait = false, 2*time.Second })
	work := t.TempDir()
	runs := filepath.Join(work, "runs")
	helper := fakeHelper(t, `echo "$3" >> `+runs+`
[ "$(wc -l < `+runs+`)" -lt 3 ] && exit 0
exec sleep 30`)
	_, cleanup, err := startIroh(context.Background(), links.Route{}, helper, work, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	b, _ := os.ReadFile(runs)
	lines := strings.Fields(string(b))
	if len(lines) != 3 {
		t.Fatalf("helper started %d times: %q", len(lines), lines)
	}
	for i, a := range lines {
		if !strings.HasPrefix(a, "127.0.0.1:") {
			t.Fatalf("run %d address %q", i, a)
		}
	}
}

func TestStartIrohGivesUpWhenHelperKeepsExiting(t *testing.T) {
	irohTCP, irohBindWait, irohBindTries = true, 300*time.Millisecond, 2
	t.Cleanup(func() { irohTCP, irohBindWait, irohBindTries = false, 2*time.Second, 4 })
	work := t.TempDir()
	helper := fakeHelper(t, `exit 0`)
	if _, _, err := startIroh(context.Background(), links.Route{}, helper, work, nil, nil); !errors.Is(err, errIrohExited) || !strings.HasSuffix(err.Error(), "(exit 0x00000000)") {
		t.Fatalf("err = %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(work, "iroh-*")); len(left) != 0 {
		t.Fatalf("directories left: %v", left)
	}
}

// A helper that binds at once is not waited on for the whole irohBindWait.
func TestStartIrohReturnsWhenHelperBinds(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not found")
	}
	irohTCP, irohBindWait = true, 10*time.Second
	t.Cleanup(func() { irohTCP, irohBindWait = false, 2*time.Second })
	helper := fakeHelper(t, `exec python3 -c 'import socket,sys,time
h,p=sys.argv[1].rsplit(":",1)
s=socket.socket()
s.bind((h,int(p)))
s.listen(5)
time.sleep(30)' "$3"`)
	began := time.Now()
	_, cleanup, err := startIroh(context.Background(), links.Route{}, helper, t.TempDir(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if took := time.Since(began); took > 5*time.Second {
		t.Fatalf("start took %v", took)
	}
}

func TestStartIrohStopsWhenCancelled(t *testing.T) {
	irohTCP, irohBindWait = true, 10*time.Second
	t.Cleanup(func() { irohTCP, irohBindWait = false, 2*time.Second })
	helper := fakeHelper(t, `exec sleep 30`)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	began := time.Now()
	work := t.TempDir()
	_, _, err := startIroh(ctx, links.Route{}, helper, work, nil, nil)
	if err == nil {
		t.Fatal("start succeeded after cancel")
	}
	if took := time.Since(began); took > 5*time.Second {
		t.Fatalf("cancel took %v", took)
	}
	if left, _ := filepath.Glob(filepath.Join(work, "iroh-*")); len(left) != 0 {
		t.Fatalf("directories left: %v", left)
	}
}

// The helper gets --keepalive for this platform.
func TestStartIrohPassesKeepalive(t *testing.T) {
	work := t.TempDir()
	args := filepath.Join(work, "args")
	helper := fakeHelper(t, `echo "$@" > `+args+`
exec sleep 30`)
	_, cleanup, err := startIroh(context.Background(), links.Route{}, helper, work, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	var got string
	for i := 0; i < 100 && got == ""; i++ {
		b, _ := os.ReadFile(args)
		got = string(b)
		time.Sleep(20 * time.Millisecond)
	}
	if want := " --keepalive " + irohKeepalive(runtime.GOOS) + " "; !strings.Contains(got, want) {
		t.Fatalf("helper arguments %q do not contain %q", got, want)
	}
}
