//go:build !android && !windows && !ios

package tunnel

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A child of the helper that keeps the pipes open must not keep the helper's
// channel from closing once the helper is killed.
func TestStartHelperDoneDespiteChildHoldingPipes(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done, err := startHelper(ctx, "/bin/sh", []string{"-c", "sleep 8 & wait"}, nil, t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(helperWaitDelay + 3*time.Second):
		t.Fatal("helper's done channel did not close")
	}
}

func startTrap(t *testing.T, ctx context.Context, trap string) (<-chan struct{}, string) {
	t.Helper()
	marker := filepath.Join(t.TempDir(), "term")
	script := trap + "; echo ready > " + marker + ".ready" + "; while :; do sleep 0.05; done"
	done, err := startHelper(ctx, "/bin/sh", []string{"-c", strings.ReplaceAll(script, "MARKER", marker)}, nil, t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100; i++ {
		if _, err := os.Stat(marker + ".ready"); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond) // let the shell reach its loop
	return done, marker
}

func waitDone(t *testing.T, done <-chan struct{}, within time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	select {
	case <-done:
	case <-time.After(within):
		t.Fatal("helper did not end")
	}
	return time.Since(start)
}

// Canceling the context asks the helper to end with SIGTERM first.
func TestStartHelperCancelSendsSIGTERM(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done, marker := startTrap(t, ctx, `trap 'echo term > MARKER; exit 0' TERM`)
	cancel()
	waitDone(t, done, helperTermGrace)
	if _, err := os.Stat(marker); err != nil {
		t.Fatal("the helper did not get SIGTERM")
	}
}

// A helper that ignores SIGTERM is killed, with its child, when the grace
// period is over: before os/exec's own WaitDelay would kill the leader alone.
func TestStartHelperCancelKillsAfterGrace(t *testing.T) {
	oldGrace, oldDelay := helperTermGrace, helperWaitDelay
	// os/exec's own wait limit (grace + delay) is far below the production 2 s
	// here, and still above the grace kill: the group kill must come first.
	helperTermGrace, helperWaitDelay = 300*time.Millisecond, 100*time.Millisecond
	defer func() { helperTermGrace, helperWaitDelay = oldGrace, oldDelay }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pidFile := filepath.Join(t.TempDir(), "child.pid")
	done, _ := startTrap(t, ctx, `trap '' TERM; sleep 60 & echo $! > `+pidFile)
	var child int
	for i := 0; i < 100 && child == 0; i++ {
		if b, err := os.ReadFile(pidFile); err == nil {
			child, _ = strconv.Atoi(strings.TrimSpace(string(b)))
		}
		time.Sleep(20 * time.Millisecond)
	}
	if child == 0 {
		t.Fatal("child did not start")
	}
	cancel()
	took := waitDone(t, done, helperTermGrace+time.Second)
	if took < helperTermGrace-50*time.Millisecond {
		t.Fatalf("helper ended after %v, before the grace period", took)
	}
	if !waitGone(child) {
		t.Fatal("the helper's child outlived the grace kill")
	}
}

// KillHelpers also asks first.
func TestKillHelpersSendsSIGTERM(t *testing.T) {
	done, marker := startTrap(t, context.Background(), `trap 'echo term > MARKER; exit 0' TERM`)
	KillHelpers()
	waitDone(t, done, time.Second)
	if _, err := os.Stat(marker); err != nil {
		t.Fatal("the helper did not get SIGTERM")
	}
}

// A version check that hangs is ended with its whole group, not only the shell.
func TestRunHelperVersionKillsTheGroupOnTimeout(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "child.pid")
	helper := fakeHelper(t, "trap '' TERM\nsleep 60 &\necho $! > "+pidFile+"\nwait")
	began := time.Now()
	runHelperVersion(context.Background(), helper, 300*time.Millisecond)
	if took := time.Since(began); took > 1500*time.Millisecond {
		t.Fatalf("took %v", took)
	}
	b, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}
	child, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	if child == 0 || !waitGone(child) {
		t.Fatalf("the version check's child %d outlived it", child)
	}
}
