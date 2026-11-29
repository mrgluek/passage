//go:build !android && !windows

package tunnel

import (
	"context"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestMain lets the test binary stand in for a helper that just sleeps.
func TestMain(m *testing.M) {
	if os.Getenv("PASSAGE_TEST_SLEEP") == "1" {
		time.Sleep(time.Minute)
		return
	}
	os.Exit(m.Run())
}

func alive(pid int) bool {
	return syscall.Kill(pid, 0) == nil
}

func waitGone(pid int) bool {
	for i := 0; i < 100; i++ {
		if !alive(pid) {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

// Quitting after the limit calls KillHelpers: it must end the helper and a
// child that holds its pipes, without the context being canceled.
func TestKillHelpersEndsHelperAndItsChild(t *testing.T) {
	pidFile := t.TempDir() + "/child.pid"
	done, err := startHelper(context.Background(), "/bin/sh", []string{"-c", "sleep 60 & echo $! > " + pidFile + "; wait"}, nil, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var child int
	for i := 0; i < 100 && child == 0; i++ {
		if b, err := os.ReadFile(pidFile); err == nil {
			child, _ = strconv.Atoi(string(trimNL(b)))
		}
		time.Sleep(20 * time.Millisecond)
	}
	if child == 0 {
		t.Fatal("child did not start")
	}
	KillHelpers()
	select {
	case <-done:
	case <-time.After(helperWaitDelay + 3*time.Second):
		t.Fatal("helper still running after KillHelpers")
	}
	if !waitGone(child) {
		t.Fatal("helper's child survived KillHelpers")
	}
	helpersMu.Lock()
	n := len(helpers)
	helpersMu.Unlock()
	if n != 0 {
		t.Fatalf("%d helpers still registered", n)
	}
}

func trimNL(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == ' ') {
		b = b[:len(b)-1]
	}
	return b
}

// The sweep kills an orphan of this exact path, and leaves a helper that has
// a living parent alone.
func TestSweepStaleHelpersKillsOnlyOrphans(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	env := append(os.Environ(), "PASSAGE_TEST_SLEEP=1")
	pidFile := t.TempDir() + "/orphan.pid"
	// The shell exits at once, so the background helper is orphaned.
	sh := exec.Command("/bin/sh", "-c", `"$0" & echo $! > "$1"`, exe, pidFile)
	sh.Env = env
	if err := sh.Run(); err != nil {
		t.Fatal(err)
	}
	var orphan int
	for i := 0; i < 100 && orphan == 0; i++ {
		if b, err := os.ReadFile(pidFile); err == nil {
			orphan, _ = strconv.Atoi(string(trimNL(b)))
		}
		time.Sleep(20 * time.Millisecond)
	}
	if orphan == 0 {
		t.Fatal("orphan did not start")
	}
	defer syscall.Kill(orphan, syscall.SIGKILL)
	owned := exec.Command(exe)
	owned.Env = env
	if err := owned.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { owned.Process.Kill(); owned.Wait() }()
	time.Sleep(300 * time.Millisecond)
	if out, _ := exec.Command("ps", "-o", "ppid=", "-p", strconv.Itoa(orphan)).Output(); strings.TrimSpace(string(out)) != "1" {
		t.Skipf("orphan was not reparented to init (ppid %q)", out)
	}
	if n := SweepStaleHelpers(exe + ".other"); n != 0 {
		t.Fatalf("a different path killed %d", n)
	}
	if n := SweepStaleHelpers(exe); n < 1 {
		t.Fatalf("sweep killed %d, want the orphan", n)
	}
	if !waitGone(orphan) {
		t.Fatal("orphan survived the sweep")
	}
	if !alive(owned.Process.Pid) {
		t.Fatal("helper with a living parent was killed")
	}
}

func TestSweepStaleParsesPaths(t *testing.T) {
	// Nothing matches: no process has these ids' parent as init and this path.
	out := []byte("  999999     1 /Applications/Other App/passage-iroh\n  999998 5 /x/passage-iroh\n bad line\n")
	if n := sweepStale(out, "/x/passage-iroh"); n != 0 {
		t.Fatalf("killed %d", n)
	}
}
