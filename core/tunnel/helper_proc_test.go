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
	// Most subscription tests serve one file; tests of the compressed file switch this off.
	subscriptionTestNoZ = true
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
	done, err := startHelper(context.Background(), "/bin/sh", []string{"-c", "sleep 60 & echo $! > " + pidFile + "; wait"}, nil, t.TempDir(), nil)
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

// orphanOf starts the test binary as a helper with args, orphaned to init.
func orphanOf(t *testing.T, exe string, args ...string) int {
	t.Helper()
	pidFile := t.TempDir() + "/orphan.pid"
	sh := exec.Command("/bin/sh", append([]string{"-c", `p="$0"; f="$1"; shift; "$p" "$@" & echo $! > "$f"`, exe, pidFile}, args...)...)
	sh.Env = append(os.Environ(), "PASSAGE_TEST_SLEEP=1")
	if err := sh.Run(); err != nil {
		t.Fatal(err)
	}
	var pid int
	for i := 0; i < 100 && pid == 0; i++ {
		if b, err := os.ReadFile(pidFile); err == nil {
			pid, _ = strconv.Atoi(string(trimNL(b)))
		}
		time.Sleep(20 * time.Millisecond)
	}
	if pid == 0 {
		t.Fatal("orphan did not start")
	}
	t.Cleanup(func() { syscall.Kill(pid, syscall.SIGKILL) })
	return pid
}

// The sweep kills an orphan of this exact path that carries a socket Passage
// made, and leaves a helper with a living parent and an orphan of the same
// executable that someone else started (a LaunchAgent, for instance).
func TestSweepStaleHelpersKillsOnlyOurOrphans(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	priv := t.TempDir()
	sock := priv + "/iroh-123/proxy.sock"
	ours := orphanOf(t, exe, "connect-unix", "--socket-path", sock, "--relay", "r")
	foreign := orphanOf(t, exe, "connect-unix", "--socket-path", "/tmp/other/proxy.sock", "--relay", "r")
	bare := orphanOf(t, exe)
	owned := exec.Command(exe, "connect-unix", "--socket-path", priv+"/iroh-9/proxy.sock", "--relay", "r")
	owned.Env = append(os.Environ(), "PASSAGE_TEST_SLEEP=1")
	if err := owned.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { owned.Process.Kill(); owned.Wait() }()
	time.Sleep(300 * time.Millisecond)
	if out, _ := exec.Command("ps", "-o", "ppid=", "-p", strconv.Itoa(ours)).Output(); strings.TrimSpace(string(out)) != "1" {
		t.Skipf("orphan was not reparented to init (ppid %q)", out)
	}
	if n := SweepStaleHelpers(exe+".other", priv); n != 0 {
		t.Fatalf("a different path killed %d", n)
	}
	if n := SweepStaleHelpers(exe, priv); n != 1 {
		t.Fatalf("sweep killed %d, want only our orphan", n)
	}
	if !waitGone(ours) {
		t.Fatal("our orphan survived the sweep")
	}
	if !alive(foreign) || !alive(bare) {
		t.Fatal("a helper Passage did not start was killed")
	}
	if !alive(owned.Process.Pid) {
		t.Fatal("helper with a living parent was killed")
	}
}

func TestSweepStaleParsesPaths(t *testing.T) {
	out := []byte("  999999     1 /Applications/Other App/passage-iroh connect-unix --socket-path /x y/iroh-1/proxy.sock --relay r\n" +
		"  999998 5 /x/passage-iroh connect-unix --socket-path /d/iroh-1/proxy.sock --relay r\n" +
		"  999997 1 /x/passage-iroh connect-unix --socket-path /d/iroh-1/sub/proxy.sock --relay r\n bad line\n")
	if n := sweepStale(out, "/x/passage-iroh", "/d"); n != 0 {
		t.Fatalf("killed %d", n)
	}
	if !ownedHelperArgs("connect-unix --socket-path /Users/a b/iroh/iroh-7/proxy.sock --relay r x", "/Users/a b/iroh") {
		t.Fatal("path with a space not recognised")
	}
}
