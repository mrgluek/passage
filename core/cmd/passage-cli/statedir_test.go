package main

import (
	"bufio"
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/mrgluek/passage/core/tunnel"
)

// TestMain lets the tests run main() in a child process.
func TestMain(m *testing.M) {
	if os.Getenv("PASSAGE_CLI_TEST_MAIN") == "1" {
		os.Args = append([]string{"passage-cli"}, strings.Split(os.Getenv("PASSAGE_CLI_TEST_ARGS"), "\n")...)
		main()
		return
	}
	os.Exit(m.Run())
}

// blockedDir is a path under a regular file: it cannot be created, even by root.
func blockedDir(t *testing.T) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(file, "state")
}

type cliRun struct {
	cmd    *exec.Cmd
	stderr *bytes.Buffer
	lines  chan string
}

// startCLI runs the CLI with args and an environment where the default state
// directory is defaultDir ("" keeps a good one).
func startCLI(t *testing.T, defaultDir string, env []string, args ...string) *cliRun {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("child process tests use the Unix cache directory variables")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if defaultDir == "" {
		defaultDir = t.TempDir()
	}
	cmd := exec.Command(exe)
	cmd.Env = append(os.Environ(), "PASSAGE_CLI_TEST_MAIN=1",
		"PASSAGE_CLI_TEST_ARGS="+strings.Join(append([]string{"-listen", "127.0.0.1:0", "-status", "0", "-system-dns=false"}, args...), "\n"),
		"HOME="+defaultDir, "XDG_CACHE_HOME="+defaultDir, stateDirEnv+"=")
	cmd.Env = append(cmd.Env, env...)
	pipe, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	run := &cliRun{cmd: cmd, stderr: &bytes.Buffer{}, lines: make(chan string, 100)}
	go func() {
		sc := bufio.NewScanner(pipe)
		for sc.Scan() {
			run.lines <- sc.Text()
		}
		close(run.lines)
	}()
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	return run
}

// finish waits for the child to exit by itself and returns its exit code and stderr.
func (r *cliRun) finish(t *testing.T) (int, string) {
	t.Helper()
	timeout := time.After(30 * time.Second)
	for done := false; !done; {
		select {
		case line, ok := <-r.lines:
			if !ok {
				done = true
				break
			}
			r.stderr.WriteString(line + "\n")
		case <-timeout:
			t.Fatal("the CLI did not exit:\n" + r.stderr.String())
		}
	}
	err := r.cmd.Wait()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode(), r.stderr.String()
	}
	if err != nil {
		t.Fatal(err)
	}
	return 0, r.stderr.String()
}

// running waits for the "SOCKS5 on" line, stops the child and returns its stderr.
func (r *cliRun) running(t *testing.T) string {
	t.Helper()
	timeout := time.After(30 * time.Second)
	for {
		select {
		case line, ok := <-r.lines:
			if !ok {
				t.Fatalf("the CLI exited early:\n%s", r.stderr.String())
			}
			r.stderr.WriteString(line + "\n")
			if strings.Contains(line, "SOCKS5 on") {
				r.cmd.Process.Signal(syscall.SIGTERM)
				r.cmd.Wait()
				return r.stderr.String()
			}
		case <-timeout:
			t.Fatal("the CLI did not start:\n" + r.stderr.String())
		}
	}
}

func TestStateDirUnwritable(t *testing.T) {
	invite := cliInvite(t, 1)
	t.Run("default, no subscriptions: warns and runs", func(t *testing.T) {
		dir := blockedDir(t)
		out := startCLI(t, dir, nil).running(t)
		if strings.Count(out, "passage-cli: warning: cannot write to ") != 1 || !strings.Contains(out, "state is not saved (use -state-dir") {
			t.Fatal(out)
		}
	})
	t.Run("default, with a subscription: exit 1", func(t *testing.T) {
		code, out := startCLI(t, blockedDir(t), nil, "-link", invite).finish(t)
		if code != 1 || !strings.Contains(out, "passage-cli: write permission needed for ") || !strings.Contains(out, "to save the subscription state: ") || !strings.Contains(out, "use -state-dir to choose another directory, or fix its permissions") {
			t.Fatal(code, out)
		}
	})
	t.Run("flag: fatal, exit 2", func(t *testing.T) {
		dir := blockedDir(t)
		code, out := startCLI(t, "", nil, "-state-dir", dir).finish(t)
		if code != 2 || !strings.Contains(out, `passage-cli: cannot use state directory "`+dir+`": `) || !strings.Contains(out, "; use -state-dir (or PASSAGE_STATE_DIR) with a writable directory, or fix its permissions") || strings.Contains(out, "SOCKS5 on") {
			t.Fatal(code, out)
		}
		if strings.Count(out, dir) != 1 {
			t.Fatal("the directory is named more than once:", out)
		}
	})
	t.Run("env: fatal, exit 2", func(t *testing.T) {
		dir := blockedDir(t)
		code, out := startCLI(t, "", []string{stateDirEnv + "=" + dir}).finish(t)
		if code != 2 || !strings.Contains(out, "cannot use state directory") {
			t.Fatal(code, out)
		}
	})
	t.Run("flag beats env", func(t *testing.T) {
		good := t.TempDir()
		out := startCLI(t, "", []string{stateDirEnv + "=" + blockedDir(t)}, "-state-dir", good).running(t)
		if strings.Contains(out, "state directory") || strings.Contains(out, "warning") {
			t.Fatal(out)
		}
	})
	t.Run("env beats default", func(t *testing.T) {
		good := filepath.Join(t.TempDir(), "env")
		out := startCLI(t, blockedDir(t), []string{stateDirEnv + "=" + good}).running(t)
		if strings.Contains(out, "warning") {
			t.Fatal(out)
		}
		if _, err := os.Stat(good); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("read-only directory", func(t *testing.T) {
		if os.Geteuid() == 0 || runtime.GOOS == "windows" {
			t.Skip("permissions do not apply")
		}
		dir := filepath.Join(t.TempDir(), "ro")
		if err := os.Mkdir(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		code, out := startCLI(t, "", nil, "-state-dir", dir).finish(t)
		if code != 2 || !strings.Contains(out, "permission denied") {
			t.Fatal(code, out)
		}
	})
}

func TestStateDirCustomHoldsState(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "custom")
	startCLI(t, blockedDir(t), nil, "-state-dir", dir, "-link", cliInvite(t, 2)).running(t)
	if _, err := os.Stat(filepath.Join(dir, stateName)); err != nil {
		t.Fatal("subscription state is not in the custom directory:", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "subscriptions.json")); err == nil {
		t.Fatal("plain subscriptions.json written")
	}
}

func TestResolveStateDir(t *testing.T) {
	abs := t.TempDir()
	// A relative path needs a working directory on the same drive (Windows).
	t.Chdir(t.TempDir())
	rel := "state"
	wantRel := filepath.Join(mustWd(t), rel)
	tests := []struct {
		name, flag, env, want string
		custom                bool
	}{
		{"flag beats env", abs, "/elsewhere", abs, true},
		{"env", "", abs, abs, true},
		{"blank values are unset", " ", "", defaultStateDir(), false},
		{"relative becomes absolute", rel, "", wantRel, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, custom, err := resolveStateDir(tc.flag, tc.env)
			if err != nil || got != tc.want || custom != tc.custom {
				t.Fatal(got, custom, err)
			}
		})
	}
}

func mustWd(t *testing.T) string {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	return wd
}

func TestCheckStateDirAndMessages(t *testing.T) {
	good := filepath.Join(t.TempDir(), "a", "b")
	if err := checkStateDir(good); err != nil {
		t.Fatal(err)
	}
	if left, _ := filepath.Glob(filepath.Join(good, "*")); len(left) != 0 {
		t.Fatal("check left files:", left)
	}
	bad := blockedDir(t)
	err := checkStateDir(bad)
	if err == nil {
		t.Fatal("a path under a file must fail")
	}
	for name, msg := range map[string]string{"fatal": stateDirFatal(bad, err), "warning": stateDirWarning(bad, err), "needed": stateDirNeeded(bad, err)} {
		if strings.Count(msg, bad) != 1 || !strings.Contains(msg, reasonText(err)) {
			t.Errorf("%s: %s", name, msg)
		}
	}
}

type failingState struct{}

func (failingState) Read() ([]byte, error) { return nil, os.ErrNotExist }
func (failingState) Write([]byte) error {
	return &os.PathError{Op: "open", Path: "/state/x", Err: syscall.EACCES}
}

func TestSaveFailureReportedOnce(t *testing.T) {
	var out bytes.Buffer
	s := &stateSaver{file: failingState{}, dir: "/state", warn: &out}
	for range 3 {
		if err := s.save(tunnel.Config{}); err == nil {
			t.Fatal("the failure must still be returned")
		}
	}
	want := "passage-cli: subscription state not saved to \"/state\": permission denied\n"
	if out.String() != want {
		t.Fatalf("got %q", out.String())
	}
}

func TestLongPathWarning(t *testing.T) {
	tests := []struct {
		goos string
		n    int
		warn bool
	}{
		{"darwin", 70, false}, {"darwin", 100 - irohSocketExtra, false}, {"darwin", 104 - irohSocketExtra, true},
		{"linux", 104 - irohSocketExtra, false}, {"linux", 108 - irohSocketExtra, true},
		{"windows", 300, false},
	}
	for _, tc := range tests {
		got := longPathWarning("/"+strings.Repeat("a", tc.n-1), tc.goos)
		if (got != "") != tc.warn {
			t.Errorf("%s %d: %q", tc.goos, tc.n, got)
		}
	}
	if w := longPathWarning("/"+strings.Repeat("a", 120), "darwin"); !strings.Contains(w, "too long for iroh sockets") {
		t.Error(w)
	}
	if hasIrohRoute(tunnel.Config{}) {
		t.Error("no routes")
	}
}

func TestStateDirReadOnlyWithState(t *testing.T) {
	if os.Geteuid() == 0 || runtime.GOOS == "windows" {
		t.Skip("permissions do not apply")
	}
	home := t.TempDir()
	dir := defaultDirUnder(home)
	good := startCLI(t, home, nil, "-link", cliInvite(t, 3))
	good.running(t)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	code, out := startCLI(t, home, nil).finish(t)
	if code != 1 || !strings.Contains(out, "write permission needed for") {
		t.Fatal(code, out)
	}
}

// defaultDirUnder is the default state directory when HOME is home.
func defaultDirUnder(home string) string {
	if runtime.GOOS == "darwin" {
		return filepath.Join(home, "Library", "Caches", "passage")
	}
	return filepath.Join(home, "passage")
}

func TestNoCacheDirNotice(t *testing.T) {
	cacheErr := errors.New("neither $XDG_CACHE_HOME nor $HOME are defined")
	if got := noCacheDirNotice("/tmp/passage", false, cacheErr); !strings.Contains(got, "-state-dir") || !strings.Contains(got, "/tmp/passage") {
		t.Errorf("notice = %q", got)
	}
	if got := noCacheDirNotice("/tmp/passage", true, cacheErr); got != "" {
		t.Errorf("custom directory: %q", got)
	}
	if got := noCacheDirNotice("/home/u/.cache/passage", false, nil); got != "" {
		t.Errorf("cache directory found: %q", got)
	}
}

// A Windows path shows as typed, not with its backslashes doubled.
func TestMessagesKeepBackslashes(t *testing.T) {
	dir := `C:\Users\me\AppData\Local\passage`
	err := errors.New("denied")
	for _, msg := range []string{stateDirFatal(dir, err), stateDirWarning(dir, err), stateDirNeeded(dir, err), noCacheDirNotice(dir, false, err)} {
		if !strings.Contains(msg, `"`+dir+`"`) {
			t.Errorf("path changed: %s", msg)
		}
	}
}
