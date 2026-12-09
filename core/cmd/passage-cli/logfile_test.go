package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/mrgluek/passage/core/internal/reporttext"
)

func TestParseSize(t *testing.T) {
	for in, want := range map[string]int64{"5MB": 5 << 20, "512kb": 512 << 10, "1G": 1 << 30, "2MiB": 2 << 20, "100000": 100000, " 64 KB ": 64 << 10} {
		if got, err := parseSize(in); err != nil || got != want {
			t.Errorf("parseSize(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"", "MB", "0", "-5MB", "abc", "1.5MB", "99999999999GB"} {
		if _, err := parseSize(in); err == nil {
			t.Errorf("parseSize(%q) should fail", in)
		}
	}
}

func readLog(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestRotationKeepsFilesAndDropsOldest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "passage.log")
	r, err := openRotating(path, 100, 2, func(err error) { t.Error(err) })
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	// Each line is 40 bytes: two fit in 100 bytes, the third rotates.
	for i := 0; i < 9; i++ {
		line := strings.Repeat(string(rune('a'+i)), 39) + "\n"
		if _, err := r.Write([]byte(line)); err != nil {
			t.Fatal(err)
		}
	}
	// Lines a..i: files hold [i], [g h], [e f]; a-d are gone.
	want := map[string]string{
		path:        "iiii",
		path + ".1": "gggg",
		path + ".2": "eeee",
	}
	for name, prefix := range want {
		if got := readLog(t, name); !strings.HasPrefix(got, prefix) {
			t.Errorf("%s = %q, want it to start with %q", filepath.Base(name), got, prefix)
		}
	}
	if _, err := os.Stat(path + ".3"); !os.IsNotExist(err) {
		t.Errorf("passage.log.3 exists (err %v)", err)
	}
	for _, name := range []string{path, path + ".1", path + ".2"} {
		if fi, _ := os.Stat(name); fi.Size() > 100 {
			t.Errorf("%s is %d bytes, over the limit", filepath.Base(name), fi.Size())
		}
	}
}

func TestRotationKeepZeroTruncates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "passage.log")
	r, err := openRotating(path, 100, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for i := 0; i < 5; i++ {
		r.Write([]byte(strings.Repeat("x", 59) + "\n"))
	}
	if _, err := os.Stat(path + ".1"); !os.IsNotExist(err) {
		t.Error("a rotated file was kept with keep 0")
	}
	if got := readLog(t, path); len(got) > 100 {
		t.Errorf("file is %d bytes", len(got))
	}
}

func TestRotationContinuesAfterRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "passage.log")
	r, _ := openRotating(path, 100, 1, nil)
	r.Write([]byte(strings.Repeat("a", 79) + "\n"))
	r.Close()
	r, err := openRotating(path, 100, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	r.Write([]byte(strings.Repeat("b", 79) + "\n")) // the old size counts: rotates
	if got := readLog(t, path+".1"); !strings.HasPrefix(got, "aaa") {
		t.Errorf(".1 = %q", got)
	}
}

func TestLogFileMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no Unix modes")
	}
	dir := filepath.Join(t.TempDir(), "sub", "logs")
	path := filepath.Join(dir, "passage.log")
	r, err := openRotating(path, 100, 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		r.Write([]byte(strings.Repeat("x", 59) + "\n"))
	}
	r.Close()
	for _, name := range []string{path, path + ".1", path + ".2"} {
		if fi, err := os.Stat(name); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", filepath.Base(name), fi, err)
		}
	}
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
		t.Errorf("directory mode %v", fi.Mode().Perm())
	}
	// A file made earlier with looser rights is tightened.
	loose := filepath.Join(t.TempDir(), "old.log")
	os.WriteFile(loose, []byte("old\n"), 0o644)
	r, err = openRotating(loose, 100, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Close()
	if fi, _ := os.Stat(loose); fi.Mode().Perm() != 0o600 {
		t.Errorf("old file mode %v", fi.Mode().Perm())
	}
}

func TestFileLogRedacts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "passage.log")
	r, err := openRotating(path, 1<<20, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	l := &cliLog{term: &strings.Builder{}, file: r, version: "9.9.9", pid: 42}
	msg := "dial 203.0.113.77:443 failed via passage://tunnel?v=1&zone=z.example.org&key=SECRETKEYVALUE0123456789 (read udp [2001:db8::8]:40112->198.51.100.9:53: timeout)"
	l.File(time.Date(2026, 12, 7, 1, 2, 3, 0, time.UTC), msg)
	got := readLog(t, path)
	for _, leak := range []string{"203.0.113.77", "198.51.100.9", "SECRETKEYVALUE", "2001:db8::8"} {
		if strings.Contains(got, leak) {
			t.Errorf("file holds %q:\n%s", leak, got)
		}
	}
	if !strings.Contains(got, reporttext.Redact(msg)) {
		t.Errorf("file does not hold the Redact form:\n%s", got)
	}
	if !strings.HasPrefix(got, "2026-12-07T01:02:03.000Z [42] 9.9.9 ") || strings.Count(got, "\n") != 1 {
		t.Errorf("line format: %q", got)
	}
	// Warnings that reach the file through Write are redacted as well.
	l.Write([]byte("passage-cli: warning: peer 203.0.113.78 gone\n"))
	if strings.Contains(readLog(t, path), "203.0.113.78") {
		t.Error("Write line not redacted")
	}
}

func TestFileLineOneLineAndShort(t *testing.T) {
	line := fileLine(time.Now(), 1, "v", "a\nb\r\nc "+strings.Repeat("é", 3000))
	if strings.Count(line, "\n") != 1 || len([]rune(line)) > logMsgMax+60 {
		t.Errorf("%d runes, %d newlines", len([]rune(line)), strings.Count(line, "\n"))
	}
}

func TestInfoAndAlwaysWithQuiet(t *testing.T) {
	var term, file strings.Builder
	l := &cliLog{term: &term, file: &file, quiet: true, version: "v", pid: 1}
	l.Info("banner")
	l.Always("warning")
	if strings.Contains(term.String(), "banner") || !strings.Contains(term.String(), "warning") {
		t.Errorf("terminal: %q", term.String())
	}
	if !strings.Contains(file.String(), "banner") || !strings.Contains(file.String(), "warning") {
		t.Errorf("file: %q", file.String())
	}
}

func TestIsErrorEvent(t *testing.T) {
	for _, msg := range []string{"forward 1: listen failed: address in use", "browser listener: same address as the proxy", "helper: not found (expected 1.2)", "smart route: x stopped working, none found"} {
		if !isErrorEvent(msg) {
			t.Errorf("%q should show with -quiet", msg)
		}
	}
	for _, msg := range []string{"started: mode=auto", "browser listener started: 3 sites", "helper: 1.2", "x route a -> b (why)"} {
		if isErrorEvent(msg) {
			t.Errorf("%q should be hidden with -quiet", msg)
		}
	}
}

// A write error or a failed rotation must not stop the client; it is
// reported once and the next good write clears it.
func TestWriteFailureReportedOnce(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("directory removal while the file is open differs on Windows")
	}
	dir := filepath.Join(t.TempDir(), "logs")
	path := filepath.Join(dir, "passage.log")
	var errs []error
	r, err := openRotating(path, 100, 2, func(err error) { errs = append(errs, err) })
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	now := time.Now()
	r.now = func() time.Time { return now }
	r.Write([]byte(strings.Repeat("a", 59) + "\n"))
	// Rotation fails: the directory is not writable, so renames fail.
	if os.Getuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	os.Chmod(dir, 0o500)
	defer os.Chmod(dir, 0o700)
	for i := 0; i < 5; i++ {
		if n, err := r.Write([]byte(strings.Repeat("b", 59) + "\n")); err != nil || n != 60 {
			t.Fatalf("Write returned %d, %v", n, err)
		}
	}
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "rotated") {
		t.Fatalf("errors: %v", errs)
	}
	// The file kept growing instead of losing lines.
	if got := readLog(t, path); strings.Count(got, "b") != 5*59 {
		t.Errorf("lines lost: %d b's", strings.Count(got, "b"))
	}
	// Directory gone: writes are dropped, reported once more at most.
	os.Chmod(dir, 0o700)
	os.RemoveAll(dir)
	now = now.Add(2 * time.Minute)
	for i := 0; i < 5; i++ {
		r.Write([]byte("lost\n"))
	}
	if len(errs) > 2 {
		t.Errorf("reported %d times: %v", len(errs), errs)
	}
	// It comes back when the directory does.
	os.MkdirAll(dir, 0o700)
	now = now.Add(2 * time.Minute)
	r.Write([]byte("back\n"))
	if got := readLog(t, path); !strings.Contains(got, "back") {
		t.Errorf("file after recovery: %q", got)
	}
}

func TestLogFileFatalMessage(t *testing.T) {
	_, err := openRotating(filepath.Join(blockedDir(t), "passage.log"), 1<<20, 1, nil)
	if err == nil {
		t.Fatal("expected an error")
	}
	msg := logFileFatal("/x/passage.log", err)
	if !strings.Contains(msg, `cannot write log file "/x/passage.log"`) || !strings.Contains(msg, "use -log-file") || strings.Contains(msg, "mkdir") {
		t.Error(msg)
	}
}

func TestLogFileUnwritableExits(t *testing.T) {
	bad := filepath.Join(blockedDir(t), "passage.log")
	code, stderr := startCLI(t, "", nil, "-log-file", bad).finish(t)
	if code != 2 || !strings.Contains(stderr, "cannot write log file") || !strings.Contains(stderr, bad) {
		t.Errorf("exit %d:\n%s", code, stderr)
	}
}

func TestQuietAndVerboseTogether(t *testing.T) {
	code, stderr := startCLI(t, "", nil, "-quiet", "-verbose").finish(t)
	if code != 2 || !strings.Contains(stderr, "-quiet and -verbose cannot be used together") {
		t.Errorf("exit %d:\n%s", code, stderr)
	}
}

func TestLogSizeFlagsRejected(t *testing.T) {
	for _, args := range [][]string{{"-log-max-size", "x"}, {"-log-max-size", "1KB"}, {"-log-keep", "-1"}} {
		if code, stderr := startCLI(t, "", nil, args...).finish(t); code != 2 || !strings.Contains(stderr, "passage-cli: -log-") {
			t.Errorf("%v: exit %d:\n%s", args, code, stderr)
		}
	}
}

// waitFor polls the log file until it holds substr.
func waitFor(t *testing.T, path, substr string) string {
	t.Helper()
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if b, err := os.ReadFile(path); err == nil && strings.Contains(string(b), substr) {
			return string(b)
		}
	}
	t.Fatalf("%s never held %q", path, substr)
	return ""
}

func stopCLI(t *testing.T, r *cliRun) string {
	t.Helper()
	r.cmd.Process.Signal(syscall.SIGTERM)
	_, stderr := r.finish(t)
	return stderr
}

func TestQuietHidesBannerKeepsFileDetail(t *testing.T) {
	state := t.TempDir()
	r := startCLI(t, "", nil, "-state-dir", state, "-log-file", "auto", "-quiet")
	logPath := filepath.Join(state, "passage.log")
	got := waitFor(t, logPath, " status ") // written just after the banner
	if !strings.Contains(got, "SOCKS5 on") {
		t.Errorf("file has no banner:\n%s", got)
	}
	if !strings.Contains(got, " status ") {
		t.Errorf("file has no status line:\n%s", got)
	}
	if stderr := stopCLI(t, r); strings.Contains(stderr, "SOCKS5 on") {
		t.Errorf("-quiet printed the banner:\n%s", stderr)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(logPath); fi.Mode().Perm() != 0o600 {
			t.Errorf("log mode %v", fi.Mode().Perm())
		}
	}
}

func TestVerboseAddsJSONStatusToFile(t *testing.T) {
	state := t.TempDir()
	r := startCLI(t, "", nil, "-state-dir", state, "-log-file", "auto", "-verbose")
	got := waitFor(t, filepath.Join(state, "passage.log"), "status {")
	if !strings.Contains(got, "session=") {
		t.Errorf("no JSON status line:\n%s", got)
	}
	if stderr := stopCLI(t, r); !strings.Contains(stderr, "SOCKS5 on") {
		t.Errorf("-verbose lost the banner:\n%s", stderr)
	}
}

func TestNoLogFileWithoutFlag(t *testing.T) {
	state := t.TempDir()
	startCLI(t, "", nil, "-state-dir", state).running(t)
	if _, err := os.Stat(filepath.Join(state, "passage.log")); !os.IsNotExist(err) {
		t.Errorf("log file created without -log-file (err %v)", err)
	}
}

// A rotation that keeps failing is reported once, not once a minute.
func TestRotationFailureReportedOnceAcrossRetries(t *testing.T) {
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		t.Skip("needs directory permissions")
	}
	dir := filepath.Join(t.TempDir(), "logs")
	path := filepath.Join(dir, "passage.log")
	var errs []error
	r, err := openRotating(path, 100, 2, func(err error) { errs = append(errs, err) })
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	now := time.Now()
	r.now = func() time.Time { return now }
	r.Write([]byte(strings.Repeat("a", 59) + "\n"))
	os.Chmod(dir, 0o500)
	defer os.Chmod(dir, 0o700)
	for i := 0; i < 5; i++ {
		r.Write([]byte(strings.Repeat("b", 59) + "\n"))
		now = now.Add(2 * logRetryAfter)
	}
	if len(errs) != 1 {
		t.Fatalf("want one report, got %d: %v", len(errs), errs)
	}
}
