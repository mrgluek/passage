package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mrgluek/passage/core/internal/reporttext"
)

const (
	logFileName    = "passage.log"
	defaultLogMax  = "5MB" // per file
	defaultLogKeep = 3     // rotated files kept besides the current one
	minLogMax      = 64 << 10
	logMsgMax      = 1024
	logEvery       = 5 * time.Second // how often new events go to the file
	logRetryAfter  = time.Minute     // between attempts after a failed reopen or rotation
)

// parseSize reads 5MB, 512KB, 1GB (or K, M, G, KiB...; 1024 based) or plain bytes.
func parseSize(s string) (int64, error) {
	t := strings.ToUpper(strings.TrimSpace(s))
	mult := int64(1)
	for _, u := range []struct {
		suffix string
		mult   int64
	}{{"KIB", 1 << 10}, {"MIB", 1 << 20}, {"GIB", 1 << 30}, {"KB", 1 << 10}, {"MB", 1 << 20}, {"GB", 1 << 30}, {"K", 1 << 10}, {"M", 1 << 20}, {"G", 1 << 30}, {"B", 1}} {
		if rest, ok := strings.CutSuffix(t, u.suffix); ok {
			t, mult = strings.TrimSpace(rest), u.mult
			break
		}
	}
	n, err := strconv.ParseInt(t, 10, 64)
	if err != nil || n <= 0 || n > (1<<62)/mult {
		return 0, fmt.Errorf("not a size: %q (examples: 5MB, 512KB)", s)
	}
	return n * mult, nil
}

// rotatingFile appends to path through one open handle. When the next write
// would pass max bytes it closes the file, renames path to path.1 (path.1 to
// path.2, and so on, the oldest of keep files dropped) and starts a new file.
// A failed write, reopen or rotation never returns an error to the caller:
// the line is dropped (or the file keeps growing), onError hears about it once
// until a write works again.
type rotatingFile struct {
	path    string
	max     int64
	keep    int
	onError func(error)
	now     func() time.Time

	mu      sync.Mutex
	f       *os.File
	size    int64
	retryAt time.Time // no reopen or rotation attempt before this
	failed  bool
	// rotateFailed: the last rotation failed, so a good write does not
	// clear failed (the next retry would report it again).
	rotateFailed bool
}

func openRotating(path string, max int64, keep int, onError func(error)) (*rotatingFile, error) {
	r := &rotatingFile{path: path, max: max, keep: keep, onError: onError, now: time.Now}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if err := r.open(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *rotatingFile) open() error {
	f, err := os.OpenFile(r.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	f.Chmod(0o600) // a file made earlier with looser rights
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	r.f, r.size = f, fi.Size()
	return nil
}

func (r *rotatingFile) fail(err error) {
	r.retryAt = r.now().Add(logRetryAfter)
	if !r.failed {
		r.failed = true
		if r.onError != nil {
			r.onError(err)
		}
	}
}

// rotate shifts the kept files up by one. The file is closed first: Windows
// cannot rename an open file. On a failure it reopens what is there and goes
// on appending.
func (r *rotatingFile) rotate() {
	r.f.Close()
	r.f = nil
	var err error
	if r.keep <= 0 {
		err = os.Remove(r.path)
	} else {
		os.Remove(r.path + "." + strconv.Itoa(r.keep))
		for i := r.keep - 1; i >= 1 && err == nil; i-- {
			if e := renameRetry(r.path+"."+strconv.Itoa(i), r.path+"."+strconv.Itoa(i+1)); e != nil && !os.IsNotExist(e) {
				err = e
			}
		}
		if err == nil {
			err = renameRetry(r.path, r.path+".1")
		}
	}
	r.rotateFailed = err != nil
	if err != nil {
		r.fail(fmt.Errorf("log not rotated: %s", reasonText(err)))
	}
	if e := r.open(); e != nil {
		r.fail(e)
	}
}

func (r *rotatingFile) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f == nil {
		if r.now().Before(r.retryAt) {
			return len(p), nil
		}
		if err := r.open(); err != nil {
			r.fail(err)
			return len(p), nil
		}
	}
	if r.size > 0 && r.size+int64(len(p)) > r.max && !r.now().Before(r.retryAt) {
		r.rotate()
		if r.f == nil {
			return len(p), nil
		}
	}
	n, err := r.f.Write(p)
	r.size += int64(n)
	if err != nil {
		r.f.Close()
		r.f = nil
		r.fail(err)
		return len(p), nil
	}
	if !r.rotateFailed {
		r.failed = false
	}
	return n, nil
}

func (r *rotatingFile) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f == nil {
		return nil
	}
	err := r.f.Close()
	r.f = nil
	return err
}

// cliLog sends the program's own lines to the terminal and, when -log-file is
// on, to the file. The file always gets the normal detail, whatever -quiet
// says, and every line passes through reporttext.Redact, the filter the app
// uses for the logs users send in.
type cliLog struct {
	term    io.Writer
	quiet   bool
	file    io.Writer // nil: no log file
	version string
	pid     int
}

// Info is a line for the terminal that -quiet hides.
func (l *cliLog) Info(msg string) {
	if !l.quiet {
		fmt.Fprintln(l.term, msg)
	}
	l.File(time.Now(), msg)
}

// Always is a line the user must see even with -quiet: errors, warnings,
// what is needed to act.
func (l *cliLog) Always(msg string) {
	fmt.Fprintln(l.term, msg)
	l.File(time.Now(), msg)
}

// Write takes the lines of components that warn to an io.Writer.
func (l *cliLog) Write(p []byte) (int, error) {
	l.term.Write(p)
	for _, line := range strings.Split(strings.TrimRight(string(p), "\r\n"), "\n") {
		l.File(time.Now(), line)
	}
	return len(p), nil
}

// File writes one line to the log file only.
func (l *cliLog) File(at time.Time, msg string) {
	if l.file == nil {
		return
	}
	io.WriteString(l.file, fileLine(at, l.pid, l.version, msg))
}

// fileLine is "<UTC time> [pid] <version> <message>\n", redacted, on one line.
func fileLine(at time.Time, pid int, version, msg string) string {
	msg = reporttext.Redact(msg)
	if r := []rune(msg); len(r) > logMsgMax {
		msg = string(r[:logMsgMax])
	}
	msg = strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ").Replace(msg)
	return fmt.Sprintf("%s [%d] %s %s\n", at.UTC().Format("2006-01-02T15:04:05.000Z"), pid, version, msg)
}

// isErrorEvent picks the router events that report something the user may
// have to act on; -quiet shows only these.
func isErrorEvent(msg string) bool {
	for _, s := range []string{"listen failed", "browser listener:", "helper: not found", "helper: no version answer", "differs from this build", "stopped working"} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return false
}

func logFileFatal(path string, err error) string {
	return fmt.Sprintf("passage-cli: cannot write log file \"%s\": %s; use -log-file with a writable path (or auto for the state directory), or fix its permissions", path, reasonText(err))
}

// logTarget is the -log-file value as a path: "auto" is passage.log in the
// state directory, empty is off.
func logTarget(value, stateDir string) string {
	if value == "auto" {
		return filepath.Join(stateDir, logFileName)
	}
	return value
}
