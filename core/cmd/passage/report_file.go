package main

import (
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mrgluek/passage/core/internal/reporttext"

	"github.com/mrgluek/passage/core/tunnel"
)

const (
	reportLogLines = 1000      // lines of passage.log in the report file
	reportLogBytes = 192 << 10 // and at most this many bytes of them
)

func reportFileName(t time.Time) string {
	return "Passage-report-" + t.Format("2006-01-02-1504") + ".txt"
}

// revealCommand opens the file manager with the file selected.
func revealCommand(goos, path string) (string, []string, bool) {
	switch goos {
	case "windows":
		return "explorer.exe", []string{"/select," + path}, true
	case "darwin":
		return "/usr/bin/open", []string{"-R", path}, true
	}
	return "", nil, false
}

// maskText hides what the copied report hides: secrets and the device's own addresses.
func maskText(s string, prefixes []netip.Prefix) string {
	match := func(ip netip.Addr) bool {
		return slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return p.Contains(ip) })
	}
	return reporttext.Addresses(reporttext.Secrets(reporttext.Redact(s)), match)
}

// fileTail is the end of a text file: whole lines, at most lines and size bytes.
func fileTail(path string, lines, size int) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	if len(b) > size {
		b = b[len(b)-size:]
		if i := strings.IndexByte(string(b), '\n'); i >= 0 {
			b = b[i+1:]
		}
	}
	all := strings.Split(strings.TrimRight(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n"), "\n")
	if len(all) > lines {
		all = all[len(all)-lines:]
	}
	return strings.Join(all, "\n")
}

// reportFileText is the copied report, then the log tail and the stall dump.
func (a *App) reportFileText(report string, prefixes []netip.Prefix) string {
	var b strings.Builder
	b.WriteString(report + "\n")
	if log := fileTail(a.path(logName), reportLogLines, reportLogBytes); log != "" {
		b.WriteString("\n=== " + logName + " (last lines) ===\n" + maskText(log, prefixes) + "\n")
	}
	if stall := fileTail(a.path(stallName), 1<<20, stallMax); stall != "" {
		b.WriteString("\n=== " + stallName + " ===\n" + maskText(stall, prefixes) + "\n")
	}
	return b.String()
}

// saveReport writes the report file into the Downloads folder and shows it
// there. revealed is false when the file manager could not be started.
func (a *App) saveReport() (path string, revealed bool, err error) {
	path, revealed, _, err = a.saveReportWith(nil)
	return path, revealed, err
}

// saveReportWith is saveReport with run, when set, as the network test.
func (a *App) saveReportWith(run *tunnel.ExtendedRun) (path string, revealed bool, extended []string, err error) {
	dir := a.downloads()
	if dir == "" {
		return "", false, nil, errors.New("no Downloads folder")
	}
	if fi, e := os.Stat(dir); e != nil || !fi.IsDir() {
		return "", false, nil, errors.New("no Downloads folder")
	}
	report, extended := a.reportWith(run)
	text := a.reportFileText(report, reportPrefixes())
	path, err = writeNewFile(filepath.Join(dir, reportFileName(time.Now())), []byte(text))
	if err != nil {
		return "", false, nil, fmt.Errorf("cannot save the report: %w", err)
	}
	name, args, ok := revealCommand(runtime.GOOS, path)
	if !ok {
		return path, false, extended, nil
	}
	return path, a.reveal(name, args...) == nil, extended, nil
}

// writeNewFile creates path exclusively, with -2, -3 and so on before the
// extension when the name is taken, so an earlier report is never replaced.
func writeNewFile(path string, data []byte) (string, error) {
	ext := filepath.Ext(path)
	base := strings.TrimSuffix(path, ext)
	for n := 1; ; n++ {
		p := path
		if n > 1 {
			p = base + "-" + strconv.Itoa(n) + ext
		}
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if errors.Is(err, fs.ErrExist) && n < 1000 {
			continue
		}
		if err != nil {
			return "", err
		}
		_, err = f.Write(data)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			os.Remove(p)
			return "", err
		}
		return p, nil
	}
}

func runReveal(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	prepareReveal(cmd, args)
	if runtime.GOOS == "windows" {
		return cmd.Start() // Explorer exits with 1 even when it shows the file
	}
	return cmd.Run()
}
