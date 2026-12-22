package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/mrgluek/passage/core/tunnel"
)

const (
	statusSchema     = 1
	statusFileName   = "status.json"
	statusTempPrefix = ".status-"
)

// statusDoc is what -status-json writes: the router's whole status plus
// who wrote it. New keys may be added; existing ones keep their meaning.
type statusDoc struct {
	Schema  int       `json:"schema"`
	Time    time.Time `json:"time"`
	PID     int       `json:"pid"`
	Version string    `json:"version"`
	Listen  string    `json:"listen"`
	// RoutesStaleDays is set while routes were not refreshed for too long.
	RoutesStaleDays int `json:"routes_stale_days,omitempty"`
	tunnel.Status
}

func statusDocument(s tunnel.Status, now time.Time, listen string, staleDays int) []byte {
	doc, _ := json.Marshal(statusDoc{Schema: statusSchema, Time: now, PID: os.Getpid(), Version: version, Listen: listen, RoutesStaleDays: staleDays, Status: s})
	return doc
}

// statusTarget is the -status-json value as a path: "auto" is status.json in
// the state directory, "-" stays "-" (stdout), empty is off.
func statusTarget(value, stateDir string) string {
	if value == "auto" {
		return filepath.Join(stateDir, statusFileName)
	}
	return value
}

// statusWriter replaces the status file each time, or appends a line to
// stdout for "-".
type statusWriter struct {
	path   string
	stdout io.Writer
	warn   io.Writer
	failed bool
}

// clean removes temp files an earlier run left behind (it stopped between
// creating one and renaming it).
func (w *statusWriter) clean() {
	if w.path == "" || w.path == "-" {
		return
	}
	dir := filepath.Dir(w.path)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), statusTempPrefix) {
			continue
		}
		if info, err := e.Info(); err == nil && time.Since(info.ModTime()) > time.Minute {
			os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

// write stores doc. A failure warns once until a write works again; it
// never stops the proxy.
func (w *statusWriter) write(doc []byte) {
	if w.path == "" {
		return
	}
	var err error
	if w.path == "-" {
		_, err = w.stdout.Write(append(append([]byte{}, doc...), '\n'))
	} else {
		err = replaceFile(w.path, doc)
	}
	switch {
	case err != nil && !w.failed:
		w.failed = true
		fmt.Fprintf(w.warn, "passage-cli: status not written to %s: %v\n", w.path, err)
	case err == nil:
		w.failed = false
	}
}

// replaceFile writes data to a temp file next to path and renames it over
// path, so a reader sees the old file or the new one, never half of one.
func replaceFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), statusTempPrefix+"*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err == nil {
		err = os.Chmod(tmp, 0o600)
	}
	if err == nil {
		err = renameRetry(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

// renameRetry tries again on Windows, where a reader holding the file open
// makes the rename fail for a moment.
func renameRetry(from, to string) error {
	err := os.Rename(from, to)
	for i := 0; err != nil && runtime.GOOS == "windows" && i < 3; i++ {
		time.Sleep(50 * time.Millisecond)
		err = os.Rename(from, to)
	}
	return err
}
