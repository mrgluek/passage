//go:build !windows

package main

import (
	"archive/tar"
	"compress/gzip"
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// elfProgram is the header of an ELF executable and nothing else.
func elfProgram(machine uint16) string {
	b := make([]byte, 64)
	copy(b, "\x7fELF\x02\x01\x01")
	le := binary.LittleEndian
	le.PutUint16(b[16:], 2) // ET_EXEC
	le.PutUint16(b[18:], machine)
	le.PutUint32(b[20:], 1)  // version
	le.PutUint16(b[52:], 64) // header size
	return string(b)
}

type tarEntry struct {
	name, body string
	kind       byte
}

func writeArchive(t *testing.T, entries []tarEntry) string {
	t.Helper()
	var buf strings.Builder
	z := gzip.NewWriter(&buf)
	w := tar.NewWriter(z)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Typeflag: e.kind, Mode: 0o777, Size: int64(len(e.body))}
		if e.kind == 0 {
			h.Typeflag = tar.TypeReg
		}
		if h.Typeflag != tar.TypeReg {
			h.Size = 0
			h.Linkname = e.body
		}
		if err := w.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Size > 0 {
			w.Write([]byte(e.body))
		}
	}
	w.Close()
	z.Close()
	path := filepath.Join(t.TempDir(), "a.tar.gz")
	if err := os.WriteFile(path, []byte(buf.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const testTop = "passage-1.2.3-linux-amd64/"

func goodEntries() []tarEntry {
	return []tarEntry{
		{name: testTop, kind: tar.TypeDir},
		{name: testTop + "passage", body: elfProgram(62) + "new"},
		{name: testTop + "passage-iroh", body: elfProgram(62) + "new helper"},
		{name: testTop + "LICENSE", body: "new license"},
	}
}

func TestExtractLinuxUpdate(t *testing.T) {
	stage := t.TempDir()
	if err := extractLinuxUpdate(writeArchive(t, goodEntries()), "1.2.3", "amd64", stage); err != nil {
		t.Fatal(err)
	}
	for name, mode := range map[string]os.FileMode{"passage": 0o755, "passage-iroh": 0o755, "LICENSE": 0o644} {
		fi, err := os.Stat(filepath.Join(stage, name))
		if err != nil || fi.Mode().Perm() != mode {
			t.Fatal(name, fi, err)
		}
	}
	replace := func(i int, e tarEntry) []tarEntry {
		out := goodEntries()
		out[i] = e
		return out
	}
	add := func(e tarEntry) []tarEntry { return append(goodEntries(), e) }
	for name, entries := range map[string][]tarEntry{
		"traversal":       add(tarEntry{name: testTop + "../x", body: "x"}),
		"absolute":        add(tarEntry{name: "/etc/passage", body: "x"}),
		"unknown file":    add(tarEntry{name: testTop + "run.sh", body: "x"}),
		"subfolder":       add(tarEntry{name: testTop + "a/passage", body: "x"}),
		"other folder":    replace(1, tarEntry{name: "passage-9.9.9-linux-amd64/passage", body: elfProgram(62)}),
		"duplicate":       add(tarEntry{name: testTop + "passage", body: elfProgram(62)}),
		"symlink":         replace(1, tarEntry{name: testTop + "passage", body: "/bin/sh", kind: tar.TypeSymlink}),
		"hard link":       replace(1, tarEntry{name: testTop + "passage", body: "/bin/sh", kind: tar.TypeLink}),
		"no program":      replace(1, tarEntry{name: testTop + "LICENSE.md", body: "x"}),
		"no helper":       goodEntries()[:2],
		"wrong processor": replace(1, tarEntry{name: testTop + "passage", body: elfProgram(183)}),
		"not a program":   replace(2, tarEntry{name: testTop + "passage-iroh", body: "#!/bin/sh\n"}),
	} {
		if err := extractLinuxUpdate(writeArchive(t, entries), "1.2.3", "amd64", t.TempDir()); err == nil {
			t.Error("accepted:", name)
		}
	}
	for _, bad := range [][2]string{{"1.2.4", "amd64"}, {"1.2.3", "arm64"}} {
		if err := extractLinuxUpdate(writeArchive(t, goodEntries()), bad[0], bad[1], t.TempDir()); err == nil {
			t.Error("accepted for", bad)
		}
	}
	plain := filepath.Join(t.TempDir(), "plain")
	os.WriteFile(plain, []byte("not gzip"), 0o600)
	if err := extractLinuxUpdate(plain, "1.2.3", "amd64", t.TempDir()); err == nil {
		t.Error("accepted a file that is not an archive")
	}
}

func folder(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// listing is the folder's files as name=content.
func listing(t *testing.T, dir string) string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		b, _ := os.ReadFile(filepath.Join(dir, e.Name()))
		out = append(out, e.Name()+"="+string(b))
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

func TestReplaceFiles(t *testing.T) {
	old := map[string]string{"passage": "1", "passage-iroh": "1h", "passage.ini": "keep"}
	next := map[string]string{"passage": "2", "passage-iroh": "2h", "LICENSE": "2l"}

	dir := folder(t, old)
	restore, commit, err := replaceFiles(dir, folder(t, next))
	if err != nil {
		t.Fatal(err)
	}
	// LICENSE was not there, so it is not added; the old programs wait.
	if got := listing(t, dir); got != "passage-iroh.old=1h passage-iroh=2h passage.ini=keep passage.old=1 passage=2" {
		t.Fatal(got)
	}
	if err := restore(); err != nil {
		t.Fatal(err)
	}
	if got := listing(t, dir); got != "passage-iroh=1h passage.ini=keep passage=1" {
		t.Fatal("restored:", got)
	}
	_ = commit

	// A leftover of an interrupted update is replaced.
	dir = folder(t, map[string]string{"passage": "1", "passage-iroh": "1h", "LICENSE": "1l", "passage.old": "0"})
	_, commit, err = replaceFiles(dir, folder(t, next))
	if err != nil {
		t.Fatal(err)
	}
	if err := commit(); err != nil {
		t.Fatal(err)
	}
	if got := listing(t, dir); got != "LICENSE=2l passage-iroh=2h passage=2" {
		t.Fatal("committed:", got)
	}
}

// A replacement that fails in the middle leaves the old files.
func TestReplaceFilesRollsBack(t *testing.T) {
	dir := folder(t, map[string]string{"passage": "1", "passage-iroh": "1h"})
	// The program's backup cannot be made: a folder with content is in its way.
	os.MkdirAll(filepath.Join(dir, "passage.old", "x"), 0o755)
	if _, _, err := replaceFiles(dir, folder(t, map[string]string{"passage": "2", "passage-iroh": "2h"})); err == nil {
		t.Fatal("replaced")
	}
	for name, want := range map[string]string{"passage": "1", "passage-iroh": "1h"} {
		if b, _ := os.ReadFile(filepath.Join(dir, name)); string(b) != want {
			t.Fatal(name, "is", string(b))
		}
	}
}
