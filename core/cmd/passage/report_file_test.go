package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestReportFileName(t *testing.T) {
	got := reportFileName(time.Date(2027, 1, 5, 9, 7, 0, 0, time.UTC))
	if got != "Passage-report-2027-01-05-0907.txt" {
		t.Fatal(got)
	}
}

func TestRevealCommand(t *testing.T) {
	n, a, ok := revealCommand("windows", `C:\Users\u\Downloads\r.txt`)
	if !ok || n != "explorer.exe" || len(a) != 1 || a[0] != `/select,C:\Users\u\Downloads\r.txt` {
		t.Fatal(n, a, ok)
	}
	n, a, ok = revealCommand("darwin", "/Users/u/Downloads/r.txt")
	if !ok || n != "/usr/bin/open" || len(a) != 2 || a[0] != "-R" || a[1] != "/Users/u/Downloads/r.txt" {
		t.Fatal(n, a, ok)
	}
	if _, _, ok := revealCommand("linux", "x"); ok {
		t.Fatal("linux has no reveal")
	}
}

func TestSaveReportFile(t *testing.T) {
	dir, down := t.TempDir(), t.TempDir()
	a := newApp(dir, "test", "", "en", &fakePlatform{})
	a.downloads = func() string { return down }
	var ran []string
	a.reveal = func(name string, args ...string) error { ran = append(append(ran, name), args...); return nil }
	a.settings.Auth, a.settings.User, a.settings.Pass = true, "proxyuser", "proxypass9"
	a.log.add("route started key=ROUTEKEY123 link passage://invite-AbCdEf0123456789")
	if err := os.WriteFile(filepath.Join(dir, "passage.ini"), []byte("password=inivalue77\n"), 0600); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, stallName), []byte("goroutine 1 [running]:\nstall dump key=ROUTEKEY123\n"), 0600)
	path, revealed, err := a.saveReport()
	// Only Windows and macOS can reveal the file.
	canReveal := runtime.GOOS == "windows" || runtime.GOOS == "darwin"
	if err != nil || revealed != canReveal {
		t.Fatal(err, revealed)
	}
	if filepath.Dir(path) != down || !strings.HasPrefix(filepath.Base(path), "Passage-report-") {
		t.Fatal(path)
	}
	if canReveal && (len(ran) == 0 || !strings.HasSuffix(ran[len(ran)-1], path)) {
		t.Fatalf("reveal got %v", ran)
	}
	b, _ := os.ReadFile(path)
	text := string(b)
	for _, want := range []string{`"app"`, "passage.log (last lines)", "route started", "passage-stall.txt", "goroutine 1"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q", want)
		}
	}
	for _, bad := range []string{"proxypass9", "proxyuser", "ROUTEKEY123", "invite-AbCdEf0123456789", "inivalue77"} {
		if strings.Contains(text, bad) {
			t.Errorf("file contains %q", bad)
		}
	}
}

func TestSaveReportErrors(t *testing.T) {
	a := newApp(t.TempDir(), "test", "", "en", &fakePlatform{})
	a.downloads = func() string { return "" }
	if _, _, err := a.saveReport(); err == nil {
		t.Fatal("no error without a folder")
	}
	a.downloads = func() string { return filepath.Join(t.TempDir(), "missing") }
	if _, _, err := a.saveReport(); err == nil {
		t.Fatal("no error for a missing folder")
	}
}

func TestSaveReportTwiceKeepsBoth(t *testing.T) {
	down := t.TempDir()
	a := newApp(t.TempDir(), "test", "", "en", &fakePlatform{})
	a.downloads = func() string { return down }
	a.reveal = func(string, ...string) error { return nil }
	a.log.add("first")
	p1, _, err := a.saveReport()
	if err != nil {
		t.Fatal(err)
	}
	a.log.add("second")
	p2, _, err := a.saveReport()
	if err != nil || p1 == p2 {
		t.Fatalf("%q %q %v", p1, p2, err)
	}
	b1, _ := os.ReadFile(p1)
	if !strings.Contains(string(b1), "first") || strings.Contains(string(b1), "second") {
		t.Fatal("the first file was overwritten")
	}
}
