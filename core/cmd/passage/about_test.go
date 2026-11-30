package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/mrgluek/passage/core/internal/about"
	"github.com/mrgluek/passage/core/tunnel"
)

func fakeHelperFile(t *testing.T, line string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell script helper")
	}
	path := filepath.Join(t.TempDir(), "passage-iroh")
	if err := os.WriteFile(path, []byte("#!/bin/sh\necho \"dumbpipe "+line+"\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func aboutOf(t *testing.T, a *App) (rows []about.Row) {
	t.Helper()
	got, err := a.call("settings", nil)
	if err != nil {
		t.Fatal(err)
	}
	return got.(map[string]any)["about"].([]about.Row)
}

func TestAboutWithMissingHelper(t *testing.T) {
	a := newApp(t.TempDir(), "1.2.3", filepath.Join(t.TempDir(), "absent"), "en", &fakePlatform{})
	rows := aboutOf(t, a)
	if len(rows) != 6 || !strings.Contains(rows[3].Text(), "dumbpipe-over-chatmail not found") || !strings.Contains(rows[4].Text(), "was not found") {
		t.Fatalf("rows: %+v", rows)
	}
	var r struct{ App map[string]any }
	if err := json.Unmarshal([]byte(a.report()), &r); err != nil {
		t.Fatal(err)
	}
	if r.App["helper"] != "not found" || r.App["helper_warning"] == "" || r.App["soar"] == "" || r.App["version"] != "1.2.3" {
		t.Fatalf("report header: %v", r.App)
	}
}

func TestAboutWithStaleHelper(t *testing.T) {
	a := newApp(t.TempDir(), "1.2.3", fakeHelperFile(t, "0.40.0 (1234567), iroh 0.35.0, patches 1"), "ru", &fakePlatform{})
	rows := aboutOf(t, a)
	if !strings.HasPrefix(rows[3].Text(), "Используются: soar ") || !strings.Contains(rows[3].Text(), "dumbpipe-over-chatmail 0.40.0 (1234567) и iroh 0.35.0") {
		t.Fatalf("used line: %q", rows[3].Text())
	}
	if !strings.Contains(rows[4].Text(), "Переустановите") {
		t.Fatalf("warning row: %q", rows[4].Text())
	}
	var r struct{ App map[string]any }
	if err := json.Unmarshal([]byte(a.report()), &r); err != nil {
		t.Fatal(err)
	}
	if r.App["helper"] != "0.40.0 (1234567), iroh 0.35.0, patches 1" || !strings.Contains(r.App["helper_warning"].(string), tunnel.ExpectedHelper()) {
		t.Fatalf("report header: %v", r.App)
	}
}

func TestAboutWithCurrentHelperHasNoWarning(t *testing.T) {
	a := newApp(t.TempDir(), "1.2.3", fakeHelperFile(t, tunnel.ExpectedHelper()), "en", &fakePlatform{})
	if rows := aboutOf(t, a); len(rows) != 5 {
		t.Fatalf("rows: %+v", rows)
	}
	var r struct{ App map[string]any }
	json.Unmarshal([]byte(a.report()), &r)
	if r.App["helper"] != tunnel.ExpectedHelper() || r.App["helper_warning"] != "" {
		t.Fatalf("report header: %v", r.App)
	}
}

func TestOpenAllowsAboutLinksOnly(t *testing.T) {
	a := newApp(t.TempDir(), "1.2.3", "", "en", &fakePlatform{})
	for _, url := range about.Links {
		if _, err := a.call("open", json.RawMessage(quoted(url))); err != nil {
			t.Errorf("%s: %v", url, err)
		}
	}
	if _, err := a.call("open", json.RawMessage(`"https://example.org"`)); err == nil {
		t.Error("an unlisted link opened")
	}
}

func quoted(s string) string { b, _ := json.Marshal(s); return string(b) }
