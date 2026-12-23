package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mrgluek/passage/core/internal/statustext"
	"github.com/mrgluek/passage/core/tunnel"
)

func TestRoutesNotice(t *testing.T) {
	start := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	ok := start.Add(-9 * 24 * time.Hour).Unix()
	sub := tunnel.Subscription{ID: "0123456789abcdef", LastOK: ok, LastTry: ok}
	cfg := tunnel.Config{Subscriptions: []tunnel.Subscription{sub}}
	path := filepath.Join(t.TempDir(), noticeFileName)
	status := func(tried time.Time, code string) []tunnel.SubscriptionStatus {
		return []tunnel.SubscriptionStatus{{ID: "01234567", Name: "Example", LastOK: ok, LastTry: tried.Unix(), LastError: code}}
	}
	n := newRoutesNotice(path, start, cfg)
	words := statustext.CLITable("en")
	// Nothing was tried yet.
	if term, file := n.observe(start, []tunnel.SubscriptionStatus{{ID: "01234567", LastOK: ok, LastTry: ok, LastError: "network"}}); term || file || n.short(words) != "" {
		t.Fatal("notice before a try")
	}
	now := start.Add(time.Minute)
	if term, file := n.observe(now, status(now, "network")); !term || !file {
		t.Fatalf("first failed try: terminal %v file %v", term, file)
	}
	if got := n.short(words); got != "routes not refreshed for 9 days" || n.days() != 9 || !strings.Contains(n.line(words), got) {
		t.Fatalf("%q %d", got, n.days())
	}
	if got := n.logLine(); got != "passage-cli: routes not refreshed for 9 days" {
		t.Fatal(got)
	}
	later := now.Add(time.Minute)
	if term, file := n.observe(later, status(now, "network")); term || file {
		t.Fatal("repeated")
	}
	// A restart prints it once again, the file waits for the next day.
	again := newRoutesNotice(path, start.Add(time.Hour), cfg)
	at := start.Add(2 * time.Hour)
	if term, file := again.observe(at, status(at, "network")); !term || file {
		t.Fatalf("after a restart: terminal %v file %v", term, file)
	}
	// The gap since the last observation reads as sleep: a new try is needed.
	wake := start.Add(30 * time.Hour)
	again.observe(wake, status(at, "network"))
	if again.short(words) != "" {
		t.Fatal("notice after sleep without a new try")
	}
	if _, file := again.observe(wake.Add(time.Minute), status(wake.Add(time.Minute), "network")); !file {
		t.Fatal("not logged on the next day")
	}
	two := append(status(wake.Add(2*time.Minute), "network"), tunnel.SubscriptionStatus{ID: "other", Name: "Second"})
	again.observe(wake.Add(2*time.Minute), two)
	if got := again.short(words); got != "routes not refreshed: Example for 10 days" {
		t.Fatal(got)
	}
	if got := again.short(statustext.CLITable("ru")); got != "маршруты не обновлялись: Example — 10 дней" {
		t.Fatal(got)
	}
	// The log file's status line has no names.
	view := viewInfo{Listen: "127.0.0.1:1", Now: wake.Add(2 * time.Minute), Stale: again.short(words)}
	if got := again.logStatus(tunnel.Status{}, words, view); strings.Contains(got, "Example") || !strings.Contains(got, "routes not refreshed for 10 days") {
		t.Fatal(got)
	}
	again.observe(wake.Add(3*time.Minute), status(wake.Add(3*time.Minute), "unchanged"))
	if again.short(words) != "" || again.days() != 0 {
		t.Fatal("kept after a success")
	}
}

func TestStaleStatusOutput(t *testing.T) {
	lines := render(tunnel.Status{}, statustext.CLITable("en"), viewInfo{Listen: "127.0.0.1:1", Stale: "not refreshed for 9 days"}, viewMode{})
	if !strings.Contains(strings.Join(lines, "\n"), "not refreshed for 9 days") {
		t.Fatal(lines)
	}
	if got := string(statusJSON(tunnel.Status{}, 9)); !strings.Contains(got, `"routes_stale_days":9`) {
		t.Fatal(got)
	}
	if got := string(statusDocument(tunnel.Status{}, time.Now(), "", 9)); !strings.Contains(got, `"routes_stale_days":9`) {
		t.Fatal(got)
	}
}

// The first status a run writes already has the refresh that failed at start.
func TestFirstStatusHasTheStaleNotice(t *testing.T) {
	result, err := tunnel.SubscribeLink(tunnel.Config{}, cliInvite(t, 3), false)
	if err != nil {
		t.Fatal(err)
	}
	cfg := result.Config
	ago := time.Now().Add(-9*24*time.Hour - time.Hour).Unix()
	sub := &cfg.Subscriptions[0]
	sub.Sources = []string{"https://sub.invalid/sub"}
	sub.InviteSources = sub.Sources
	sub.LastOK, sub.LastTry = ago, ago
	dir := t.TempDir()
	if err := tunnel.SaveSubscriptionState(filepath.Join(dir, "subscriptions.json"), cfg); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "status.json")
	run := startCLI(t, "", nil, "-state-dir", dir, "-subscribe-refresh", "-status-json", path)
	var raw []byte
	for deadline := time.Now().Add(30 * time.Second); len(raw) == 0; time.Sleep(20 * time.Millisecond) {
		if raw, _ = os.ReadFile(path); len(raw) == 0 && time.Now().After(deadline) {
			t.Fatal("no status file")
		}
	}
	run.cmd.Process.Kill()
	if !strings.Contains(string(raw), `"routes_stale_days":9`) {
		t.Fatal(string(raw))
	}
}
