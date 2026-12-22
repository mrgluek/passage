package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/mrgluek/passage/core/tunnel"
)

// The report's table leaves the ladder rows out and says them in words.
func TestLadderInTheReport(t *testing.T) {
	d := tunnel.Diagnosis{Ways: []string{"direct", "wss"}, Rows: []tunnel.DiagRow{
		{Target: "a.example.org:443", Kind: "canary", Results: []tunnel.DiagResult{{OK: true, MS: 5}, {Skip: true}}},
		{Target: "ladder wss", Kind: "ladder", Results: []tunnel.DiagResult{{Skip: true}, {Error: "cut at 1024KB, passed 256KB"}},
			Ladder: &tunnel.LadderResult{Way: "wss", Passed: 256 << 10, Failed: 1 << 20, Steps: []tunnel.LadderStep{{Size: 1 << 20, Error: "cut"}}}},
	}}
	en := diagnosis(tr(table("en")), d)
	if strings.Contains(en, "ladder wss") || !strings.Contains(en, "WSS: 256 KB passed; 1 MB failed: the connection was cut") {
		t.Fatal(en)
	}
	if got := diagnosisSummary(d); got != "1 ok, 0 failed" {
		t.Fatal(got)
	}
	if ru := diagnosis(tr(table("ru")), d); !strings.Contains(ru, "Расширенная диагностика") {
		t.Fatal(ru)
	}
}

func TestExtendedReportCalls(t *testing.T) {
	fake := &fakePlatform{}
	a := newApp(t.TempDir(), "test", "", "en", fake)
	a.settings.Running = false
	on := json.RawMessage(`true`)
	// Without the proxy there is nothing to test, and the window says so.
	out, err := a.call("report", on)
	if err != nil || !strings.Contains(strings.Join(out.(map[string]any)["lines"].([]string), "\n"), "The proxy is off") || fake.copied == "" {
		t.Fatalf("%v %v", out, err)
	}
	if a.testProgress() != "" {
		t.Fatal("progress after the test ended")
	}
	a.stopTest() // nothing runs
	// One extended test at a time, watched and stopped from other calls.
	run, err := a.startExtended()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.call("report", on); err == nil {
		t.Fatal("a second extended test started")
	}
	if p, _ := a.call("testProgress", nil); p.(map[string]any)["text"] != "Running the usual test…" {
		t.Fatalf("%v", p)
	}
	router, err := tunnel.Start(tunnel.Config{Mode: tunnel.ModeOff})
	if err != nil {
		t.Fatal(err)
	}
	defer router.Close()
	if _, err := a.call("stopTest", nil); err != nil {
		t.Fatal(err)
	}
	if d := run.Run(router); !d.Stopped {
		t.Fatal("not stopped")
	}
	a.endExtended()
}
