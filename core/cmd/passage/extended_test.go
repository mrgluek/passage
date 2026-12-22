package main

import (
	"encoding/json"
	"strings"
	"testing"

	links "github.com/mrgluek/passage-link/link"
	"github.com/mrgluek/passage/core/tunnel"
)

// The report's table leaves the ladder rows out and says them in words.
func TestLadderInTheReport(t *testing.T) {
	d := tunnel.Diagnosis{Ways: []string{"direct", "wss"}, Rows: []tunnel.DiagRow{
		{Target: "a.example.org:443", Kind: "canary", Results: []tunnel.DiagResult{{OK: true, MS: 5}, {Skip: true}}},
		{Target: "ladder wss", Kind: "ladder", Results: []tunnel.DiagResult{{Skip: true}, {Error: "cut at 1024KB, passed 256KB"}},
			Ladder: &tunnel.LadderResult{Way: "wss", Source: "cdn", Passed: 256 << 10, Failed: 1 << 20, Steps: []tunnel.LadderStep{{Size: 1 << 20, Error: "cut"}}}},
	}}
	en := diagnosis(tr(table("en")), d)
	if strings.Contains(en, "ladder wss") || !strings.Contains(en, "WSS, source cdn: 256 KB passed; 1 MB failed: the connection was cut") {
		t.Fatal(en)
	}
	if got := diagnosisSummary(d); got != "1 ok, 0 failed" {
		t.Fatal(got)
	}
	if ru := diagnosis(tr(table("ru")), d); !strings.Contains(ru, "Расширенная диагностика") {
		t.Fatal(ru)
	}
}

// withSources gives the app a subscription that names a test source.
func withSources(a *App) {
	a.linkCfg.Subscriptions = []tunnel.Subscription{{ID: strings.Repeat("01", 16), Name: "Example", TestSources: []links.TestSource{{Label: "cdn", URL: "https://files.example.org/hidden-path/"}}}}
}

// The switch is in the view only while a subscription gives test sources;
// without them a request for the extended test runs the usual one.
func TestExtendedNeedsSources(t *testing.T) {
	fake := &fakePlatform{}
	a := newApp(t.TempDir(), "test", "", "en", fake)
	a.settings.Running = false
	on := json.RawMessage(`true`)
	if a.view().Extended {
		t.Fatal("switch without test sources")
	}
	if out, err := a.call("report", on); err != nil || out != nil || fake.copied == "" {
		t.Fatalf("%v %v", out, err)
	}
	withSources(a)
	v := a.view()
	if !v.Extended || !strings.Contains(v.ExtendedInfo, "from every source: cdn.") || !strings.Contains(v.ExtendedInfo, "up to about 8 MB") || !strings.Contains(v.ExtendedConfirm, "8 MB") {
		t.Fatalf("%v %q %q", v.Extended, v.ExtendedInfo, v.ExtendedConfirm)
	}
	a.settings.My = "127.0.0.1:9050" // a route adds a climb
	if !strings.Contains(a.view().ExtendedInfo, "up to about 16 MB") {
		t.Fatal(a.view().ExtendedInfo)
	}
	a.settings.My = ""
	b, _ := json.Marshal(v)
	out, err := a.call("report", on)
	if err != nil || out == nil {
		t.Fatal(out, err)
	}
	for _, shown := range []string{string(b), fake.copied} {
		if strings.Contains(shown, "files.example.org") || strings.Contains(shown, "hidden-path") {
			t.Fatal("the address is shown: ", shown)
		}
	}
	a.linkCfg.Subscriptions = nil
	if a.view().Extended {
		t.Fatal("the switch outlived the sources")
	}
}

func TestExtendedReportCalls(t *testing.T) {
	fake := &fakePlatform{}
	a := newApp(t.TempDir(), "test", "", "en", fake)
	a.settings.Running = false
	withSources(a)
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
