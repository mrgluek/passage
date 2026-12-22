package statustext

import (
	"slices"
	"strings"
	"testing"

	"github.com/mrgluek/passage/core/tunnel"
)

func ladderRow(l tunnel.LadderResult) tunnel.DiagRow {
	return tunnel.DiagRow{Target: "ladder " + l.Way, Kind: "ladder", Ladder: &l}
}

func TestLadderLines(t *testing.T) {
	const k, m = 1 << 10, 1 << 20
	d := tunnel.Diagnosis{Stopped: true, Rows: []tunnel.DiagRow{
		{Target: "a.example.org:993", Kind: "relay"},
		ladderRow(tunnel.LadderResult{Way: "direct", Passed: 4 * m, Steps: []tunnel.LadderStep{{Size: 4 * m, OK: true, MS: 2340}}}),
		ladderRow(tunnel.LadderResult{Way: "wss", Passed: 256 * k, Failed: m, Steps: []tunnel.LadderStep{{Size: m, Error: "stall", Bytes: 512 * k}}}),
		ladderRow(tunnel.LadderResult{Way: "http", Failed: 64 * k, Steps: []tunnel.LadderStep{{Size: 64 * k, Stage: "tls", Error: "timeout"}}}),
		ladderRow(tunnel.LadderResult{Way: "turn", Failed: 64 * k, Steps: []tunnel.LadderStep{{Size: 64 * k, Error: "http 502"}}}),
		ladderRow(tunnel.LadderResult{Way: "iroh", Failed: 64 * k, Steps: []tunnel.LadderStep{{Size: 64 * k, Stage: "connect", Error: "no path"}}}),
		ladderRow(tunnel.LadderResult{Way: "wss-2", Stop: tunnel.LadderStopUnavailable, Steps: []tunnel.LadderStep{{Size: 64 * k, Error: "unavailable"}}}),
		ladderRow(tunnel.LadderResult{Way: "my", Passed: 2 * m, Stop: tunnel.LadderStopBudget}),
		ladderRow(tunnel.LadderResult{Way: "soar", Stop: tunnel.LadderStopDNS}),
		ladderRow(tunnel.LadderResult{Way: "x", Passed: 64 * k, Stop: tunnel.LadderStopCancelled}),
		ladderRow(tunnel.LadderResult{Way: "y", Stop: tunnel.LadderStopCancelled}),
	}}
	en := LadderLines(Tr(Table("en")), d)
	want := []string{
		"Extended diagnostics, by path:",
		"Direct: all sizes passed, up to 4 MB (the last in 2.3 s)",
		"WSS: 256 KB passed; 1 MB failed: the download stopped after 512 KB",
		"HTTP: nothing passed; 64 KB failed: no answer in time",
		"TURN: nothing passed; 64 KB failed: server error 502",
		"Iroh: nothing passed; 64 KB failed: could not connect (no path)",
		"wss-2: test files not available",
		"My: 2 MB passed; larger sizes skipped (data limit of a run)",
		"Soar: not tested: too much data to carry over DNS",
		"x: 64 KB passed; stopped",
		"y: not tested: stopped",
		"The test was stopped: the results are incomplete.",
	}
	if !slices.Equal(en, want) {
		t.Fatalf("%s", strings.Join(en, "\n"))
	}
	ru := strings.Join(LadderLines(Tr(Table("ru")), d), "\n")
	for _, part := range []string{"Напрямую: прошли все размеры, до 4 МБ (последний за 2,3 с)",
		"WSS: 256 КБ прошло; на 1 МБ сбой: загрузка остановилась после 512 КБ", "wss-2: тестовые файлы недоступны"} {
		if !strings.Contains(ru, part) {
			t.Errorf("no %q in\n%s", part, ru)
		}
	}
	if strings.Contains(ru, "%!") || strings.Contains(ru, "ladder_") || strings.Contains(ru, "example.org") {
		t.Error(ru)
	}
}

func TestLadderLinesNotes(t *testing.T) {
	tr := Tr(Table("en"))
	if got := LadderLines(tr, tunnel.Diagnosis{}); got != nil {
		t.Fatalf("a usual test: %q", got)
	}
	for note, want := range map[string]string{
		tunnel.LadderNotConfigured: "Not set up: this build has no address for the test files.",
		tunnel.LadderBadURL:        "Not run: the test files address is not a valid https address.",
	} {
		if got := LadderLines(tr, tunnel.Diagnosis{LadderNote: note}); len(got) != 2 || got[1] != want {
			t.Errorf("%q: %q", note, got)
		}
	}
}

func TestLadderProgressText(t *testing.T) {
	tr := Tr(Table("en"))
	if got := LadderProgressText(tr, tunnel.LadderProgress{}); got != "Running the usual test…" {
		t.Error(got)
	}
	if got := LadderProgressText(tr, tunnel.LadderProgress{Way: "wss", Path: 2, Paths: 3, Size: 1 << 20}); got != "WSS: downloading 1 MB (path 2 of 3)" {
		t.Error(got)
	}
	for key := range texts["en"] {
		if strings.HasPrefix(key, "ladder_") && texts["ru"][key] == "" {
			t.Errorf("missing Russian string: %s", key)
		}
	}
}
