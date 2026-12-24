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
	climb := func(way, source string, l tunnel.LadderResult) tunnel.DiagRow {
		l.Way, l.Source = way, source
		return ladderRow(l)
	}
	step := func(size int, class string, bytes int) []tunnel.LadderStep {
		return []tunnel.LadderStep{{Size: size, Error: class, Bytes: bytes}}
	}
	d := tunnel.Diagnosis{Stopped: true, Rows: []tunnel.DiagRow{
		{Target: "a.example.org:993", Kind: "relay"},
		climb("direct", "cdn", tunnel.LadderResult{Passed: 4 * m, Steps: []tunnel.LadderStep{
			{Size: 64 * k, OK: true, MS: 80}, {Size: m, OK: true, MS: 420}, {Size: 2 * m, OK: true, MS: 1960, KBps: 1100}, {Size: 4 * m, OK: true, MS: 3500, KBps: 1210}}}),
		climb("direct", "cf", tunnel.LadderResult{Passed: 256 * k, Failed: m, Steps: append([]tunnel.LadderStep{{Size: 256 * k, OK: true, MS: 200}}, step(m, "stall", 512*k)...)}),
		climb("http", "cdn", tunnel.LadderResult{Failed: 64 * k, Steps: []tunnel.LadderStep{{Size: 64 * k, Stage: "tls", Error: "timeout"}}}),
		climb("turn", "cdn", tunnel.LadderResult{Failed: 64 * k, Steps: step(64*k, "http 502", 0)}),
		climb("iroh", "cdn", tunnel.LadderResult{Failed: 64 * k, Steps: []tunnel.LadderStep{{Size: 64 * k, Stage: "connect", Error: "no path"}}}),
		climb("wss", "cdn", tunnel.LadderResult{Failed: m, Passed: 256 * k, Steps: step(m, "size", 3*k)}),
		climb("wss-2", "cdn", tunnel.LadderResult{Stop: tunnel.LadderStopUnavailable, Steps: step(64*k, "unavailable", 0)}),
		climb("wss-3", "cdn", tunnel.LadderResult{Stop: tunnel.LadderStopDenied, Steps: step(64*k, "denied", 0)}),
		climb("my", "cdn", tunnel.LadderResult{Passed: 2 * m, Stop: tunnel.LadderStopBudget, Left: []int{4 * m}}),
		climb("x", "cdn", tunnel.LadderResult{Stop: tunnel.LadderStopBudget, Left: []int{2 * m, 4 * m}}),
		climb("soar", "cdn", tunnel.LadderResult{Stop: tunnel.LadderStopDNS}),
		climb("y", "cdn", tunnel.LadderResult{Passed: 64 * k, Stop: tunnel.LadderStopCancelled}),
		climb("z", "cdn", tunnel.LadderResult{Stop: tunnel.LadderStopCancelled}),
	}}
	en := LadderLines(Tr(Table("en")), d)
	want := []string{
		"Extended diagnostics, by path and source:",
		"Direct, source cdn: all sizes passed, up to 4 MB\n64 KB 0.1 s; 1 MB 0.4 s; 2 MB 2.0 s (1100 KB/s); 4 MB 3.5 s (1210 KB/s)",
		"Direct, source cf: 256 KB passed; 1 MB failed: the download stopped after 512 KB\n256 KB 0.2 s",
		"HTTP, source cdn: nothing passed; 64 KB failed: no answer in time",
		"TURN, source cdn: nothing passed; 64 KB failed: server error 502",
		"Iroh, source cdn: nothing passed; 64 KB failed: could not connect (no path)",
		"WSS, source cdn: 256 KB passed; 1 MB failed: the reply was not the test file after 3 KB",
		"wss-2, source cdn: test files not available",
		"wss-3, source cdn: not allowed by this exit",
		"My, source cdn: 2 MB passed; 4 MB left out (a run takes at most 100 MB)",
		"x, source cdn: 2 MB, 4 MB left out (a run takes at most 100 MB)",
		"Soar, source cdn: not tested: too much data to carry over DNS",
		"y, source cdn: 64 KB passed; stopped",
		"z, source cdn: not tested: stopped",
		"The test was stopped: the results are incomplete.",
	}
	if !slices.Equal(en, want) {
		t.Fatalf("%s", strings.Join(en, "\n"))
	}
	ru := strings.Join(LadderLines(Tr(Table("ru")), d), "\n")
	for _, part := range []string{"Напрямую, источник cdn: прошли все размеры, до 4 МБ", "2 МБ за 2,0 с (1100 КБ/с)",
		"256 КБ прошло; на 1 МБ сбой: загрузка остановилась после 512 КБ", "этот выход такого не разрешает", "4 МБ пропущено (за запуск не больше 100 МБ)"} {
		if !strings.Contains(ru, part) {
			t.Errorf("no %q in\n%s", part, ru)
		}
	}
	if strings.Contains(ru, "%!") || strings.Contains(ru, "ladder_") || strings.Contains(ru, "example.org") {
		t.Error(ru)
	}
}

// The explanation counts the sources and routes there are.
func TestLadderInfo(t *testing.T) {
	tr := Tr(Table("en"))
	if got := LadderInfo(tr, tunnel.LadderPlan{}); got != "" {
		t.Fatal(got)
	}
	got := LadderInfo(tr, tunnel.LadderPlan{Sources: []string{"cdn", "direct", "cf"}, Routes: 3, Bytes: 46_006_272})
	want := "After the usual test, downloads files of 64 KB, 256 KB, 1 MB, 2 MB and 4 MB to find the size at which a connection stops.\n" +
		"Directly, from every source: cdn, direct, cf.\n" +
		"Through each route (3), from cdn only. Routes over DNS are left out.\n" +
		"Extra traffic: up to about 47 MB. On a slow network this can take tens of minutes; you can stop it."
	if got != want {
		t.Fatal(got)
	}
	got = LadderInfo(tr, tunnel.LadderPlan{Sources: []string{"cdn"}, Bytes: 100_000_000, Capped: true})
	if strings.Contains(got, "Through each route") || !strings.HasSuffix(got, "A run takes at most 100 MB, so the largest sizes of some paths are left out.") {
		t.Fatal(got)
	}
	p := tunnel.LadderPlan{Sources: []string{"cdn"}, Bytes: 7_667_712}
	if got := LadderConfirm(tr, p, false); !strings.Contains(got, "up to about 8 MB") || strings.Contains(got, "is metered") {
		t.Fatal(got)
	}
	if got := LadderConfirm(tr, p, true); !strings.HasPrefix(got, "This network is metered.") || !strings.Contains(got, "8 MB") {
		t.Fatal(got)
	}
	ru := LadderInfo(Tr(Table("ru")), tunnel.LadderPlan{Sources: []string{"cdn", "cf"}, Routes: 1, Bytes: 100_000_000, Capped: true})
	if strings.Contains(ru, "%!") || !strings.Contains(ru, "64 КБ, 256 КБ, 1 МБ, 2 МБ и 4 МБ") {
		t.Fatal(ru)
	}
}

// A usual test, also the extended one without test files, has no ladder part.
func TestLadderLinesUsualTest(t *testing.T) {
	usual := tunnel.Diagnosis{Rows: []tunnel.DiagRow{{Target: "a.example.org:993", Kind: "relay"}}}
	if got := LadderLines(Tr(Table("en")), usual); got != nil {
		t.Fatalf("a usual test: %q", got)
	}
}

func TestLadderProgressText(t *testing.T) {
	tr := Tr(Table("en"))
	if got := LadderProgressText(tr, tunnel.LadderProgress{}); got != "Running the usual test…" {
		t.Error(got)
	}
	if got := LadderProgressText(tr, tunnel.LadderProgress{Way: "wss", Source: "cdn", Path: 2, Paths: 3, Size: 1 << 20}); got != "WSS, source cdn: downloading 1 MB (2 of 3)" {
		t.Error(got)
	}
	for key := range texts["en"] {
		if strings.HasPrefix(key, "ladder_") && texts["ru"][key] == "" {
			t.Errorf("missing Russian string: %s", key)
		}
	}
}
