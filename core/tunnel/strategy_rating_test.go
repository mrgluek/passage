package tunnel

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func ratingList(names ...string) []strategy {
	var out []strategy
	for _, n := range names {
		out = append(out, strategy{name: n})
	}
	return out
}

func ratingNames(list []strategy) string {
	var out []string
	for _, s := range list {
		out = append(out, s.name)
	}
	return strings.Join(out, " ")
}

func record(path, network, name string, ok, fail int, now time.Time) {
	for range ok {
		recordStrategy(path, network, name, true, now)
	}
	for range fail {
		recordStrategy(path, network, name, false, now)
	}
}

func TestRateOf(t *testing.T) {
	for _, tc := range []struct {
		ok, fail int
		want     float64
	}{
		{0, 0, 0.5}, {1, 0, 2.0 / 3}, {0, 1, 1.0 / 3}, {9, 1, 10.0 / 12}, {0, 10, 1.0 / 12}, {100, 0, 101.0 / 102},
	} {
		if got := rateOf(tc.ok, tc.fail); got != tc.want {
			t.Errorf("rateOf(%d,%d) = %v, want %v", tc.ok, tc.fail, got, tc.want)
		}
	}
}

func TestOrderByRating(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	list := ratingList("a", "b:sni", "c", "d", "e")
	for _, tc := range []struct {
		name string
		data map[string][2]int // ok, fail
		prev []string
		want string
	}{
		{"no data keeps the default order", nil, nil, "a b:sni c d e"},
		{"best first", map[string][2]int{"c": {9, 0}, "d": {5, 0}, "e": {0, 6}}, nil, "a b:sni c d e"},
		{"participants fill their own slots", map[string][2]int{"a": {0, 9}, "e": {9, 0}}, nil, "e b:sni c d a"},
		{"below five results never moves", map[string][2]int{"a": {0, 4}, "e": {4, 0}}, nil, "a b:sni c d e"},
		{"five results may move", map[string][2]int{"a": {0, 5}, "e": {5, 0}}, nil, "e b:sni c d a"},
		{"ok and fail count together", map[string][2]int{"a": {1, 4}, "e": {3, 2}}, nil, "e b:sni c d a"},
		{"equal ratings keep the default order", map[string][2]int{"e": {6, 0}, "c": {6, 0}, "a": {6, 0}}, nil, "a b:sni c d e"},
		{"a few results do not outrank many", map[string][2]int{"c": {4, 0}, "e": {10, 1}, "a": {5, 5}}, nil, "e b:sni c d a"},
		{"near ratings keep the previous order", map[string][2]int{"a": {20, 10}, "c": {21, 10}, "e": {20, 9}}, []string{"c", "a", "e"}, "c b:sni a d e"},
		{"a clear lead moves ahead", map[string][2]int{"a": {10, 10}, "c": {18, 2}}, []string{"a", "c"}, "c b:sni a d e"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetKnownStrategies()
			defer resetKnownStrategies()
			for n, c := range tc.data {
				record("", "net", n, c[0], c[1], now)
			}
			if got := ratingNames(orderByRating("", "net", list, tc.prev, now)); got != tc.want {
				t.Errorf("order %q, want %q", got, tc.want)
			}
			if got := ratingNames(orderByRating("", "other", list, tc.prev, now)); got != "a b:sni c d e" {
				t.Errorf("another network is affected: %q", got)
			}
		})
	}
}

func TestOrderMarginIsBounded(t *testing.T) {
	resetKnownStrategies()
	defer resetKnownStrategies()
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	list := ratingList("a", "b")
	// 11/22 = 0.50 against 17/32 = 0.53: closer than the margin.
	record("", "n", "a", 10, 10, now)
	record("", "n", "b", 16, 14, now)
	if got := ratingNames(orderByRating("", "n", list, nil, now)); got != "a b" {
		t.Errorf("inside the margin: %q", got)
	}
	// 0.50 against 0.60 (21/32 with 20 ok, 10 fail): beyond it.
	record("", "n", "b", 5, 0, now)
	if got := ratingNames(orderByRating("", "n", list, nil, now)); got != "b a" {
		t.Errorf("beyond the margin: %q", got)
	}
	// And not back again for a small change.
	record("", "n", "a", 2, 0, now)
	if got := ratingNames(orderByRating("", "n", list, []string{"b", "a"}, now)); got != "b a" {
		t.Errorf("flipped back: %q", got)
	}
}

func TestRatingOneSitePerHour(t *testing.T) {
	resetKnownStrategies()
	defer resetKnownStrategies()
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	tun := memoryTunnel(Config{Operator: "x"}, &now)
	busy, other := &siteEntry{name: "one.example"}, &siteEntry{name: "two.example"}
	for range 500 {
		tun.rateStrategy(busy, "split:2", true)
	}
	tun.rateStrategy(other, "split:2", true)
	tun.rateStrategy(busy, "split:2", false)
	tun.rateStrategy(busy, "split:2", false)
	tun.rateStrategy(busy, "smart", true) // the unnamed fallback is not rated
	rate := func() strategyRate {
		knownStrategies.Lock()
		defer knownStrategies.Unlock()
		return rateBuckets("split:2", knownStrategies.ratings[tun.ratingNetwork()]["split:2"], ratingDayOf(now))
	}
	if r := rate(); r.OK != 2 || r.Fail != 1 {
		t.Fatalf("after the first hour: ok=%d fail=%d, want 2 and 1", r.OK, r.Fail)
	}
	now = now.Add(59 * time.Minute)
	tun.rateStrategy(busy, "split:2", true)
	if r := rate(); r.OK != 2 {
		t.Fatalf("counted again inside the hour: %d", r.OK)
	}
	now = now.Add(time.Minute)
	tun.rateStrategy(busy, "split:2", true)
	if r := rate(); r.OK != 3 {
		t.Fatalf("not counted after an hour: %d", r.OK)
	}
	// Results of the whole network (app probes) count once per hour too.
	for range 50 {
		recordStrategyOnce("", "p", "tlsfrag:1", true, now)
	}
	recordStrategyOnce("", "p", "tlsfrag:1", false, now)
	knownStrategies.Lock()
	r := rateBuckets("tlsfrag:1", knownStrategies.ratings["p"]["tlsfrag:1"], ratingDayOf(now))
	knownStrategies.Unlock()
	if r.OK != 1 || r.Fail != 1 {
		t.Errorf("probe counts ok=%d fail=%d, want 1 and 1", r.OK, r.Fail)
	}
}

func TestRatingKeepsSevenDays(t *testing.T) {
	resetKnownStrategies()
	defer resetKnownStrategies()
	start := time.Date(2026, 12, 1, 23, 0, 0, 0, time.UTC)
	record("", "net", "a", 3, 0, start)
	record("", "net", "a", 0, 1, start.Add(24*time.Hour))
	at := func(d time.Duration) strategyRate {
		knownStrategies.Lock()
		defer knownStrategies.Unlock()
		return rateBuckets("a", knownStrategies.ratings["net"]["a"], ratingDayOf(start.Add(d)))
	}
	for _, tc := range []struct {
		after        time.Duration
		ok, fail, dy int
	}{
		{0, 3, 0, 1},
		{5*24*time.Hour + time.Hour, 3, 1, 2}, // day 6 of 7: still counted
		{6*24*time.Hour + 30*time.Minute, 3, 1, 2},
		{7*24*time.Hour + 30*time.Minute, 0, 1, 1}, // the first day is 7 days old
		{8 * 24 * time.Hour, 0, 0, 0},
	} {
		if r := at(tc.after); r.OK != tc.ok || r.Fail != tc.fail || r.Days != tc.dy {
			t.Errorf("after %v: ok=%d fail=%d days=%d, want %d %d %d", tc.after, r.OK, r.Fail, r.Days, tc.ok, tc.fail, tc.dy)
		}
	}
	// A write drops old buckets and empty entries.
	knownStrategies.Lock()
	pruneRatingsLocked(start.Add(9 * 24 * time.Hour))
	n := len(knownStrategies.ratings)
	knownStrategies.Unlock()
	if n != 0 {
		t.Errorf("%d networks left after pruning", n)
	}
	// New counts after a quiet week drop what was old.
	record("", "net", "a", 1, 0, start.Add(20*24*time.Hour))
	if r := at(20 * 24 * time.Hour); r.OK != 1 || r.Days != 1 {
		t.Errorf("after a quiet week: %+v", r)
	}
}

func TestRatingPersists(t *testing.T) {
	resetKnownStrategies()
	defer resetKnownStrategies()
	path := filepath.Join(t.TempDir(), "state.json")
	now := time.Now()
	record(path, "net1", "tlsfrag:1", 4, 1, now)
	record(path, "net1", "split:2", 0, 6, now)
	record(path, "net2", "tlsfrag:1", 1, 0, now)
	rememberStrategy(Config{StateFile: path}, "split:2")
	flushKnownState(path)
	raw, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(raw), `"ratings"`) {
		t.Fatalf("state file: %v %s", err, raw)
	}
	resetKnownStrategies()
	list := ratingList("split:2", "tlsfrag:1")
	if got := ratingNames(orderByRating(path, "net1", list, nil, now)); got != "tlsfrag:1 split:2" {
		t.Errorf("after a reload: %q", got)
	}
	knownStrategies.Lock()
	r := rateBuckets("tlsfrag:1", knownStrategies.ratings["net1"]["tlsfrag:1"], ratingDayOf(now))
	nets := len(knownStrategies.ratings)
	knownStrategies.Unlock()
	if r.OK != 4 || r.Fail != 1 || nets != 2 {
		t.Errorf("reloaded %+v, %d networks", r, nets)
	}
	// Loading the file again does not double the counts.
	knownStrategies.Lock()
	delete(knownStrategies.loaded, path)
	loadKnownLocked(path)
	r = rateBuckets("tlsfrag:1", knownStrategies.ratings["net1"]["tlsfrag:1"], ratingDayOf(now))
	knownStrategies.Unlock()
	if r.OK != 4 {
		t.Errorf("counts doubled: %+v", r)
	}
}

func TestRatingLoadsOldAndBadFiles(t *testing.T) {
	now := time.Now()
	old := fmt.Sprintf(`{"strategies":{"n":{"name":"split:2","at":%q}},"blocked":{},"clean":{}}`, now.UTC().Format(time.RFC3339))
	day := ratingDayOf(now)
	bad := fmt.Sprintf(`{"ratings":{"n":{"a":[[%d,-5,2],[%d,3,1],[1,9,9]],"%s":[[%d,1,1]]},"":{"a":[[%d,1,1]]}}}`,
		day, day-2, strings.Repeat("x", 200), day, day)
	for _, tc := range []struct{ name, body string }{{"old file", old}, {"bad values", bad}, {"wrong type", `{"ratings":[1,2]}`}} {
		t.Run(tc.name, func(t *testing.T) {
			resetKnownStrategies()
			defer resetKnownStrategies()
			path := filepath.Join(t.TempDir(), "state.json")
			os.WriteFile(path, []byte(tc.body), 0o600)
			knownStrategies.Lock()
			loadKnownLocked(path)
			a := rateBuckets("a", knownStrategies.ratings["n"]["a"], ratingDayOf(now))
			n := len(knownStrategies.ratings)
			knownStrategies.Unlock()
			switch tc.name {
			case "bad values":
				if a.OK != 3 || a.Fail != 1 || a.Days != 1 || n != 1 {
					t.Errorf("kept %+v in %d networks", a, n)
				}
			default:
				if n != 0 {
					t.Errorf("%d networks from nothing", n)
				}
			}
		})
	}
}

func TestRatingStaysBounded(t *testing.T) {
	resetKnownStrategies()
	defer resetKnownStrategies()
	path := filepath.Join(t.TempDir(), "state.json")
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for i := range 10000 {
		now := start.Add(time.Duration(i) * 90 * time.Second) // about 10 days
		network := fmt.Sprintf("net%02d", i%45)
		name := fmt.Sprintf("s%d", i%11)
		recordStrategy(path, network, name, i%3 != 0, now)
	}
	flushKnownState(path)
	knownStrategies.Lock()
	pruneRatingsLocked(start.Add(10000 * 90 * time.Second))
	networks, strategies, buckets := len(knownStrategies.ratings), 0, 0
	for _, strats := range knownStrategies.ratings {
		strategies = max(strategies, len(strats))
		for _, b := range strats {
			buckets = max(buckets, len(b))
		}
	}
	size, _ := json.Marshal(knownStrategies.ratings)
	knownStrategies.Unlock()
	if networks > maxKnownNetworks || strategies > maxRatedStrategies || buckets > ratingDays {
		t.Errorf("%d networks, %d strategies, %d buckets", networks, strategies, buckets)
	}
	// 32 x 8 x 7 buckets of three small numbers, with names.
	if limit := maxKnownNetworks * maxRatedStrategies * (ratingDays*24 + 40); len(size) > limit {
		t.Errorf("ratings take %d bytes, limit %d", len(size), limit)
	}
	if st, err := os.Stat(path); err != nil || st.Size() > 64<<10 {
		t.Errorf("state file: %v %v", st, err)
	}
}

func TestRatingWriteIsThrottled(t *testing.T) {
	resetKnownStrategies()
	defer resetKnownStrategies()
	path := filepath.Join(t.TempDir(), "state.json")
	now := time.Now()
	record(path, "n", "a", 1, 0, now)
	flushKnownState(path)
	os.Remove(path)
	record(path, "n", "a", 50, 0, now.Add(time.Minute))
	flushKnownState(path)
	if _, err := os.Stat(path); err == nil {
		t.Error("written again inside the hour for a few changes")
	}
	record(path, "n", "a", ratingWriteChanges, 0, now.Add(2*time.Minute))
	flushKnownState(path)
	if _, err := os.Stat(path); err != nil {
		t.Error("not written after many changes")
	}
	os.Remove(path)
	record(path, "n", "a", 1, 0, now.Add(2*time.Hour))
	flushKnownState(path)
	if _, err := os.Stat(path); err != nil {
		t.Error("not written after an hour")
	}
}

func TestStrategyOrderUsesRatingAndLogsChanges(t *testing.T) {
	resetKnownStrategies()
	defer resetKnownStrategies()
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	tun := memoryTunnel(Config{Operator: "x"}, &now)
	tun.strategies = ratingList("a", "b", "c")
	tun.mu.Lock()
	first := ratingNames(tun.siteStrategiesLocked())
	tun.mu.Unlock()
	if first != "a b c" || strings.Contains(logText(tun), "smart order") {
		t.Fatalf("default: %q, log %q", first, logText(tun))
	}
	record("", tun.ratingNetwork(), "c", 5, 0, now)
	record("", tun.ratingNetwork(), "a", 0, 5, now)
	for range 3 {
		tun.mu.Lock()
		got := ratingNames(tun.siteStrategiesLocked())
		tun.mu.Unlock()
		if got != "c b a" {
			t.Fatalf("order %q", got)
		}
	}
	if n := strings.Count(logText(tun), "smart order: c 0.86, b 0.50, a 0.14"); n != 1 {
		t.Errorf("order line logged %d times: %q", n, logText(tun))
	}
	// A change of first place inside the minute is held back, then logged.
	record("", tun.ratingNetwork(), "a", 30, 0, now)
	record("", tun.ratingNetwork(), "c", 0, 30, now)
	tun.mu.Lock()
	got := ratingNames(tun.siteStrategiesLocked())
	tun.mu.Unlock()
	if got != "a b c" || strings.Count(logText(tun), "smart order") != 1 {
		t.Errorf("inside the minute: %q, log %q", got, logText(tun))
	}
	now = now.Add(61 * time.Second)
	record("", tun.ratingNetwork(), "b", 1, 0, now) // any change makes a new pass
	tun.mu.Lock()
	tun.siteStrategiesLocked()
	tun.mu.Unlock()
	if strings.Count(logText(tun), "smart order") != 2 || !strings.Contains(logText(tun), "smart order: a 0.") {
		t.Errorf("after the minute: %q", logText(tun))
	}
	// A change that keeps the first place is not logged.
	now = now.Add(2 * time.Minute)
	record("", tun.ratingNetwork(), "b", 0, 5, now)
	tun.mu.Lock()
	got = ratingNames(tun.siteStrategiesLocked())
	tun.mu.Unlock()
	if got != "a b c" || strings.Count(logText(tun), "smart order") != 2 {
		t.Errorf("second place: %q, log %q", got, logText(tun))
	}
	tun.mu.Lock()
	tun.ordered, tun.orderVer = nil, 0
	tun.mu.Unlock()
	record("", tun.ratingNetwork(), "a", 0, 80, now)
	record("", tun.ratingNetwork(), "c", 100, 0, now)
	tun.mu.Lock()
	tun.siteStrategiesLocked()
	tun.mu.Unlock()
	if strings.Count(logText(tun), "smart order") != 3 {
		t.Errorf("a new first place after the minute: %q", logText(tun))
	}
	// A site's own fresh winner and bad marks still come first.
	entry := &siteEntry{name: "one.example"}
	entry.remember(RouteSmart, "", now, "a")
	tun.mu.Lock()
	ordered := tun.siteStrategiesLocked()
	tun.mu.Unlock()
	if ordered[0].name == "a" {
		t.Fatalf("rating order puts the winner first anyway: %q", ordered[0].name)
	}
	if s, bad := tun.pickSiteStrategy(entry, ordered, now); s.name != "a" || bad {
		t.Errorf("own winner: %q %v", s.name, bad)
	}
	entry.forget()
	entry.markStrategyBad("c", now.Add(time.Minute))
	tun.mu.Lock()
	list := tun.siteStrategiesLocked()
	tun.mu.Unlock()
	if s, _ := tun.pickSiteStrategy(entry, list, now); s.name != list[1].name {
		t.Errorf("own bad mark: %q", s.name)
	}
	// The app search skips the name-cutting strategies, in rating order.
	tun.strategies = ratingList("x:sni", "y", "z")
	record("", tun.ratingNetwork(), "z", 6, 0, now)
	record("", tun.ratingNetwork(), "y", 0, 6, now)
	if got := ratingNames(tun.appOrder()); got != "z y" {
		t.Errorf("app order %q", got)
	}
}

func TestStrategyReportHasNoSitesOrNetworkNames(t *testing.T) {
	resetKnownStrategies()
	defer resetKnownStrategies()
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	cfg := Config{Operator: "Secret Operator", SystemResolvers: []string{"192.0.2.53:53"}}
	tun := newTestTunnel(t, ModeAuto, nil, nil)
	tun.cfg.Operator, tun.cfg.SystemResolvers = cfg.Operator, cfg.SystemResolvers
	tun.now = func() time.Time { return now }
	tun.strategies = ratingList("tlsfrag:1", "split:2")
	site := &siteEntry{name: "private.example.org"}
	tun.rateStrategy(site, "tlsfrag:1", true)
	tun.rateStrategy(site, "split:2", false)
	record("", "feedfacefeedfacefeedface", "split:2", 2, 1, now.Add(-48*time.Hour))
	rep := tun.strategyReport(now)
	if rep == nil || len(rep.Networks) != 2 || !rep.Networks[0].Current {
		t.Fatalf("report %+v", rep)
	}
	want := []string{"tlsfrag:1 ok=1 fail=0 rating=0.67 days=1", "split:2 ok=0 fail=1 rating=0.33 days=1"}
	if !slices.Equal(rep.Networks[0].Lines, want) {
		t.Errorf("lines %q, want %q", rep.Networks[0].Lines, want)
	}
	if rep.Networks[1].Network != "feedface" || rep.Networks[1].Lines[0] != "split:2 ok=2 fail=1 rating=0.60 days=1" {
		t.Errorf("other network %+v", rep.Networks[1])
	}
	raw, _ := json.Marshal(tun.Status(0))
	cfg.StateFile = tun.cfg.StateFile
	for _, bad := range []string{"private.example", "Secret Operator", networkKey(tun.cfg), tun.ratingNetwork(), "feedfacefeedfacefeed"} {
		var st struct {
			Strategies *StrategyReport `json:"strategies"`
		}
		json.Unmarshal(raw, &st)
		sec, _ := json.Marshal(st.Strategies)
		if len(sec) == 0 || st.Strategies == nil || strings.Contains(string(sec), bad) {
			t.Errorf("strategies section has %q: %s", bad, sec)
		}
	}
	// Nothing counted: no section.
	resetKnownStrategies()
	if rep := tun.strategyReport(now); rep != nil {
		t.Errorf("empty report: %+v", rep)
	}
}

func logText(t *Tunnel) string {
	var out []string
	for _, e := range t.log.last(100) {
		out = append(out, e.Msg)
	}
	return strings.Join(out, "\n")
}

func TestRatingFlushedOnClose(t *testing.T) {
	resetKnownStrategies()
	defer resetKnownStrategies()
	path := filepath.Join(t.TempDir(), "state.json")
	now := time.Now()
	record(path, "net1", "tlsfrag:1", 1, 0, now) // the first result writes
	flushKnownState(path)
	record(path, "net1", "tlsfrag:1", 2, 0, now) // these wait for an hour or 200 results
	flushRatings(path)
	flushKnownState(path)
	resetKnownStrategies()
	knownStrategies.Lock()
	loadKnownLocked(path)
	r := rateBuckets("tlsfrag:1", knownStrategies.ratings["net1"]["tlsfrag:1"], ratingDayOf(now))
	knownStrategies.Unlock()
	if r.OK != 3 {
		t.Fatalf("after a reload: %+v", r)
	}
}
