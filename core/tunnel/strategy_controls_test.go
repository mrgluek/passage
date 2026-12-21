package tunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func freezeRate(tun *Tunnel, name string, now time.Time) strategyRate {
	knownStrategies.Lock()
	defer knownStrategies.Unlock()
	return rateBuckets(name, knownStrategies.ratings[tun.ratingNetwork()][name], ratingDayOf(now))
}

// frozenRelay is a connection of entry whose first reply counted as a
// success on way, and that then freezes.
func frozenRelay(tun *Tunnel, entry *siteEntry, w siteWay) {
	r := &siteRelay{t: tun, entry: entry}
	r.successRated = tun.rateStrategy(entry, w.strategy, true)
	a, b := net.Pipe()
	defer b.Close()
	r.frozenOn(a, w, 16)
}

func TestFreezeCancelsTheSuccessOfItsConnection(t *testing.T) {
	resetKnownStrategies()
	defer resetKnownStrategies()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	tun := newBrowserTunnel(t, testSites, failDialer(new(atomic.Int32)), echoDialer("t:", new(atomic.Int32)))
	tun.now = func() time.Time { return now }
	w := siteWay{RouteSmart, "tlsfrag:1"}
	entry := &siteEntry{name: "one.example"}
	frozenRelay(tun, entry, w)
	if r := freezeRate(tun, w.strategy, now); r.OK != 0 || r.Fail != 1 || r.Freeze != 1 {
		t.Fatalf("ok=%d fail=%d freeze=%d, want 0 1 1", r.OK, r.Fail, r.Freeze)
	}
	// Another entry: the success of the same connection, then the freeze, in
	// the same hour, which the hourly thinning used to hide.
	other := &siteEntry{name: "two.example"}
	frozenRelay(tun, other, w)
	if r := freezeRate(tun, w.strategy, now); r.OK != 0 || r.Fail != 2 || r.Freeze != 2 {
		t.Fatalf("second site: ok=%d fail=%d freeze=%d, want 0 2 2", r.OK, r.Fail, r.Freeze)
	}
}

func TestFreezeWithoutCountedSuccessCancelsNothing(t *testing.T) {
	resetKnownStrategies()
	defer resetKnownStrategies()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	tun := newBrowserTunnel(t, testSites, failDialer(new(atomic.Int32)), echoDialer("t:", new(atomic.Int32)))
	tun.now = func() time.Time { return now }
	w := siteWay{RouteSmart, "split:2"}
	for _, name := range []string{"a", "b", "c"} {
		tun.rateStrategy(&siteEntry{name: name}, w.strategy, true)
	}
	// This connection's own success was thinned away (same site, same hour).
	entry := &siteEntry{name: "d.example"}
	tun.rateStrategy(entry, w.strategy, true)
	r := &siteRelay{t: tun, entry: entry}
	a, b := net.Pipe()
	defer b.Close()
	r.frozenOn(a, w, 16)
	if got := freezeRate(tun, w.strategy, now); got.OK != 4 || got.Fail != 1 || got.Freeze != 1 {
		t.Fatalf("ok=%d fail=%d freeze=%d, want 4 1 1", got.OK, got.Fail, got.Freeze)
	}
}

func TestFreezeCapPerSitePerDay(t *testing.T) {
	resetKnownStrategies()
	defer resetKnownStrategies()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	tun := newBrowserTunnel(t, testSites, failDialer(new(atomic.Int32)), echoDialer("t:", new(atomic.Int32)))
	tun.now = func() time.Time { return now }
	w := siteWay{RouteSmart, "tlsfrag:1"}
	entry := &siteEntry{name: "broken.example"}
	for range 50 {
		frozenRelay(tun, entry, w)
	}
	r := freezeRate(tun, w.strategy, now)
	// ratingFreezeCap weighted failures, then at most one ordinary failure
	// per hour, and the successes of the capped connections stay.
	if r.Freeze != ratingFreezeCap || r.Fail != ratingFreezeCap+1 {
		t.Fatalf("freeze=%d fail=%d, want %d and %d", r.Freeze, r.Fail, ratingFreezeCap, ratingFreezeCap+1)
	}
	now = now.Add(24 * time.Hour)
	frozenRelay(tun, entry, w)
	if got := freezeRate(tun, w.strategy, now); got.Freeze != ratingFreezeCap+1 {
		t.Fatalf("next day: freeze=%d, want %d", got.Freeze, ratingFreezeCap+1)
	}
}

func TestFreezesFlipTheOrderAndShowInTheReport(t *testing.T) {
	resetKnownStrategies()
	defer resetKnownStrategies()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	tun := newBrowserTunnel(t, testSites, failDialer(new(atomic.Int32)), echoDialer("t:", new(atomic.Int32)))
	tun.now = func() time.Time { return now }
	tun.strategies = ratingList("tlsfrag:1", "split:2")
	net := tun.ratingNetwork()
	record("", net, "tlsfrag:1", 0, 0, now)
	// tlsfrag:1 won 10 sites (success at the first byte), split:2 less often.
	for i := range 10 {
		tun.rateStrategy(&siteEntry{name: string(rune('a' + i))}, "tlsfrag:1", true)
	}
	for i := range 6 {
		tun.rateStrategy(&siteEntry{name: string(rune('a' + i))}, "split:2", true)
	}
	record("", net, "split:2", 0, 1, now)
	tun.mu.Lock()
	before := ratingNames(tun.orderedStrategiesLocked(now))
	tun.mu.Unlock()
	if before != "tlsfrag:1 split:2" {
		t.Fatalf("before the freezes: %q", before)
	}
	// Seven sites froze on tlsfrag:1 right after their first reply.
	for i := range 7 {
		frozenRelay(tun, &siteEntry{name: string(rune('a' + i))}, siteWay{RouteSmart, "tlsfrag:1"})
	}
	tun.mu.Lock()
	after := ratingNames(tun.orderedStrategiesLocked(now))
	tun.mu.Unlock()
	if after != "split:2 tlsfrag:1" {
		t.Fatalf("after the freezes: %q", after)
	}
	rep := tun.strategyReport(now)
	if rep == nil || !slices.ContainsFunc(rep.Networks[0].Lines, func(l string) bool {
		return strings.HasPrefix(l, "tlsfrag:1 ok=10 fail=7 ") && strings.HasSuffix(l, " freeze=7")
	}) {
		t.Fatalf("report %+v", rep)
	}
	for _, l := range rep.Networks[0].Lines {
		if strings.HasPrefix(l, "split:2") && strings.Contains(l, "freeze") {
			t.Errorf("a strategy without freezes shows a count: %q", l)
		}
	}
}

func TestOldStateFileLoadsWithoutFreezeCounts(t *testing.T) {
	resetKnownStrategies()
	defer resetKnownStrategies()
	now := time.Now()
	day := ratingDayOf(now)
	path := filepath.Join(t.TempDir(), "state.json")
	old := `{"ratings":{"n":{"split:2":[[` + strconv.Itoa(int(day)) + `,4,2]]}}}`
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	knownStrategies.Lock()
	loadKnownLocked(path)
	r := rateBuckets("split:2", knownStrategies.ratings["n"]["split:2"], day)
	knownStrategies.Unlock()
	if r.OK != 4 || r.Fail != 2 || r.Freeze != 0 {
		t.Fatalf("ok=%d fail=%d freeze=%d", r.OK, r.Fail, r.Freeze)
	}
}

func TestResetStrategiesClearsThisNetworkOnly(t *testing.T) {
	resetKnownStrategies()
	defer resetKnownStrategies()
	now := time.Now() // the saved state expires by real time
	path := filepath.Join(t.TempDir(), "state.json")
	cfg := Config{Operator: "here", StateFile: path}
	tun := memoryTunnel(cfg, &now)
	tun.sites = nil
	tun.strategies = ratingList("a", "b")
	mine, theirs := tun.ratingNetwork(), "feedfacefeedfacefeedface"
	record(path, mine, "b", 8, 0, now)
	record(path, mine, "a", 0, 8, now)
	record(path, theirs, "b", 3, 1, now)
	rememberStrategy(cfg, "b")
	rememberStrategy(Config{Operator: "elsewhere", StateFile: path}, "a")
	rememberHold(cfg, "route:r1", savedHold{Until: now.Add(10 * time.Minute), Step: 2, At: now}, now)
	tun.strategy = &strategy{name: "b"}
	tun.ways[RouteSmart] = way{dial: func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("x") }}
	tun.mu.Lock()
	if got := ratingNames(tun.orderedStrategiesLocked(now)); got != "b a" {
		t.Fatalf("before the reset: %q", got)
	}
	tun.mu.Unlock()

	if label := tun.ResetStrategies(); label != mine[:8] {
		t.Fatalf("label %q", label)
	}
	if tun.strategy != nil || tun.ways[RouteSmart].dial != nil {
		t.Fatal("the router kept its current strategy")
	}

	knownStrategies.Lock()
	_, hasMine := knownStrategies.ratings[mine]
	_, hasTheirs := knownStrategies.ratings[theirs]
	_, remembered := knownStrategies.m[networkKey(cfg)]
	_, otherRemembered := knownStrategies.m[networkKey(Config{Operator: "elsewhere"})]
	holds := len(knownStrategies.holds[networkKey(cfg)])
	knownStrategies.Unlock()
	if hasMine || !hasTheirs || remembered || !otherRemembered || holds != 1 {
		t.Fatalf("ratings %v/%v remembered %v/%v holds %d", hasMine, hasTheirs, remembered, otherRemembered, holds)
	}
	tun.mu.Lock()
	if got := ratingNames(tun.orderedStrategiesLocked(now)); got != "a b" {
		t.Fatalf("the order did not return to the default: %q", got)
	}
	tun.mu.Unlock()
	if rep := tun.strategyReport(now); rep == nil || len(rep.Networks) != 1 || rep.Networks[0].Current {
		t.Fatalf("report after the reset: %+v", rep)
	}
	flushKnownState(path)
	raw, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(raw), `"`+mine+`":{"a"`) || strings.Contains(string(raw), `"`+mine+`":{"b"`) || !strings.Contains(string(raw), theirs) {
		t.Fatalf("state file after the reset: %v %s", err, raw)
	}
	n := 0
	for _, l := range tun.log.last(30) {
		if l.Msg == "strategies reset for this network" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d log lines", n)
	}
}

func TestSmartOffUsesNoStrategy(t *testing.T) {
	resetKnownStrategies()
	defer resetKnownStrategies()
	path := filepath.Join(t.TempDir(), "state.json")
	cfg := Config{Mode: ModeOff, StateFile: path, Operator: "x"}
	rememberStrategy(cfg, "split:2")
	on, err := Start(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer on.Close()
	if len(on.strategies) == 0 || on.strategy == nil {
		t.Fatalf("control: strategies %d, known %v", len(on.strategies), on.strategy)
	}
	cfg.SmartOff = true
	off, err := Start(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer off.Close()
	off.mu.Lock()
	n, known, listed := len(off.strategies), off.strategy, off.siteStrategiesLocked()
	smartWay := off.ways[RouteSmart].dial
	off.mu.Unlock()
	if n != 0 || known != nil || len(listed) != 0 || smartWay != nil {
		t.Fatalf("smart off: strategies %d known %v listed %d way %v", n, known, len(listed), smartWay != nil)
	}
	if st := off.Status(0); !st.SmartOff || st.SmartStrategies != "disabled by user" || on.Status(0).SmartOff || on.Status(0).SmartStrategies != "" {
		t.Fatal("status does not show the switch")
	}
	if got := ratingNames(off.appOrder()); got != "" {
		t.Fatalf("app order %q", got)
	}
}

func TestSmartOffSiteDialsOnlyTheRoutePool(t *testing.T) {
	resetKnownStrategies()
	defer resetKnownStrategies()
	var direct, tunnel atomic.Int32
	blocked := func(ctr *atomic.Int32) dialFunc {
		return func(context.Context, string, string) (net.Conn, error) {
			ctr.Add(1)
			return nil, errors.New("blocked")
		}
	}
	tt, err := Start(Config{Mode: ModeAuto, SmartOff: true, Sites: testSites, StateFile: filepath.Join(t.TempDir(), "state.json"), Operator: "x"})
	if err != nil {
		t.Fatal(err)
	}
	defer tt.Close()
	tt.siteDNS = fakeSiteDNS(nil, nil)
	tt.mu.Lock()
	tt.ways[RouteDirect] = way{blocked(&direct), time.Second}
	tt.ways[RouteTunnel] = way{blocked(&tunnel), time.Second}
	tt.mu.Unlock()
	_, _, tried, _ := tt.dialSite(tt.sites.match("example.org"), "93.184.216.34:443")
	if slices.Contains(tried, RouteSmart) || tunnel.Load() != 0 {
		t.Fatalf("smart site with smart off: tried %v, tunnel dials %d", tried, tunnel.Load())
	}
	_, _, tried, _ = tt.dialSite(tt.sites.match("example.net"), "93.184.216.34:443")
	if slices.Contains(tried, RouteSmart) || !slices.Contains(tried, RouteTunnel) || tunnel.Load() == 0 {
		t.Fatalf("tunnel site with smart off: tried %v, tunnel dials %d", tried, tunnel.Load())
	}
}

// The real path: a smart connection answers, then freezes inside a record.
func TestRealFreezeCancelsItsSuccess(t *testing.T) {
	resetKnownStrategies()
	defer resetKnownStrategies()
	shortFreeze(t)
	var closed atomic.Bool
	tt := newBrowserTunnel(t, testSites, failDialer(new(atomic.Int32)), echoDialer("t:", new(atomic.Int32)))
	tt.strategies = []strategy{{"tlsfrag:1", frozenServer(16<<10+700, 4096, &closed)}}
	c, rep := browserSocks(t, tt, "example.org", nil)
	if rep != 0 {
		t.Fatal(rep)
	}
	c.Write([]byte("GET / first"))
	io.ReadAll(c)
	waitFor(t, closed.Load)
	waitFor(t, func() bool { return freezeRate(tt, "tlsfrag:1", time.Now()).Freeze == 1 })
	if r := freezeRate(tt, "tlsfrag:1", time.Now()); r.OK != 0 || r.Fail != 1 {
		t.Fatalf("ok=%d fail=%d freeze=%d, want 0 1 1", r.OK, r.Fail, r.Freeze)
	}
}

func TestFreezeCapSurvivesNetworkChanges(t *testing.T) {
	resetKnownStrategies()
	defer resetKnownStrategies()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	tun := newBrowserTunnel(t, testSites, failDialer(new(atomic.Int32)), echoDialer("t:", new(atomic.Int32)))
	tun.now = func() time.Time { return now }
	entry := tun.sites.match("example.org")
	for range 10 {
		frozenRelay(tun, entry, siteWay{RouteSmart, "tlsfrag:1"})
		tun.NetworkChanged()
	}
	if r := freezeRate(tun, "tlsfrag:1", now); r.Freeze != ratingFreezeCap {
		t.Fatalf("freeze=%d, want %d", r.Freeze, ratingFreezeCap)
	}
}
