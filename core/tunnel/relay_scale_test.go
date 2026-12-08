package tunnel

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// churnResult is what one simulated run of relay-name churn measured.
type churnResult struct {
	probesPerMinute []int
	maxGroups       int
	evictions       int
	evictionsPerMin []int
	lines           []Event
}

// churnTunnel is a tunnel with a fake clock and a counting probe, limits as given.
func churnTunnel(t *testing.T, limit, budget int, clock *time.Time, probes *atomic.Int32) *Tunnel {
	t.Helper()
	tt := &Tunnel{
		mode: ModeAuto, log: newEventLog(1000), kick: make(chan struct{}, 1),
		conns:    map[*tracked]struct{}{},
		relays:   map[string]*group{},
		telegram: newGroup("telegram", kindTelegram, RouteDirect),
		other:    newGroup("other", kindOther, RouteDirect),
		probeTLS: func(context.Context, string, string) error { probes.Add(1); return nil },
		probeMT:  func(context.Context, string) error { return nil },
		now:      func() time.Time { return *clock },

		groupLimit: limit, probeBudget: budget,
	}
	tt.ctx, tt.cancel = context.WithCancel(context.Background())
	t.Cleanup(func() { tt.cancel(); tt.wg.Wait() })
	return tt
}

// runChurn simulates minutes of traffic: a new host name every 2 s out of
// names distinct ones (so every use of a name finds it evicted), mail relays
// with open connections that are used every round, and one monitor round
// every minProbeGap, the fastest the monitor runs.
func runChurn(t *testing.T, limit, budget, names, minutes int) churnResult {
	t.Helper()
	clock := time.Unix(1_800_000_000, 0)
	var probes atomic.Int32
	tt := churnTunnel(t, limit, budget, &clock, &probes)
	const mail = 5
	for i := range mail {
		g := tt.testGroup(fmt.Sprintf("mail%d.example.org:993", i))
		tt.mu.Lock()
		tt.conns[&tracked{group: g}] = struct{}{}
		tt.mu.Unlock()
	}
	var res churnResult
	steps := minutes * 30
	prevEvict, prevProbes := 0, 0
	for step := 1; step <= steps; step++ {
		clock = clock.Add(2 * time.Second)
		tt.testGroup(fmt.Sprintf("host%d.example.org:443", step%names))
		if step%5 == 0 {
			for i := range mail {
				tt.testGroup(fmt.Sprintf("mail%d.example.org:993", i))
			}
			tt.check()
		}
		tt.mu.Lock()
		res.maxGroups = max(res.maxGroups, len(tt.relays))
		tt.mu.Unlock()
		if step%30 == 0 {
			res.probesPerMinute = append(res.probesPerMinute, int(probes.Load())-prevProbes)
			res.evictionsPerMin = append(res.evictionsPerMin, tt.evictions-prevEvict)
			prevProbes, prevEvict = int(probes.Load()), tt.evictions
		}
	}
	res.evictions = tt.evictions
	for _, e := range tt.log.last(1000) {
		if strings.HasPrefix(e.Msg, "relay group evicted:") {
			res.lines = append(res.lines, e)
		}
	}
	tt.mu.Lock()
	defer tt.mu.Unlock()
	for i := range mail {
		if tt.relays[fmt.Sprintf("mail%d.example.org", i)] == nil {
			t.Errorf("mail relay %d with a connection was evicted", i)
		}
	}
	return res
}

func maxOf(v []int) int {
	m := 0
	for _, x := range v {
		m = max(m, x)
	}
	return m
}

func TestRelayScaleChurn(t *testing.T) {
	before := runtime.NumGoroutine()
	// Before: the old limit, every group probed every round.
	old := runChurn(t, 8, 1000, 80, 5)
	// Limit 32 without a budget: what raising the constant alone would cost.
	raised := runChurn(t, 32, 1000, 80, 5)
	// After: limit 32 and the probe budget.
	now := runChurn(t, 0, 0, 80, 5)
	t.Logf("probes/min  limit 8, no budget:  %v (max %d)", old.probesPerMinute, maxOf(old.probesPerMinute))
	t.Logf("probes/min  limit 32, no budget: %v (max %d)", raised.probesPerMinute, maxOf(raised.probesPerMinute))
	t.Logf("probes/min  limit 32, budget 8:  %v (max %d)", now.probesPerMinute, maxOf(now.probesPerMinute))
	t.Logf("evictions/min %v, log lines %d, groups max %d", now.evictionsPerMin, len(now.lines), now.maxGroups)

	budget := 6 * maxRelayProbes // rounds are minProbeGap apart
	if got := maxOf(now.probesPerMinute); got > budget {
		t.Errorf("%d relay probes in a minute, budget %d", got, budget)
	}
	if got := maxOf(raised.probesPerMinute); got <= budget {
		t.Errorf("without a budget the run made only %d probes a minute: the test does not exercise the budget", got)
	}
	if now.maxGroups > maxRelayGroups {
		t.Errorf("%d relay groups, limit %d", now.maxGroups, maxRelayGroups)
	}
	if got := maxOf(now.evictionsPerMin); got > 30 {
		t.Errorf("%d evictions in a minute, one new name every 2 s allows 30", got)
	}
	if len(now.lines) == 0 || len(now.lines) > 5 {
		t.Errorf("%d eviction log lines in 5 minutes, want 1 to 5", len(now.lines))
	}
	for i := 1; i < len(now.lines); i++ {
		if now.lines[i].Time.Sub(now.lines[i-1].Time) < evictLogGap {
			t.Errorf("eviction lines %v apart", now.lines[i].Time.Sub(now.lines[i-1].Time))
		}
	}
	var final int
	for i := len(now.lines) - 1; i >= 0; i-- {
		final += parseSince(t, now.lines[i].Msg)
	}
	if final > now.evictions {
		t.Errorf("log lines count %d evictions, only %d happened", final, now.evictions)
	}
	if old.evictions <= now.evictions {
		t.Errorf("evictions: limit 8 %d, limit 32 %d", old.evictions, now.evictions)
	}
	var after int
	for range 20 {
		if after = runtime.NumGoroutine(); after <= before {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if after > before {
		t.Errorf("goroutines %d before, %d after", before, after)
	}
}

func parseSince(t *testing.T, msg string) int {
	t.Helper()
	var name string
	var groups, n int
	if _, err := fmt.Sscanf(msg, "relay group evicted: %s %d groups (%d evicted since the last line)", &name, &groups, &n); err != nil {
		t.Fatalf("line %q: %v", msg, err)
	}
	return n
}

func TestRelayGroupsInUseAreNotEvicted(t *testing.T) {
	clock := time.Unix(1_800_000_000, 0)
	var probes atomic.Int32
	tt := churnTunnel(t, 0, 0, &clock, &probes)
	const n = maxRelayGroups + 20
	for i := range n {
		clock = clock.Add(time.Second)
		g := tt.testGroup(fmt.Sprintf("r%d.example.org:993", i))
		tt.mu.Lock()
		tt.conns[&tracked{group: g}] = struct{}{}
		tt.mu.Unlock()
	}
	tt.mu.Lock()
	defer tt.mu.Unlock()
	if len(tt.relays) != n || tt.evictions != 0 {
		t.Fatalf("%d groups, %d evictions: groups with connections must stay", len(tt.relays), tt.evictions)
	}
}

func TestRelayProbeBudgetPriority(t *testing.T) {
	clock := time.Unix(1_800_000_000, 0)
	var probes atomic.Int32
	tt := churnTunnel(t, 100, 0, &clock, &probes) // no eviction: pick among all 40
	tt.testGroup("pinned.example.org:993")
	tt.mu.Lock()
	tt.relays["pinned.example.org"].pinned = true
	tt.mu.Unlock()
	for i := range 40 {
		clock = clock.Add(time.Second)
		g := tt.testGroup(fmt.Sprintf("r%02d.example.org:443", i))
		tt.mu.Lock()
		g.lastProbe = clock // all probed recently, r00 longest ago
		switch {
		case i >= 30 && i < 34:
			g.route = RouteTunnel // trouble
		case i == 39:
			tt.conns[&tracked{group: g}] = struct{}{} // in use
		}
		tt.mu.Unlock()
	}
	tt.mu.Lock()
	got := tt.limitRelayProbesLocked(tt.groupsLocked())
	tt.mu.Unlock()
	names := map[string]bool{}
	relays := 0
	for _, g := range got {
		names[g.name] = true
		if g.kind == kindRelay {
			relays++
		}
	}
	if relays != maxRelayProbes+1 { // the budget and the pinned group
		t.Fatalf("%d relay groups probed, want %d", relays, maxRelayProbes+1)
	}
	want := []string{"pinned.example.org", "r30.example.org", "r31.example.org", "r32.example.org",
		"r33.example.org", "r39.example.org", // trouble, then in use
		"r00.example.org", "r01.example.org", "r02.example.org"} // least recently probed
	for _, n := range want {
		if !names[n] {
			t.Errorf("%s not probed, got %v", n, names)
		}
	}
	if !names["telegram"] || !names["other"] {
		t.Error("non-relay groups must not count against the budget")
	}
}

func TestFirstRelayBurstProbesWithinBudget(t *testing.T) {
	tt := firstProbeTunnel(t)
	var calls atomic.Int32
	tt.probeTLS = func(context.Context, string, string) error { calls.Add(1); return nil }
	for i := range maxRelayGroups {
		tt.testGroup(fmt.Sprintf("r%d.example.org:443", i))
	}
	tt.check()
	if got := calls.Load(); got != maxRelayProbes {
		t.Fatalf("probe calls = %d, want the budget %d", got, maxRelayProbes)
	}
	for range maxRelayGroups/maxRelayProbes - 1 {
		tt.check()
	}
	if got := calls.Load(); got != maxRelayGroups {
		t.Fatalf("probe calls after all rounds = %d, want %d", got, maxRelayGroups)
	}
	tt.mu.Lock()
	defer tt.mu.Unlock()
	for _, g := range tt.relays {
		if g.lastProbe.IsZero() {
			t.Errorf("%s not probed after four rounds: unprobed groups must go first", g.name)
		}
	}
}
