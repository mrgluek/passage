package tunnel

import (
	"strings"
	"testing"
	"time"
)

func burstLog(p *routePool) int {
	n := 0
	for _, e := range p.log.last(100) {
		if strings.Contains(e.Msg, "late burst: would demote") {
			n++
		}
	}
	return n
}

func TestLateBurstShadow(t *testing.T) {
	cases := []struct {
		name   string
		gaps   []time.Duration // time before each late stall
		counts int
	}{
		{"below threshold", []time.Duration{0, time.Second, time.Second}, 0},
		{"threshold", []time.Duration{0, time.Second, time.Second, time.Second}, 1},
		{"window expiry", []time.Duration{0, time.Minute, time.Minute, time.Minute, time.Minute}, 0},
		{"rate limited", []time.Duration{0, time.Second, time.Second, time.Second, time.Second, time.Second, time.Second, time.Second, time.Second}, 1},
		{"after rate limit", []time.Duration{0, time.Second, time.Second, time.Second, lateBurstLogEvery, time.Second, time.Second, time.Second}, 2},
	}
	for _, tc := range cases {
		now := time.Unix(1000, 0)
		p := lateReopenPool(&now)
		for _, g := range tc.gaps {
			now = now.Add(g)
			lateClose1(p, 0, "example.org:443")
		}
		if got := burstLog(p); got != tc.counts {
			t.Errorf("%s: %d log lines, want %d", tc.name, got, tc.counts)
		}
		got := 0
		if r := p.snapshotRecentForTest(0); r != nil {
			got = r.LateBurstWouldDemote
		}
		if got != tc.counts {
			t.Errorf("%s: counter %d, want %d", tc.name, got, tc.counts)
		}
		if r := p.snapshotRecentForTest(1); r != nil {
			t.Errorf("%s: other route has stats %+v", tc.name, r)
		}
	}
}

func TestLateBurstLeavesOrderUnchanged(t *testing.T) {
	if lateBurstAct {
		t.Fatal("lateBurstAct must stay false")
	}
	now := time.Unix(1000, 0)
	p := lateReopenPool(&now)
	for range lateBurstCount {
		lateClose1(p, 0, "example.org:443")
	}
	p.mu.Lock()
	demoted := p.demotedLocked(0, now)
	p.mu.Unlock()
	if demoted || len(p.demoted) != 0 {
		t.Fatal("route demoted in shadow mode")
	}
}

func TestLateBurstBackgroundAndFirstStallIgnored(t *testing.T) {
	now := time.Unix(1000, 0)
	p := lateReopenPool(&now)
	for range 2 * lateBurstCount {
		(&poolConn{pool: p, index: 0, address: "a.example.org:443"}).feedback(true, false)
		(&poolConn{pool: p, index: 0, address: "b.example.org:443", recordStats: true}).feedback(true, true)
	}
	if burstLog(p) != 0 {
		t.Fatal("burst from background or first-reply stalls")
	}
}
