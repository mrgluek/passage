package tunnel

import (
	"context"
	"testing"
	"time"
)

// The report says how long after the first rejection the network last
// changed, whether the host reported it or the router restarted on another.
func TestGuestReportNetworkChangeAgainstFirstRejection(t *testing.T) {
	f := newFakeCallService(t)
	clock := newFakeClock()
	dir := t.TempDir()
	build := func(resolver string) (*routePool, *guestProvider) {
		pool, g := guestRoutes(t, f, dir, clock, []string{resolver}, f.cfgNoTTL())
		g[0].born = clock.Now()
		return pool, g[0]
	}
	change := func(p map[string]any) any { return p["net_change_after_reject_s"] }
	pool, g := build("192.0.2.53")
	if p := providerReport(t, pool, 0); change(p) != nil {
		t.Fatalf("no rejection yet: %v", p)
	}
	f.mu.Lock()
	f.validGuest = map[string]bool{}
	f.mu.Unlock()
	clock.Advance(time.Hour)
	providerReport(t, pool, 0) // the first rejection
	clock.Advance(10 * time.Minute)
	g.noteNetworkChange()
	if p := providerReport(t, pool, 0); change(p) != 600.0 {
		t.Fatalf("after a reported change: %v", p)
	}
	// A router on another network, later: both times come from the file.
	pool.Close()
	clock.Advance(10 * time.Minute)
	pool, _ = build("198.51.100.53")
	if p := providerReport(t, pool, 0); change(p).(float64) < 1200 || change(p).(float64) > 1210 {
		t.Fatalf("after a restart elsewhere: %v", p)
	}
	// A change before the first rejection is negative.
	other := t.TempDir()
	pool2, g2 := guestRoutes(t, f, other, clock, nil, f.cfgNoTTL())
	g2[0].noteNetworkChange()
	if _, err := g2[0].Fetch(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.validGuest = map[string]bool{}
	f.mu.Unlock()
	clock.Advance(5 * time.Minute)
	if p := providerReport(t, pool2, 0); change(p).(float64) > -300 {
		t.Fatalf("before the rejection: %v", p)
	}
}
