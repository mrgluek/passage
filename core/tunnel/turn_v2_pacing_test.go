package tunnel

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	modeOK = iota
	modeNoReply
	mode503
	mode403
)

// pacingGuest is a guest provider whose registration step answers by mode.
func pacingGuest(t *testing.T, dir, network string) (*guestProvider, *fakeClock, *atomic.Int32, *atomic.Int32) {
	t.Helper()
	f := newFakeCallService(t)
	var mode, enrol atomic.Int32
	h := f.srv.Config.Handler
	f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/enrol" {
			enrol.Add(1)
			switch mode.Load() {
			case modeNoReply:
				panic(http.ErrAbortHandler)
			case mode503:
				http.Error(w, "down", 503)
				return
			case mode403:
				http.Error(w, "no", 403)
				return
			}
		}
		h.ServeHTTP(w, r)
	})
	g, err := newGuestProvider(f.cfgNoTTL(), TURNV2Options{Dir: dir, Network: network})
	if err != nil {
		t.Fatal(err)
	}
	clock := newFakeClock()
	g.client, g.now, g.sleep = f.srv.Client(), clock.Now, func(_ context.Context, d time.Duration) error { clock.Advance(d); return nil }
	return g, clock, &mode, &enrol
}

func regWait(g *guestProvider) time.Duration { return g.registerNext().Sub(g.regAt) }

func TestGuestRegisterTransportFailShortBackoff(t *testing.T) {
	g, clock, mode, _ := pacingGuest(t, "", "")
	mode.Store(modeNoReply)
	for i, want := range []time.Duration{5, 10, 20, 30, 30, 30} {
		if _, err := g.Fetch(context.Background()); err == nil {
			t.Fatal("worked")
		}
		if got := regWait(g); got != want*time.Minute || g.regFails != 0 || g.regNetFails != i+1 {
			t.Fatalf("attempt %d: wait %v, fails %d/%d", i+1, got, g.regFails, g.regNetFails)
		}
		clock.Advance(31 * time.Minute)
	}
}

func TestGuestRegisterServiceFailKeepsLongBackoff(t *testing.T) {
	for name, m := range map[string]int32{"503": mode503, "403": mode403} {
		t.Run(name, func(t *testing.T) {
			g, clock, mode, _ := pacingGuest(t, "", "")
			mode.Store(m)
			for _, want := range []time.Duration{30 * time.Minute, time.Hour, 2 * time.Hour, 4 * time.Hour, 6 * time.Hour, 6 * time.Hour} {
				if _, err := g.Fetch(context.Background()); err == nil {
					t.Fatal("worked")
				}
				if got := regWait(g); got != want || g.regNetFails != 0 {
					t.Fatalf("wait %v, want %v", got, want)
				}
				clock.Advance(want + time.Second)
			}
		})
	}
}

func TestGuestRegisterNetworkChangeResetsTransportOnly(t *testing.T) {
	dir := t.TempDir()
	g, clock, mode, enrol := pacingGuest(t, dir, "aaaaaaaa11")
	mode.Store(mode503)
	g.Fetch(context.Background())
	clock.Advance(31 * time.Minute)
	mode.Store(modeNoReply)
	g.Fetch(context.Background())
	g.Fetch(context.Background()) // paced: not an attempt
	if g.regFails != 1 || g.regNetFails != 1 {
		t.Fatalf("fails %d/%d", g.regFails, g.regNetFails)
	}
	// The same network keeps both; another one clears the transport part.
	same, _, _, _ := pacingGuest(t, dir, "aaaaaaaa22")
	same.now = clock.Now
	same.loadState(clock.Now())
	if same.regFails != 1 || same.regNetFails != 1 {
		t.Fatalf("same network: %d/%d", same.regFails, same.regNetFails)
	}
	other, _, _, _ := pacingGuest(t, dir, "bbbbbbbb")
	other.loadState(clock.Now())
	if other.regFails != 1 || other.regNetFails != 0 {
		t.Fatalf("other network: %d/%d", other.regFails, other.regNetFails)
	}
	_ = enrol
}

func TestGuestRegisterCancelNotCounted(t *testing.T) {
	g, _, _, enrol := pacingGuest(t, "", "")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := g.Fetch(ctx); err == nil {
		t.Fatal("worked")
	}
	if g.regFails != 0 || g.regNetFails != 0 || !g.regAt.IsZero() || g.registerPaced(g.now()) {
		t.Fatalf("counted: %d/%d", g.regFails, g.regNetFails)
	}
	if _, err := g.Fetch(context.Background()); err != nil || enrol.Load() == 0 {
		t.Fatal(err)
	}
}

func TestGuestStateLoadsOldFile(t *testing.T) {
	dir := t.TempDir()
	g, clock, _, _ := pacingGuest(t, dir, "aaaaaaaa")
	old, _ := json.Marshal(map[string]any{"reg_at": clock.Now().Add(-time.Minute).Unix(), "reg_fails": 3})
	if err := os.WriteFile(g.statePath(), old, 0o600); err != nil {
		t.Fatal(err)
	}
	g.loadState(clock.Now())
	if g.regFails != 3 || g.regNetFails != 0 || regWait(g) != 2*time.Hour {
		t.Fatalf("fails %d/%d wait %v", g.regFails, g.regNetFails, regWait(g))
	}
}

func TestGuestFlowCapStillApplies(t *testing.T) {
	g, clock, mode, enrol := pacingGuest(t, "", "")
	mode.Store(modeNoReply)
	for range 40 {
		g.Fetch(context.Background())
		clock.Advance(6 * time.Minute) // the network floor passes each time at the cap of 30 min
	}
	// 40 attempts in 4 hours: at most the flows cap per hour, and the floors.
	if n := enrol.Load(); n > 4*guestFlowsPerHour {
		t.Fatalf("%d attempts in 4 hours", n)
	}
	for range 10 {
		g.Fetch(context.Background())
	}
}

func TestGuestPacedReasonRegistration(t *testing.T) {
	g, clock, mode, _ := pacingGuest(t, "", "")
	if what, _ := g.paced(clock.Now()); what != "" {
		t.Fatal(what)
	}
	mode.Store(mode503)
	g.Fetch(context.Background())
	what, next := g.paced(clock.Now())
	if what != "registration" || next.Sub(clock.Now()) != guestRegisterFloor {
		t.Fatalf("%q in %v", what, next.Sub(clock.Now()))
	}
	clock.Advance(guestRegisterFloor)
	if what, _ := g.paced(clock.Now()); what != "" {
		t.Fatal(what)
	}
}

func TestGuestPacedReasonFlows(t *testing.T) {
	g, clock, _, _ := pacingGuest(t, "", "")
	start := clock.Now()
	for range guestFlowsPerHour {
		if _, err := g.Fetch(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	what, next := g.paced(clock.Now())
	if what != "flows" || next.Before(start.Add(time.Hour)) || next.After(clock.Now().Add(time.Hour)) {
		t.Fatalf("%q until +%v", what, next.Sub(start))
	}
}

func TestCredManagerPacedLine(t *testing.T) {
	g, clock, mode, _ := pacingGuest(t, "", "")
	mode.Store(mode503)
	var lines []string
	m := newCredManager(g, func(s string) { lines = append(lines, s) })
	m.now = clock.Now
	m.Get(context.Background()) // fails: the service is down
	m.mu.Lock()
	m.until = time.Time{}
	m.mu.Unlock()
	m.Get(context.Background()) // paced by the registration floor
	if what, next := m.Paced(); what != "registration" || next < 29*time.Minute || next > 31*time.Minute {
		t.Fatalf("%q %v", what, next)
	}
	found := false
	for _, l := range lines {
		if strings.HasPrefix(l, "relay provider paced (registration, next try in ") && strings.HasSuffix(l, " min)") {
			found = true
		}
	}
	if !found {
		t.Fatalf("lines %q", lines)
	}
}

func TestTURNSnapshotPacedNext(t *testing.T) {
	g, clock, mode, _ := pacingGuest(t, "", "")
	mode.Store(mode503)
	m := newCredManager(g, nil)
	m.now = clock.Now
	m.Get(context.Background())
	m.mu.Lock()
	m.until = time.Time{}
	m.mu.Unlock()
	m.Get(context.Background())
	v := &turnV2{entries: []*turnV2Entry{{kind: "service-guest", creds: m}}}
	s := v.snapshot("r", clock.Now())
	p := s.Providers[0]
	if p.Paced != "registration" || p.NextS < 29*60 || p.NextS > 31*60 || !strings.Contains(s.Line, "(registration, next try in ") {
		t.Fatalf("%+v\n%s", p, s.Line)
	}
	raw, _ := json.Marshal(p)
	if !strings.Contains(string(raw), `"paced":"registration"`) || !strings.Contains(string(raw), `"next_s"`) {
		t.Fatal(string(raw))
	}
}
