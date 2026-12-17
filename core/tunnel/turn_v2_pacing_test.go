package tunnel

import (
	"context"
	"encoding/json"
	"fmt"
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

// regWait is the wait after the latest failed attempt.
func regWait(g *guestProvider) time.Duration {
	at := g.regAt
	if g.regNetFails > 0 && g.regNetAt.After(at) {
		at = g.regNetAt
	}
	return g.registerNext().Sub(at)
}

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
	// A new network each time clears the no-reply floor, so only the hourly
	// flow cap is left to stop the attempts.
	dir := t.TempDir()
	clock := newFakeClock()
	total := 0
	var last error
	for i := range guestFlowsPerHour + 3 {
		g, _, mode, enrol := pacingGuest(t, dir, fmt.Sprintf("net%05d", i))
		g.now = clock.Now
		mode.Store(modeNoReply)
		_, last = g.Fetch(context.Background())
		total += int(enrol.Load())
		clock.Advance(time.Minute)
	}
	if total != guestFlowsPerHour {
		t.Fatalf("%d attempts in an hour", total)
	}
	if class, _ := providerClassOf(last); class != classPaced {
		t.Fatalf("last: %v", last)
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

// A no-reply attempt after a service failure's wait has passed waits only the
// network floor, also on another network.
func TestGuestNoReplyAfterServiceWait(t *testing.T) {
	dir := t.TempDir()
	g, clock, mode, _ := pacingGuest(t, dir, "aaaaaaaa")
	mode.Store(mode503)
	for _, wait := range []time.Duration{30 * time.Minute, time.Hour, 2 * time.Hour, 4 * time.Hour, 6 * time.Hour} {
		g.Fetch(context.Background())
		clock.Advance(wait + time.Minute)
	}
	if g.regFails != 5 || g.registerPaced(clock.Now()) {
		t.Fatalf("fails %d, paced %v", g.regFails, g.registerPaced(clock.Now()))
	}
	mode.Store(modeNoReply)
	g.Fetch(context.Background())
	if next := g.registerNext().Sub(clock.Now()); next > guestNetFloor {
		t.Fatalf("next try in %v", next)
	}
	other, _, _, _ := pacingGuest(t, dir, "bbbbbbbb")
	other.loadState(clock.Now())
	if other.regFails != 5 || other.regNetFails != 0 || other.registerPaced(clock.Now()) {
		t.Fatalf("other network: fails %d/%d, paced %v", other.regFails, other.regNetFails, other.registerPaced(clock.Now()))
	}
	same, _, _, _ := pacingGuest(t, dir, "aaaaaaaa")
	same.loadState(clock.Now())
	if next := same.registerNext().Sub(clock.Now()); next <= 0 || next > guestNetFloor {
		t.Fatalf("same network: next try in %v", next)
	}
}

// The logged pause names the later of the provider's own pacing and the
// manager's backoff, as the report does.
func TestCredManagerPacedLineUsesBackoff(t *testing.T) {
	g, clock, mode, _ := pacingGuest(t, "", "")
	mode.Store(modeNoReply)
	var lines []string
	m := newCredManager(g, func(s string) { lines = append(lines, s) })
	m.now = clock.Now
	m.Get(context.Background()) // no reply: registration waits 5 min
	clock.Advance(4 * time.Minute)
	m.mu.Lock()
	m.until, m.failures = time.Time{}, 4
	m.mu.Unlock()
	lines = nil
	m.Get(context.Background()) // paced; the manager now waits 4 to 5 min
	what, next := m.Paced()
	want := "relay provider paced (" + pacedText(what, next) + ")"
	if len(lines) != 1 || lines[0] != want {
		t.Fatalf("lines %q, want %q", lines, want)
	}
}

func TestGuestStateLoadsOldNoReplyFile(t *testing.T) {
	dir := t.TempDir()
	g, clock, _, _ := pacingGuest(t, dir, "aaaaaaaa")
	at := clock.Now().Add(-time.Minute)
	old, _ := json.Marshal(map[string]any{"reg_at": at.Unix(), "reg_net_fails": 2, "net": "aaaaaaaa"})
	if err := os.WriteFile(g.statePath(), old, 0o600); err != nil {
		t.Fatal(err)
	}
	g.loadState(clock.Now())
	if g.regNetFails != 2 || !g.registerNext().Equal(time.Unix(at.Unix(), 0).Add(2*guestNetFloor)) {
		t.Fatalf("fails %d, next %v", g.regNetFails, g.registerNext().Sub(clock.Now()))
	}
}
