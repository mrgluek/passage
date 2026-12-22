package tunnel

import (
	"context"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mrgluek/passage/core/internal/mpath"
)

// Unchanged credentials after a rejection are not a new generation: one relay
// of several that answers 401 must not make every path be replaced.
func TestUnchangedCredentialsAfterInvalidateKeepTheGeneration(t *testing.T) {
	p := &staticProvider{relays: []string{"turn:192.0.2.1:3478"}, username: "u", password: "p"}
	m := newCredManager(p, nil)
	_, gen, err := m.Get(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		m.Invalidate(gen)
		if _, g, err := m.Get(context.Background()); err != nil || g != gen {
			t.Fatalf("generation %d after %d: %v", g, gen, err)
		}
	}
}

// A new path the exit never answers is given up and the working one stays.
func TestReplaceKeepsTheOldPathWhenTheNewOneIsNotConfirmed(t *testing.T) {
	old := pathConfirmWait
	pathConfirmWait = 400 * time.Millisecond
	defer func() { pathConfirmWait = old }()
	env := v2Fixture(t, v2Opts{provs: []v2Prov{{paths: 1}}, exit: TURNExitV2Options{MaxPathsPerSession: 1}})
	v := env.client.turnV2
	e := v.entries[0]
	env.dial(t)
	sess := v.cur.Load()
	waitUntil(t, 5*time.Second, func() bool { return sess.count(e) == 1 })
	l := sess.list()[0]
	waitUntil(t, 5*time.Second, func() bool {
		for _, ps := range sess.conn.Stats().Paths {
			if ps.Confirmed {
				return true
			}
		}
		return false
	})
	done := make(chan struct{})
	go func() { sess.replace(l, false); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("replace did not return")
	}
	if l.dropped.Load() {
		t.Fatal("the working path was dropped for one the exit never answered")
	}
	if ls := sess.list(); len(ls) != 1 || ls[0] != l {
		t.Fatalf("%d paths after the failed replacement", len(ls))
	}
	if l.retiring.Load() {
		t.Fatal("the old path is still marked as retiring")
	}
}

func TestFlowCapCoversTheCacheRhythm(t *testing.T) {
	for _, min := range []int{2, 3, 5, 11, 12, 13, 14, 15, 20, 30, 60} {
		life := time.Duration(min) * time.Minute
		need := 90*time.Minute/life + 1 // flows in an hour at one per two thirds of a lifetime, rounded up
		if got := flowCap(life); time.Duration(got) < need && got < 60 {
			t.Errorf("%d min: cap %d, need %d", min, got, need)
		}
	}
	if flowCap(time.Hour) != extFlowsPerHour {
		t.Fatalf("cap %d for a long lifetime", flowCap(time.Hour))
	}
}

func TestExtServicesMediumLifetimesKeepCredentialsLive(t *testing.T) {
	for _, life := range []time.Duration{12 * time.Minute, 14 * time.Minute, 20 * time.Minute} {
		f := newFakeConference(t)
		f.ttl = life
		var off atomic.Int64
		base := time.Now()
		clock := func() time.Time { return base.Add(time.Duration(off.Load())) }
		f.clock = clock
		p := f.provider(nil)
		p.now, p.floor = clock, 0
		m := newCredManager(p, nil)
		m.now = clock
		dead := 0
		for range 240 {
			off.Add(int64(30 * time.Second))
			if c, _, err := m.Renew(context.Background()); err != nil || !c.Expires.After(clock()) {
				dead++
			}
		}
		if dead > 2 {
			t.Errorf("%v: %d of 240 Gets without live credentials", life, dead)
		}
	}
}

func TestGuestLifetimeIsBounded(t *testing.T) {
	for name, tc := range map[string]struct {
		ttl      int
		wantFail bool
		wantMax  time.Duration
	}{
		"overflowing":      {ttl: 9300000000, wantMax: guestMaxLife},
		"milliseconds":     {ttl: 86400000, wantMax: guestMaxLife},
		"one second":       {ttl: 1, wantFail: true},
		"an ordinary hour": {ttl: 3600, wantMax: time.Hour},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeCallService(t)
			f.ttl = tc.ttl
			g, clock, _ := testGuest(t, f.cfg(), f, "")
			c, err := g.Fetch(context.Background())
			if tc.wantFail {
				if err == nil {
					t.Fatal("accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if left := c.Expires.Sub(clock.Now()); left <= 0 || left > tc.wantMax {
				t.Fatalf("lifetime %v, at most %v", left, tc.wantMax)
			}
		})
	}
}

func TestExtServicesSendsOneBrowserLikeAgent(t *testing.T) {
	f := newFakeConference(t)
	for _, tc := range []struct{ cfg, want string }{{"", extDefaultUA}, {"Custom/1.0", "Custom/1.0"}} {
		f.uaPage, f.uaSocket = "", ""
		cfg := map[string]string{}
		if tc.cfg != "" {
			cfg["ua"] = tc.cfg
		}
		if _, err := f.provider(cfg).Fetch(context.Background()); err != nil {
			t.Fatal(err)
		}
		if f.uaPage != tc.want || f.uaSocket != tc.want {
			t.Fatalf("page %q, socket %q, want %q", f.uaPage, f.uaSocket, tc.want)
		}
	}
	if strings.Contains(strings.ToLower(extDefaultUA), "passage") {
		t.Fatal("the default names the app")
	}
}

// A registration that fails keeps failing at most once per floor, across
// restarts, and the flow times of the hour are kept too.
func TestGuestFailedRegistrationIsPacedAcrossRestarts(t *testing.T) {
	f := newFakeCallService(t)
	var enrol atomic.Int32
	h := f.srv.Config.Handler
	f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/enrol" {
			enrol.Add(1)
			http.Error(w, "broken", http.StatusBadRequest)
			return
		}
		h.ServeHTTP(w, r)
	})
	dir := t.TempDir()
	g, clock, _ := testGuest(t, f.cfg(), f, dir)
	if _, err := g.Fetch(context.Background()); err == nil {
		t.Fatal("worked")
	}
	for range 4 {
		clock.Advance(5 * time.Minute)
		_, err := g.Fetch(context.Background())
		if c, _ := providerClassOf(err); c != classPaced {
			t.Fatalf("class %v: %v", c, err)
		}
	}
	// A restart (a new provider over the same directory) does not reset it.
	g2, err := newGuestProvider(f.cfg(), TURNV2Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	g2.client, g2.now, g2.sleep = f.srv.Client(), clock.Now, func(context.Context, time.Duration) error { return nil }
	if _, err := g2.Fetch(context.Background()); err == nil {
		t.Fatal("worked")
	} else if c, _ := providerClassOf(err); c != classPaced {
		t.Fatalf("restart: class %v: %v", c, err)
	}
	if enrol.Load() != 1 {
		t.Fatalf("%d registrations in 20 minutes", enrol.Load())
	}
	clock.Advance(31 * time.Minute)
	g2.Fetch(context.Background())
	if enrol.Load() != 2 {
		t.Fatalf("%d registrations after the floor", enrol.Load())
	}
	// The next wait is longer.
	clock.Advance(31 * time.Minute)
	g2.Fetch(context.Background())
	if enrol.Load() != 2 {
		t.Fatalf("the wait did not grow: %d registrations", enrol.Load())
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		raw, _ := os.ReadFile(dir + "/" + e.Name())
		if strings.Contains(string(raw), "SENTINEL") {
			t.Fatalf("%s holds a secret", e.Name())
		}
	}
}

func TestGuestFlowBudgetSurvivesARestart(t *testing.T) {
	f := newFakeCallService(t)
	dir := t.TempDir()
	g, clock, _ := testGuest(t, f.cfg(), f, dir)
	for range guestFlowsPerHour {
		clock.Advance(time.Second)
		g.Fetch(context.Background())
	}
	g2, _ := newGuestProvider(f.cfg(), TURNV2Options{Dir: dir})
	g2.client, g2.now = f.srv.Client(), clock.Now
	_, err := g2.Fetch(context.Background())
	if c, _ := providerClassOf(err); c != classPaced {
		t.Fatalf("a restart reset the hourly budget: %v", err)
	}
}

// Words like "captcha" in a reply that worked are not a refusal.
func TestGuestRefusalWordsNeedAFailedReply(t *testing.T) {
	f := newFakeCallService(t)
	f.noise = true
	g, _, _ := testGuest(t, f.cfgNoTTL(), f, "")
	if _, err := g.Fetch(context.Background()); err != nil {
		t.Fatalf("a good reply with a field named captcha_required was refused: %v", err)
	}
	// The route's own words still count in any reply.
	cfg := f.cfgNoTTL()
	cfg["refuse_words"] = "captcha_required"
	g, _, _ = testGuest(t, cfg, f, "")
	_, err := g.Fetch(context.Background())
	if c, _ := providerClassOf(err); c != classRefused {
		t.Fatalf("class %v: %v", c, err)
	}
}

// A resolver that synthesizes addresses (DNS64) answers with a non-public one
// next to the real one: the name is kept, the dialer checks at connect time.
func TestExtServicesRelayNameWithSynthesizedAddress(t *testing.T) {
	f := newFakeConference(t)
	p := f.provider(nil)
	lookup := func(addrs ...string) func(context.Context, string) ([]netip.Addr, error) {
		return func(context.Context, string) ([]netip.Addr, error) {
			var out []netip.Addr
			for _, a := range addrs {
				out = append(out, netip.MustParseAddr(a))
			}
			return out, nil
		}
	}
	p.lookup = lookup("64:ff9b::808:808", "8.8.8.8")
	if !p.relayAllowed(context.Background(), "relay.example.net", new(int)) {
		t.Fatal("a name with a public address was refused")
	}
	p.lookup = lookup("64:ff9b::a00:1", "10.0.0.1")
	if p.relayAllowed(context.Background(), "relay.example.net", new(int)) {
		t.Fatal("a name with only inside addresses was allowed")
	}
}

// Two hellos from one session may not both be taken in by the exit's default.
func TestExitDefaultPathCapCoversARotation(t *testing.T) {
	if got := mpath.ServerDefaultMaxPathsPerSession(); got < 2*20 {
		t.Fatalf("default %d paths per session for a route of up to 20", got)
	}
}
