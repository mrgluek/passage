package tunnel

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	links "github.com/mrgluek/passage-link/link"
)

// guestRoutes is a router with one relay route per entry settings, all wired
// to the fake service and one clock.
func guestRoutes(t *testing.T, f *fakeCallService, dir string, clock *fakeClock, resolvers []string, cfgs ...map[string]string) (*routePool, []*guestProvider) {
	t.Helper()
	var routes []links.Route
	for i, cfg := range cfgs {
		p := links.TURNV2Params{Exit: "198.51.100.1:34780", Key: wssTestKey, Providers: []links.ProviderEntry{{Kind: "service-guest", Cfg: cfg}}}
		routes = append(routes, links.Route{ID: string(rune('a' + i)), Type: "turn", Wire: "turn-v2", Priority: uint16(i), Params: turnV2RouteParams(p)})
	}
	client, err := newRoutePool(Config{Routes: routes, PrivateDir: dir, SystemResolvers: resolvers})
	if err != nil {
		t.Fatal(err)
	}
	pool := client.(*routePool)
	t.Cleanup(func() { pool.Close() })
	var guests []*guestProvider
	for _, c := range pool.clients {
		e := c.(*WSSClient).turnV2.entries[0]
		g := e.creds.p.(*guestProvider)
		g.client, g.now = f.srv.Client(), clock.Now
		g.sleep = func(_ context.Context, d time.Duration) error { clock.Advance(d); return nil }
		e.creds.now = clock.Now
		guests = append(guests, g)
	}
	if len(guests) != len(cfgs) {
		t.Fatalf("%d routes", len(guests))
	}
	return pool, guests
}

func (f *fakeCallService) counts() (registered, calls int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.registered, f.calls
}

func TestGuestRoutesShareTheHourlyCap(t *testing.T) {
	f := newFakeCallService(t)
	dir := t.TempDir()
	_, g := guestRoutes(t, f, dir, newFakeClock(), nil, f.cfgNoTTL(), f.cfgNoTTL())
	for i := range 2 * guestFlowsPerHour {
		g[i%2].Fetch(context.Background())
	}
	if registered, calls := f.counts(); registered != 1 || calls != guestFlowsPerHour {
		t.Fatalf("registered %d, %d flows in an hour", registered, calls)
	}
	raw, err := os.ReadFile(g[0].statePath())
	var st guestState
	if err != nil || json.Unmarshal(raw, &st) != nil || len(st.Flows) != guestFlowsPerHour {
		t.Fatalf("saved %d flows: %v", len(st.Flows), err)
	}
}

// Entries for other guests keep their own cap and files.
func TestGuestRoutesWithOtherSettingsStaySeparate(t *testing.T) {
	f := newFakeCallService(t)
	second := f.cfgNoTTL()
	second["guest_id"] = "2"
	_, g := guestRoutes(t, f, t.TempDir(), newFakeClock(), nil, f.cfgNoTTL(), second)
	for i := range 2 * guestFlowsPerHour {
		if _, err := g[i%2].Fetch(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if registered, calls := f.counts(); registered != 2 || calls != 2*guestFlowsPerHour {
		t.Fatalf("registered %d, %d flows", registered, calls)
	}
}

// gate counts the requests of path that the fake service holds at once; each
// stays until release is closed or a short while passes.
func gate(f *fakeCallService, path string, hold time.Duration) (entered *atomic.Int32, most *atomic.Int32, release chan struct{}) {
	var now atomic.Int32
	entered, most, release = new(atomic.Int32), new(atomic.Int32), make(chan struct{})
	h := f.srv.Config.Handler
	f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == path {
			n := now.Add(1)
			entered.Add(1)
			for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
			}
			select {
			case <-release:
			case <-time.After(hold):
			}
			now.Add(-1)
		}
		h.ServeHTTP(w, r)
	})
	return entered, most, release
}

func TestGuestRoutesRunOneFlowAtATime(t *testing.T) {
	f := newFakeCallService(t)
	_, most, _ := gate(f, "/open", 200*time.Millisecond)
	_, g := guestRoutes(t, f, t.TempDir(), newFakeClock(), nil, f.cfgNoTTL(), f.cfgNoTTL())
	done := make(chan error)
	for _, p := range g {
		go func() {
			_, err := p.Fetch(context.Background())
			done <- err
		}()
	}
	for range g {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if registered, _ := f.counts(); most.Load() != 1 || registered != 1 {
		t.Fatalf("%d flows at once, %d registrations", most.Load(), registered)
	}
}

// A restarted router waits for the flow its predecessor still runs.
func TestGuestNewRouterWaitsForTheOldFlow(t *testing.T) {
	f := newFakeCallService(t)
	entered, most, release := gate(f, "/open", 300*time.Millisecond)
	dir := t.TempDir()
	clock := newFakeClock()
	oldPool, old := guestRoutes(t, f, dir, clock, nil, f.cfgNoTTL())
	done := make(chan error)
	go func() {
		_, err := old[0].Fetch(context.Background())
		done <- err
	}()
	waitUntil(t, 5*time.Second, func() bool { return entered.Load() == 1 })
	oldPool.Close()
	_, g := guestRoutes(t, f, dir, clock, nil, f.cfgNoTTL())
	go func() {
		_, err := g[0].Fetch(context.Background())
		done <- err
	}()
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	close(release)
	if registered, _ := f.counts(); most.Load() != 1 || registered != 1 {
		t.Fatalf("%d flows at once, %d registrations", most.Load(), registered)
	}
}

// A route that waits for another's flow gives up with its context and asks
// nothing.
func TestGuestWaitForAnotherRoutesFlowEndsWithTheContext(t *testing.T) {
	f := newFakeCallService(t)
	entered, _, release := gate(f, "/open", 5*time.Second)
	_, g := guestRoutes(t, f, t.TempDir(), newFakeClock(), nil, f.cfgNoTTL(), f.cfgNoTTL())
	done := make(chan error)
	go func() {
		_, err := g[0].Fetch(context.Background())
		done <- err
	}()
	waitUntil(t, 5*time.Second, func() bool { return entered.Load() == 1 })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := g[1].Fetch(ctx); err == nil {
		t.Fatal("a cancelled wait gave credentials")
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if entered.Load() != 1 {
		t.Fatalf("%d flows", entered.Load())
	}
}

// After another route replaced a rejected guest, its twin uses the new one
// and does not register again.
func TestGuestRoutesShareTheRotation(t *testing.T) {
	f := newFakeCallService(t)
	dir := t.TempDir()
	clock := newFakeClock()
	_, g := guestRoutes(t, f, dir, clock, nil, f.cfgNoTTL(), f.cfgNoTTL())
	for _, p := range g {
		if _, err := p.Fetch(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	f.mu.Lock()
	f.validGuest = map[string]bool{}
	f.mu.Unlock()
	clock.Advance(guestReregisterFloor + time.Hour)
	for _, p := range g {
		if _, err := p.Fetch(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if registered, _ := f.counts(); registered != 2 {
		t.Fatalf("%d registrations", registered)
	}
}

// A new router reads the files again: a guest removed while it was stopped is
// registered anew.
func TestGuestNewRouterReadsTheFiles(t *testing.T) {
	f := newFakeCallService(t)
	dir := t.TempDir()
	clock := newFakeClock()
	pool, g := guestRoutes(t, f, dir, clock, nil, f.cfgNoTTL())
	if _, err := g[0].Fetch(context.Background()); err != nil {
		t.Fatal(err)
	}
	pool.Close()
	if err := os.Remove(filepath.Join(dir, guestFileName(f.cfgNoTTL()))); err != nil {
		t.Fatal(err)
	}
	_, g = guestRoutes(t, f, dir, clock, nil, f.cfgNoTTL())
	if _, err := g[0].Fetch(context.Background()); err != nil {
		t.Fatal(err)
	}
	if registered, _ := f.counts(); registered != 2 {
		t.Fatalf("%d registrations", registered)
	}
}

// providerReport fetches through the route's cache and returns what a report
// says of its provider.
func providerReport(t *testing.T, pool *routePool, i int) map[string]any {
	t.Helper()
	v := pool.clients[i].(*WSSClient).turnV2
	m := v.entries[0].creds
	m.mu.Lock()
	m.until, m.stale = time.Time{}, true // past any backoff
	m.mu.Unlock()
	m.Renew(context.Background())
	raw, err := json.Marshal(v.snapshot("a", time.Now()).Providers[0])
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	json.Unmarshal(raw, &out)
	return out
}

func TestGuestReportSaysWhyAStoredGuestFailed(t *testing.T) {
	f := newFakeCallService(t)
	cfg := f.cfgNoTTL()
	cfg["error_code"] = "fault.number"
	var answer atomic.Pointer[func(http.ResponseWriter)]
	h := f.srv.Config.Handler
	f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a := answer.Load(); a != nil && r.URL.Path == "/open" {
			(*a)(w)
			return
		}
		h.ServeHTTP(w, r)
	})
	reply := func(status int, body string) {
		a := func(w http.ResponseWriter) {
			w.WriteHeader(status)
			io.WriteString(w, body)
		}
		answer.Store(&a)
	}
	clock := newFakeClock()
	pool, _ := guestRoutes(t, f, t.TempDir(), clock, nil, cfg)
	p := providerReport(t, pool, 0)
	if p["provider"] != "ok" || p["flows_1h"] != 1.0 || p["guest_age"] != "under 30 min" || p["last_ok_age_s"] == nil || p["error_http"] != nil {
		t.Fatalf("after a good flow: %v", p)
	}
	clock.Advance(3 * time.Hour)
	for name, c := range map[string]struct {
		status int
		body   string
		reply  any
		code   any
	}{
		"other value":    {200, `{"result":{"status":"denied"},"fault":{"number":4100}}`, "wrong_value", 4100.0},
		"no field":       {200, `{"fault":{"number":"-7"}}`, "wrong_value", -7.0},
		"page":           {200, `<html>ACCOUNTSENTINEL</html>`, "not_json", nil},
		"client error":   {401, `{"fault":{"number":17},"text":"ACCOUNTSENTINEL"}`, nil, 17.0},
		"long number":    {401, `{"fault":{"number":123456789012}}`, nil, nil},
		"not a number":   {401, `{"fault":{"number":"ACCOUNTSENTINEL"}}`, nil, nil},
		"empty redirect": {302, ``, "not_json", nil},
	} {
		if name == "no field" {
			c.reply = "missing_field"
			c.body = `{"result":{"status":"granted"},"fault":{"number":"-7"}}`
		}
		reply(c.status, c.body)
		clock.Advance(time.Hour)
		p = providerReport(t, pool, 0)
		step := "call1"
		if p["error_step"] != step || p["error"] != "rejected" || p["error_http"] != float64(c.status) || p["error_reply"] != c.reply || p["error_code"] != c.code {
			t.Fatalf("%s: %v", name, p)
		}
		raw, _ := json.Marshal(p)
		if strings.Contains(string(raw), "SENTINEL") || strings.Contains(string(raw), "123456789012") {
			t.Fatalf("%s: a value from the service in %s", name, raw)
		}
	}
	// The guest is older than the floor by now, so keep a young one to see the
	// flag: a fresh router with a fresh guest that is then forgotten.
	pool2, _ := guestRoutes(t, f, t.TempDir(), clock, nil, cfg)
	answer.Store(nil)
	providerReport(t, pool2, 0)
	clock.Advance(time.Hour)
	reply(200, `{"result":{"status":"denied"}}`)
	p = providerReport(t, pool2, 0)
	if p["guest_kept"] != true || p["error_step"] != "call1" || p["guest_age"] != "30 min-2 h" || p["flows_1h"] != 1.0 || p["last_ok_age_s"].(float64) < 3600 {
		t.Fatalf("kept guest: %v", p)
	}
}
