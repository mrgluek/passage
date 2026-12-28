package tunnel

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeCallService is a made-up HTTP service that exercises the script runner:
// a form step, JSON steps, a GET with a header, a value taken from a reply and
// reused later, a boolean check, and an answer that carries a list. The paths,
// fields and values are test data and mirror no real service.
type fakeCallService struct {
	t   *testing.T
	srv *httptest.Server

	mu          sync.Mutex
	registered  int
	calls       int
	order       []string
	validGuest  map[string]bool
	seenUA      string
	seenDevice  string
	refuseAt    string // path answered with 429
	captchaAt   string // path answered 200 with a captcha text
	forgetAll   bool   // session step rejects every known guest
	ttl         int64
	onlyOneURLs bool
	turnURL     string   // overrides the relay list
	urls        []string // overrides the relay list with several entries
	turnUser    string
	noise       bool // the relay reply carries a field whose name holds a refusal word
	turnCred    string
}

func newFakeCallService(t *testing.T) *fakeCallService {
	f := &fakeCallService{t: t, validGuest: map[string]bool{}}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeCallService) handle(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	raw, _ := io.ReadAll(r.Body)
	f.order = append(f.order, r.URL.Path)
	f.seenUA = r.Header.Get("User-Agent")
	if r.URL.Path == f.refuseAt {
		http.Error(w, "slow down", http.StatusTooManyRequests)
		return
	}
	if r.URL.Path == f.captchaAt {
		io.WriteString(w, `{"message":"Please solve the CAPTCHA"}`)
		return
	}
	reply := func(v any) { json.NewEncoder(w).Encode(v) }
	no := func() { reply(map[string]any{"ok": false}) }
	switch r.URL.Path {
	case "/enrol":
		f.registered++
		token := "TOKSENTINEL" + string(rune('A'+f.registered))
		f.validGuest[token] = true
		reply(map[string]any{"data": map[string]any{"ident": token, "extra": "SNSENTINEL"}})
	case "/open":
		var body map[string]any
		json.Unmarshal(raw, &body)
		who, _ := body["who"].(string)
		f.seenDevice, _ = body["dev"].(string)
		if !f.validGuest[who] {
			reply(map[string]any{"result": map[string]any{"status": "denied"}})
			return
		}
		reply(map[string]any{"result": map[string]any{"status": "granted", "sid": "SIDSENTINEL"}})
	case "/ticket":
		if r.Header.Get("Authorization") != "Bearer SIDSENTINEL" {
			no()
			return
		}
		reply(map[string]any{"ok": true, "ticket": "CALLSENTINEL"})
	case "/offer":
		var body struct {
			Ticket string
			Opts   map[string]any
		}
		json.Unmarshal(raw, &body)
		if body.Ticket != "CALLSENTINEL" || body.Opts["dev"] != f.seenDevice {
			no()
			return
		}
		reply(map[string]any{"ok": true, "offer": "SKSENTINEL"})
	case "/relay":
		form, _ := url.ParseQuery(string(raw))
		if form.Get("offer") != "SKSENTINEL" {
			no()
			return
		}
		f.calls++
		urls := []string{"turn:192.0.2.10:3478?transport=udp", "turns:192.0.2.10:3478?transport=tcp", "turn:192.0.2.11"}
		if f.onlyOneURLs {
			urls = urls[:1]
		}
		ts := map[string]any{"user": "USRSENTINEL", "secret": "CRDSENTINEL", "addrs": urls}
		if f.turnURL != "" {
			ts["addrs"] = []string{f.turnURL}
			ts["user"], ts["secret"] = f.turnUser, f.turnCred
		}
		if len(f.urls) > 0 {
			ts["addrs"] = f.urls
		}
		if f.ttl > 0 {
			ts["life"] = f.ttl
		}
		out := map[string]any{"ok": true, "list": ts}
		if f.noise {
			out["captcha_required"] = false
		}
		reply(out)
	default:
		http.NotFound(w, r)
	}
}

func mustJSON(t *testing.T, v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func (f *fakeCallService) cfg() map[string]string {
	t := f.t
	return map[string]string{
		"base": f.srv.URL, "ua": "TestAgent/1", "origin": "https://app.example.org",
		"reg1": mustJSON(t, map[string]any{"url": "{base}/enrol", "kind": "form", "body": map[string]any{"n": "{uuid}"},
			"take": map[string]string{"g_token": "data.ident", "g_sn": "data.extra"}}),
		"call1": mustJSON(t, map[string]any{"url": "{base}/open", "kind": "json", "auth": true, "body": map[string]any{"who": "{g_token}", "dev": "{device}", "at": "{now}"},
			"check": []map[string]any{{"path": "result.status", "eq": "granted"}}, "take": map[string]string{"sid": "result.sid"}}),
		"call2": mustJSON(t, map[string]any{"url": "{base}/ticket", "method": "GET", "header": map[string]string{"Authorization": "Bearer {sid}"},
			"check": []map[string]any{{"path": "ok", "eq": "true"}}, "take": map[string]string{"ticket": "ticket"}}),
		"call3": mustJSON(t, map[string]any{"url": "{base}/offer", "kind": "json", "body": map[string]any{"ticket": "{ticket}", "opts": map[string]any{"dev": "{device}"}},
			"check": []map[string]any{{"path": "ok", "eq": "true"}}, "take": map[string]string{"offer": "offer"}}),
		"call4": mustJSON(t, map[string]any{"url": "{base}/relay", "kind": "form", "body": map[string]any{"offer": "{offer}", "n": "{uuid}"},
			"check": []map[string]any{{"path": "ok", "eq": "true"}},
			"take":  map[string]string{"turn_user": "list.user", "turn_cred": "list.secret", "turn_urls": "list.addrs", "turn_ttl": "list.life"}}),
	}
}

// For a service that sends no lifetime, turn_ttl is simply not taken.
func (f *fakeCallService) cfgNoTTL() map[string]string {
	c := f.cfg()
	var step map[string]any
	json.Unmarshal([]byte(c["call4"]), &step)
	delete(step["take"].(map[string]any), "turn_ttl")
	c["call4"] = mustJSON(f.t, step)
	return c
}

func testGuest(t *testing.T, cfg map[string]string, f *fakeCallService, dir string) (*guestProvider, *fakeClock, *[]time.Duration) {
	t.Helper()
	g, err := newGuestProvider(cfg, TURNV2Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	g.client = f.srv.Client()
	clock := newFakeClock()
	g.now = clock.Now
	var slept []time.Duration
	g.sleep = func(_ context.Context, d time.Duration) error { slept = append(slept, d); clock.Advance(d); return nil }
	return g, clock, &slept
}

func TestGuestFlowReusesTheGuestAndPaces(t *testing.T) {
	f := newFakeCallService(t)
	dir := t.TempDir()
	g, _, slept := testGuest(t, f.cfgNoTTL(), f, dir)
	c, err := g.Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if c.Username != "USRSENTINEL" || c.Credential != "CRDSENTINEL" || !c.Expires.IsZero() {
		t.Fatalf("credentials %+v", []string{c.Username})
	}
	if want := []string{"turn:192.0.2.10:3478?transport=udp", "turns:192.0.2.10:3478?transport=tcp", "turn:192.0.2.11:3478"}; !slices.Equal(c.Relays, want) {
		t.Fatalf("relays %v, want %v (offered scheme and transport kept, default port, no duplicates)", c.Relays, want)
	}
	if want := []string{"/enrol", "/open", "/ticket", "/offer", "/relay"}; !slices.Equal(f.order, want) {
		t.Fatalf("request order %v", f.order)
	}
	if f.seenUA != "TestAgent/1" {
		t.Fatal("header from the route not sent")
	}
	// Every request after the first waited out the floor.
	if len(*slept) != 4 {
		t.Fatalf("%d waits for 5 requests", len(*slept))
	}
	for _, d := range *slept {
		if d < guestFloor-time.Millisecond {
			t.Fatalf("wait %v below the floor", d)
		}
	}
	// The guest is one private file; the second fetch registers nobody.
	path := filepath.Join(dir, guestFileName(f.cfgNoTTL()))
	if st, err := os.Stat(path); err != nil || (runtime.GOOS != "windows" && st.Mode().Perm() != 0o600) {
		t.Fatalf("guest file %v %v", st, err)
	}
	if _, err := g.Fetch(context.Background()); err != nil || f.registered != 1 || f.calls != 2 {
		t.Fatalf("second fetch: %v registered %d calls %d", err, f.registered, f.calls)
	}
	// A restart reads the guest back from disk.
	g2, _, _ := testGuest(t, f.cfgNoTTL(), f, dir)
	if _, err := g2.Fetch(context.Background()); err != nil || f.registered != 1 {
		t.Fatalf("after restart: %v registered %d", err, f.registered)
	}
}

func TestGuestLifetimeAndSingleURL(t *testing.T) {
	f := newFakeCallService(t)
	f.ttl, f.onlyOneURLs = 3600, true
	g, clock, _ := testGuest(t, f.cfg(), f, "")
	c, err := g.Fetch(context.Background())
	if err != nil || len(c.Relays) != 1 || !c.Expires.Equal(clock.Now().Add(time.Hour)) {
		t.Fatalf("%v %v", c.Relays, err)
	}
}

func TestGuestRegistersAgainOnlyAfterAnAuthRejectionAndHours(t *testing.T) {
	f := newFakeCallService(t)
	dir := t.TempDir()
	g, clock, _ := testGuest(t, f.cfgNoTTL(), f, dir)
	if _, err := g.Fetch(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.validGuest = map[string]bool{} // the service forgets the guest
	f.mu.Unlock()
	// Inside the floor the guest is kept and the fetch fails: no registration.
	clock.Advance(time.Hour)
	if _, err := g.Fetch(context.Background()); err == nil || f.registered != 1 {
		t.Fatalf("re-registered inside the floor: %v registered %d", err, f.registered)
	}
	// After it, once.
	clock.Advance(guestReregisterFloor)
	if _, err := g.Fetch(context.Background()); err != nil || f.registered != 2 {
		t.Fatalf("no new guest after a rejection: %v registered %d", err, f.registered)
	}
	// A guest that keeps being rejected is replaced once per fetch, not in a loop,
	// and not again for hours.
	f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/enrol" {
			f.mu.Lock()
			f.registered++
			f.mu.Unlock()
			io.WriteString(w, `{"data":{"ident":"BADSENTINEL","extra":"x"}}`)
			return
		}
		io.WriteString(w, `{"result":{"status":"denied"}}`)
	})
	clock.Advance(guestReregisterFloor + time.Hour)
	before := f.registered
	_, err := g.Fetch(context.Background())
	if err == nil || f.registered-before != 1 {
		t.Fatalf("err %v, %d registrations for one fetch", err, f.registered-before)
	}
	for i := 0; i < 5; i++ {
		clock.Advance(11 * time.Minute) // past the hourly flow ceiling window of the earlier flows
		g.Fetch(context.Background())
	}
	if f.registered-before != 1 {
		t.Fatalf("%d registrations in an hour of rejections", f.registered-before)
	}
}

// A service that answers 5xx, or changes a reply, never costs the guest.
func TestGuestSurvivesServerErrorsAndOtherFailures(t *testing.T) {
	f := newFakeCallService(t)
	g, clock, _ := testGuest(t, f.cfgNoTTL(), f, t.TempDir())
	if _, err := g.Fetch(context.Background()); err != nil {
		t.Fatal(err)
	}
	h := f.srv.Config.Handler
	for name, bad := range map[string]http.HandlerFunc{
		"502":          func(w http.ResponseWriter, r *http.Request) { http.Error(w, "bad gateway", 502) },
		"other reply":  func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, `{"unexpected":true}`) },
		"not auth 404": func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) },
	} {
		f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/relay" {
				bad(w, r)
				return
			}
			h.ServeHTTP(w, r)
		})
		// 200 minutes of failing fetches: 20 registrations before the fix.
		for i := 0; i < 20; i++ {
			clock.Advance(10 * time.Minute)
			if _, err := g.Fetch(context.Background()); err == nil {
				t.Fatal(name, "worked")
			}
		}
		if f.registered != 1 {
			t.Fatalf("%s: %d registrations", name, f.registered)
		}
	}
}

func TestGuestStopsOnRefusalAndCaptcha(t *testing.T) {
	for name, set := range map[string]func(*fakeCallService){
		"rate limit": func(f *fakeCallService) { f.refuseAt = "/ticket" },
		"captcha":    func(f *fakeCallService) { f.captchaAt = "/offer" },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeCallService(t)
			g, _, _ := testGuest(t, f.cfgNoTTL(), f, t.TempDir())
			set(f)
			_, err := g.Fetch(context.Background())
			if c, _ := providerClassOf(err); c != classRefused {
				t.Fatalf("class %v: %v", c, err)
			}
			// The guest is kept (a block is not a rejection) and nothing is retried.
			if f.registered != 1 {
				t.Fatalf("registered %d", f.registered)
			}
			last := f.order[len(f.order)-1]
			if last != "/ticket" && last != "/offer" {
				t.Fatalf("went on after a refusal: %v", f.order)
			}
		})
	}
}

func TestGuestFlowCeilingPerHour(t *testing.T) {
	f := newFakeCallService(t)
	g, clock, _ := testGuest(t, f.cfgNoTTL(), f, "")
	for i := 0; i < guestFlowsPerHour; i++ {
		if _, err := g.Fetch(context.Background()); err != nil {
			t.Fatal(i, err)
		}
	}
	n := len(f.order)
	_, err := g.Fetch(context.Background())
	if c, _ := providerClassOf(err); c != classPaced || len(f.order) != n {
		t.Fatalf("flow beyond the ceiling: %v", err)
	}
	clock.Advance(time.Hour + time.Second)
	if _, err := g.Fetch(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestGuestSettingsAreChecked(t *testing.T) {
	f := newFakeCallService(t)
	good := f.cfgNoTTL()
	for name, mutate := range map[string]func(map[string]string){
		"no call":       func(c map[string]string) { delete(c, "call1") },
		"no result":     func(c map[string]string) { c["call4"] = strings.Replace(c["call4"], "turn_urls", "other", 1) },
		"unknown field": func(c map[string]string) { c["call1"] = strings.Replace(c["call1"], `"url"`, `"extra":1,"url"`, 1) },
		"bad kind":      func(c map[string]string) { c["call1"] = strings.Replace(c["call1"], `"json"`, `"xml"`, 1) },
		"bad step":      func(c map[string]string) { c["call2"] = "not json" },
		"no url":        func(c map[string]string) { c["call2"] = `{"kind":"json"}` },
	} {
		cfg := map[string]string{}
		for k, v := range good {
			cfg[k] = v
		}
		mutate(cfg)
		if _, err := newGuestProvider(cfg, TURNV2Options{}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// A step that names a variable nothing defines, or a plain-HTTP address, never runs.
	for name, step := range map[string]string{
		"unknown variable": `{"url":"{base}/x/{nothing}"}`,
		"plain http":       `{"url":"http://example.org/x"}`,
		"userinfo":         `{"url":"https://user:pass@example.org/x"}`,
	} {
		cfg := f.cfgNoTTL()
		cfg["call1"] = step
		g, _, _ := testGuest(t, cfg, f, "")
		_, err := g.Fetch(context.Background())
		if c, _ := providerClassOf(err); c != classConfig {
			t.Errorf("%s: class %v %v", name, c, err)
		}
		for _, path := range f.order {
			if path != "/enrol" {
				t.Errorf("%s: a request was sent to %s", name, path)
			}
		}
	}
}

func TestGuestClientDialsPublicAddressesOnly(t *testing.T) {
	f := newFakeCallService(t)
	g, err := newGuestProvider(f.cfgNoTTL(), TURNV2Options{})
	if err != nil {
		t.Fatal(err)
	}
	g.floor = 0
	// The default client refuses the test server's loopback address.
	_, err = g.Fetch(context.Background())
	if c, _ := providerClassOf(err); c != classNetwork {
		t.Fatalf("class %v: %v", c, err)
	}
	if len(f.order) != 0 {
		t.Fatal("loopback was dialed")
	}
}

func TestGuestErrorsNeverHoldDetail(t *testing.T) {
	f := newFakeCallService(t)
	cfg := f.cfgNoTTL()
	g, _, _ := testGuest(t, cfg, f, "")
	f.refuseAt = "/offer"
	_, err := g.Fetch(context.Background())
	host := strings.TrimPrefix(f.srv.URL, "https://")
	for _, bad := range []string{host, "SENTINEL", "https://", "offer", "list"} {
		if strings.Contains(err.Error(), bad) {
			t.Fatalf("error %q holds %q", err, bad)
		}
	}
	// A dead server: the transport error text holds the address and must not surface.
	g.client = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return nil, &url.Error{Op: "Post", URL: r.URL.String(), Err: io.ErrUnexpectedEOF}
	})}
	f.refuseAt = ""
	g.guest = &guestRecord{Device: "x", Vars: map[string]string{"g_token": "TOKSENTINEL"}}
	_, err = g.Fetch(context.Background())
	if err == nil || strings.Contains(err.Error(), host) || strings.Contains(err.Error(), "http") {
		t.Fatalf("transport error leaked: %v", err)
	}
}

func TestGuestStoreDamagedFileMeansNoGuest(t *testing.T) {
	f := newFakeCallService(t)
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, guestFileName(f.cfgNoTTL())), []byte("{broken"), 0o600)
	g, _, _ := testGuest(t, f.cfgNoTTL(), f, dir)
	if _, err := g.Fetch(context.Background()); err != nil || f.registered != 1 {
		t.Fatalf("%v registered %d", err, f.registered)
	}
}
