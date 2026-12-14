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

// fakeCallService stands in for an external call service: a made-up API with
// the same shape of flow (register, open a session, trade tokens, start a
// call, read relay credentials). The addresses and field names are test data.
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
	ttl         int
	onlyOneURLs bool
	turnURL     string   // overrides the relay list
	urls        []string // overrides the relay list with several entries
	turnUser    string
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
	switch r.URL.Path {
	case "/reg":
		f.registered++
		token := "TOKSENTINEL" + string(rune('A'+f.registered))
		f.validGuest[token] = true
		reply(map[string]any{"results": map[string]any{"token": token, "sn": "SNSENTINEL"}})
	case "/session":
		form, _ := url.ParseQuery(string(raw))
		f.seenDevice = form.Get("device")
		if f.forgetAll && !f.validGuest[form.Get("a")] || !f.validGuest[form.Get("a")] {
			reply(map[string]any{"status": map[string]any{"code": 40100}})
			return
		}
		reply(map[string]any{"status": map[string]any{"code": 20000}, "response": map[string]any{"data": map[string]any{"aimsid": "AIMSENTINEL"}}})
	case "/calltoken":
		var body map[string]any
		json.Unmarshal(raw, &body)
		if body["aimsid"] != "AIMSENTINEL" || r.Header.Get("X-Aim") != "AIMSENTINEL" {
			reply(map[string]any{"error_code": 7})
			return
		}
		reply(map[string]any{"results": map[string]any{"token": "CALLSENTINEL"}})
	case "/login":
		form, _ := url.ParseQuery(string(raw))
		var data map[string]any
		json.Unmarshal([]byte(form.Get("session_data")), &data)
		if data["auth_token"] != "CALLSENTINEL" || data["device_id"] != f.seenDevice {
			reply(map[string]any{"error_code": 7})
			return
		}
		reply(map[string]any{"session_key": "SKSENTINEL"})
	case "/start":
		form, _ := url.ParseQuery(string(raw))
		if form.Get("session_key") != "SKSENTINEL" {
			reply(map[string]any{"error_code": 7})
			return
		}
		f.calls++
		urls := []string{"turn:192.0.2.10:3478?transport=udp", "turns:192.0.2.10:3478?transport=tcp", "turn:192.0.2.11"}
		if f.onlyOneURLs {
			urls = urls[:1]
		}
		ts := map[string]any{"username": "USRSENTINEL", "credential": "CRDSENTINEL", "urls": urls}
		if f.turnURL != "" {
			ts["urls"] = []string{f.turnURL}
			ts["username"], ts["credential"] = f.turnUser, f.turnCred
		}
		if len(f.urls) > 0 {
			ts["urls"] = f.urls
		}
		if f.ttl > 0 {
			ts["ttl"] = f.ttl
		}
		reply(map[string]any{"turn_server": ts})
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
		"reg1": mustJSON(t, map[string]any{"url": "{base}/reg", "kind": "json", "body": map[string]any{"reqId": "{uuid}", "params": map[string]any{"name": "Guest"}},
			"take": map[string]string{"g_token": "results.token", "g_sn": "results.sn"}}),
		"call1": mustJSON(t, map[string]any{"url": "{base}/session", "kind": "form", "auth": true, "body": map[string]any{"a": "{g_token}", "device": "{device}", "ts": "{now}"},
			"check": []map[string]any{{"path": "status.code", "eq": "20000"}}, "take": map[string]string{"aimsid": "response.data.aimsid"}}),
		"call2": mustJSON(t, map[string]any{"url": "{base}/calltoken", "kind": "json", "body": map[string]any{"aimsid": "{aimsid}"}, "header": map[string]string{"X-Aim": "{aimsid}"},
			"check": []map[string]any{{"path": "error_code", "eq": "0"}}, "take": map[string]string{"calltoken": "results.token"}}),
		"call3": mustJSON(t, map[string]any{"url": "{base}/login", "kind": "form", "body": map[string]any{"method": "login",
			"session_data": map[string]any{"version": 3, "device_id": "{device}", "auth_token": "{calltoken}"}},
			"check": []map[string]any{{"path": "error_code", "eq": "0"}}, "take": map[string]string{"skey": "session_key"}}),
		"call4": mustJSON(t, map[string]any{"url": "{base}/start", "kind": "form", "body": map[string]any{"session_key": "{skey}", "id": "{uuid}", "video": false},
			"check": []map[string]any{{"path": "error_code", "eq": "0"}},
			"take":  map[string]string{"turn_user": "turn_server.username", "turn_cred": "turn_server.credential", "turn_urls": "turn_server.urls", "turn_ttl": "turn_server.ttl"}}),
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
	if want := []string{"/reg", "/session", "/calltoken", "/login", "/start"}; !slices.Equal(f.order, want) {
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
		if r.URL.Path == "/reg" {
			f.mu.Lock()
			f.registered++
			f.mu.Unlock()
			io.WriteString(w, `{"results":{"token":"BADSENTINEL","sn":"x"}}`)
			return
		}
		io.WriteString(w, `{"status":{"code":40100}}`)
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
			if r.URL.Path == "/start" {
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
		"rate limit": func(f *fakeCallService) { f.refuseAt = "/calltoken" },
		"captcha":    func(f *fakeCallService) { f.captchaAt = "/login" },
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
			if last != "/calltoken" && last != "/login" {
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
		"bad kind":      func(c map[string]string) { c["call1"] = strings.Replace(c["call1"], `"form"`, `"xml"`, 1) },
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
			if path != "/reg" {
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
	f.refuseAt = "/login"
	_, err := g.Fetch(context.Background())
	host := strings.TrimPrefix(f.srv.URL, "https://")
	for _, bad := range []string{host, "SENTINEL", "https://", "login", "turn_server"} {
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
