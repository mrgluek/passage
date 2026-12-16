package tunnel

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"sync"
	"testing"
	"time"

	links "github.com/mrgluek/passage-link/link"
)

// zPair is one subscription whose catalog lists more site groups than the
// first-format file can carry: the compressed file has all of them, the
// first-format file the first 16, both at the same revision.
type zPair struct {
	zFiles
	full, trimmed func(rev uint64) []byte
	fullBundle    func(rev uint64) links.Bundle
}

func newZPair(t *testing.T, groups int) zPair {
	t.Helper()
	f := newZFiles(t)
	old := AuthorKey
	AuthorKey = base64.RawURLEncoding.EncodeToString(f.s.Signer)
	t.Cleanup(func() { AuthorKey = old })
	p := zPair{zFiles: f}
	p.fullBundle = func(rev uint64) links.Bundle {
		b := f.b
		b.Revision = rev
		b.Sites = nil
		for i := range groups {
			b.Sites = append(b.Sites, links.SiteGroup{Via: links.SiteViaSmart, Hosts: []string{fmt.Sprintf("host%d.example.org", i)}})
		}
		return b
	}
	p.full = func(rev uint64) []byte {
		b := p.fullBundle(rev)
		blob, err := links.SealSubFileZ(b, b.Sub, f.s.ReadKey, f.key)
		if err != nil {
			t.Fatal(err)
		}
		return blob
	}
	p.trimmed = func(rev uint64) []byte {
		b := p.fullBundle(rev)
		b.Sites = b.Sites[:min(16, len(b.Sites))]
		blob, err := links.SealSubFile(b, b.Sub, f.s.ReadKey, f.key)
		if err != nil {
			t.Fatal(err)
		}
		return blob
	}
	return p
}

func siteHosts(s Subscription) int {
	n := 0
	for _, g := range s.Sites {
		n += len(g.Hosts)
	}
	return n
}

// applyLegacy stores a first-format file the way 0.9.22 (and a seed) does.
func (p zPair) applyLegacy(t *testing.T, source string, rev uint64) Config {
	t.Helper()
	s := p.s
	s.Sources = []string{source}
	cfg := Config{Subscriptions: []Subscription{s}}
	opened, err := links.OpenSubFile(p.trimmed(rev), p.b.Sub, s.ReadKey, s.Signer)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err = ApplySubFile(cfg, s, opened.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Subscriptions[0]; got.Schema != subscriptionSchema || got.AppliedZ || siteHosts(got) != 16 {
		t.Fatalf("%+v", got)
	}
	return cfg
}

// A new subscriber starts from the seed of the invite (the first-format file,
// cut to 16 groups) and must take the compressed file of the same revision.
func TestSeedThenCompressedFileOfTheSameRevision(t *testing.T) {
	p := newZPair(t, 40)
	srv := newZServer(t, p.s)
	srv.serve(p.s.ID+".z.bin", `"z1"`, p.full(1))
	srv.serve(p.s.ID+".bin", `"b1"`, p.trimmed(1))
	uri := subInvite(t, p.s, p.key, p.trimmed(1))
	sub, err := SubscribeLink(Config{}, uri, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := sub.Config.Subscriptions[0]; got.Revision != 1 || got.AppliedZ || siteHosts(got) != 16 {
		t.Fatalf("%+v", got)
	}
	// The invite names a placeholder source; the test server stands in for it.
	sub.Config.Subscriptions[0].Sources = []string{srv.URL + "/base"}
	sub.Config.Subscriptions[0].InviteSources = []string{srv.URL + "/base"}
	var ref SubscriptionRefresher
	out := refresh(&ref, sub.Config)
	got := out.Config.Subscriptions[0]
	if !out.Changed || siteHosts(got) != 40 || !got.AppliedZ || !got.ETagZ || got.Revision != 1 {
		t.Fatalf("hosts %d, %+v", siteHosts(got), got)
	}
	if reqs := srv.asked(); len(reqs) != 1 || reqs[0] != p.s.ID+".z.bin" {
		t.Fatalf("requests %v", reqs)
	}
	// The next refresh changes nothing and does not apply the file again.
	again := refresh(&ref, out.Config)
	if again.Changed || again.Config.Subscriptions[0].LastError != "unchanged" || siteHosts(again.Config.Subscriptions[0]) != 40 {
		t.Fatalf("%+v", again.Config.Subscriptions[0])
	}
}

// A copy stored by 0.9.22 has schema 6 and no applied_z field.
func TestUpgradedCopyTakesTheCompressedFileOnce(t *testing.T) {
	p := newZPair(t, 40)
	srv := newZServer(t, p.s)
	srv.serve(p.s.ID+".z.bin", `"z1"`, p.full(1))
	srv.serve(p.s.ID+".bin", `"b1"`, p.trimmed(1))
	cfg := p.applyLegacy(t, srv.URL+"/base", 1)
	// Through JSON, as the state file is read after the upgrade.
	raw, err := json.Marshal(cfg.Subscriptions[0])
	if err != nil || bytes.Contains(raw, []byte("applied_z")) {
		t.Fatal(string(raw), err)
	}
	var stored Subscription
	if err := json.Unmarshal(raw, &stored); err != nil || stored.Schema != subscriptionSchema {
		t.Fatal(err)
	}
	stored.Schema = 6
	cfg.Subscriptions[0] = stored
	var ref SubscriptionRefresher
	out := refresh(&ref, cfg)
	if got := out.Config.Subscriptions[0]; !out.Changed || siteHosts(got) != 40 || !got.AppliedZ || got.Schema != subscriptionSchema {
		t.Fatalf("hosts %d, %+v", siteHosts(got), got)
	}
	// With the same content in both files nothing visible changes: no restart.
	same := newZPair(t, 12)
	srv2 := newZServer(t, same.s)
	srv2.serve(same.s.ID+".z.bin", "", same.full(1))
	srv2.serve(same.s.ID+".bin", "", same.trimmed(1))
	cfg = same.applyLegacy2(t, srv2.URL+"/base", 1)
	out = refresh(&SubscriptionRefresher{}, cfg)
	if got := out.Config.Subscriptions[0]; out.Changed || !got.AppliedZ || got.LastError != "unchanged" {
		t.Fatalf("changed %v, %+v", out.Changed, got)
	}
}

func (p zPair) applyLegacy2(t *testing.T, source string, rev uint64) Config {
	t.Helper()
	s := p.s
	s.Sources = []string{source}
	cfg := Config{Subscriptions: []Subscription{s}}
	opened, err := links.OpenSubFile(p.trimmed(rev), p.b.Sub, s.ReadKey, s.Signer)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err = ApplySubFile(cfg, s, opened.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// A client that fell back to the first-format file (no compressed file at the
// moment, or a cut request) takes the compressed file of the same revision
// when it comes back, for instance after a rollback of the compressed file.
func TestFallbackClientTakesTheCompressedFileWhenItReturns(t *testing.T) {
	p := newZPair(t, 40)
	srv := newZServer(t, p.s)
	srv.serve(p.s.ID+".bin", `"b1"`, p.trimmed(1))
	p.s.Sources = []string{srv.URL + "/base"}
	var ref SubscriptionRefresher
	out := refresh(&ref, Config{Subscriptions: []Subscription{p.s}})
	got := out.Config.Subscriptions[0]
	if got.AppliedZ || siteHosts(got) != 16 || got.Revision != 1 {
		t.Fatalf("%+v", got)
	}
	srv.serve(p.s.ID+".z.bin", `"z1"`, p.full(1))
	ref = SubscriptionRefresher{}
	out = refresh(&ref, out.Config)
	if got = out.Config.Subscriptions[0]; !out.Changed || !got.AppliedZ || siteHosts(got) != 40 {
		t.Fatalf("hosts %d, %+v", siteHosts(got), got)
	}
}

// Same revision never moves content backwards or applies a copy twice.
func TestSameRevisionRules(t *testing.T) {
	p := newZPair(t, 40)
	legacy, err := links.OpenSubFile(p.trimmed(1), p.b.Sub, p.s.ReadKey, p.s.Signer)
	if err != nil {
		t.Fatal(err)
	}
	full, err := links.OpenSubFileZ(p.full(1), p.b.Sub, p.s.ReadKey, p.s.Signer)
	if err != nil {
		t.Fatal(err)
	}
	older, err := links.OpenSubFileZ(p.full(1), p.b.Sub, p.s.ReadKey, p.s.Signer)
	if err != nil {
		t.Fatal(err)
	}
	base := Config{Subscriptions: []Subscription{p.s}}
	// Applied from the compressed file: neither file of that revision is taken again.
	cfg, err := ApplySubFileZ(base, p.s, full.Bundle, true)
	if err != nil || !cfg.Subscriptions[0].AppliedZ || siteHosts(cfg.Subscriptions[0]) != 40 {
		t.Fatal(err)
	}
	for _, z := range []bool{false, true} {
		b := legacy.Bundle
		if z {
			b = full.Bundle
		}
		if _, err := ApplySubFileZ(cfg, cfg.Subscriptions[0], b, z); err != links.ErrNotNewer {
			t.Fatalf("z=%v: %v", z, err)
		}
	}
	// Even a copy stored by an older schema is not cut back by the first-format file...
	old := cfg
	old.Subscriptions = append([]Subscription(nil), cfg.Subscriptions...)
	old.Subscriptions[0].Schema = subscriptionSchema - 1
	if _, err := ApplySubFileZ(old, old.Subscriptions[0], legacy.Bundle, false); err != links.ErrNotNewer {
		t.Fatal(err)
	}
	// ...while the compressed file of that revision is applied again for the new schema.
	if _, err := ApplySubFileZ(old, old.Subscriptions[0], full.Bundle, true); err != nil {
		t.Fatal(err)
	}
	// Applied from the first-format file: the same revision of it is not applied
	// again, the compressed file of it is, once.
	cfg, err = ApplySubFileZ(base, p.s, legacy.Bundle, false)
	if err != nil || cfg.Subscriptions[0].AppliedZ {
		t.Fatal(err)
	}
	if _, err := ApplySubFileZ(cfg, cfg.Subscriptions[0], legacy.Bundle, false); err != links.ErrNotNewer {
		t.Fatal(err)
	}
	if cfg, err = ApplySubFileZ(cfg, cfg.Subscriptions[0], full.Bundle, true); err != nil || siteHosts(cfg.Subscriptions[0]) != 40 {
		t.Fatal(err)
	}
	// An older revision is a rollback from either file, in either state.
	two := p.fullBundle(2)
	cfg2, err := ApplySubFileZ(base, p.s, two, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, z := range []bool{false, true} {
		if _, err := ApplySubFileZ(cfg2, cfg2.Subscriptions[0], older.Bundle, z); err == nil || err == links.ErrNotNewer {
			t.Fatalf("z=%v: %v", z, err)
		}
	}
	// A closing file is never taken as "the same revision again".
	closed := two
	closed.Closed = true
	if _, err := ApplySubFileZ(cfg2, cfg2.Subscriptions[0], closed, true); err != links.ErrNotNewer {
		t.Fatal(err)
	}
}

// Going back to 0.9.22 and forward again: 0.9.22 keeps the fields it knows
// and drops the others, so the copy is applied from the compressed file once more.
func TestStateRoundTripThroughAnOlderApp(t *testing.T) {
	p := newZPair(t, 40)
	full, _ := links.OpenSubFileZ(p.full(1), p.b.Sub, p.s.ReadKey, p.s.Signer)
	cfg, err := ApplySubFileZ(Config{Subscriptions: []Subscription{p.s}}, p.s, full.Bundle, true)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(cfg.Subscriptions[0])
	var generic map[string]any
	json.Unmarshal(raw, &generic)
	if generic["applied_z"] != true || generic["schema"].(float64) != subscriptionSchema {
		t.Fatal(string(raw))
	}
	// What an app that does not know the field writes back.
	delete(generic, "applied_z")
	delete(generic, "etag_z")
	raw, _ = json.Marshal(generic)
	var back Subscription
	if err := json.Unmarshal(raw, &back); err != nil || back.AppliedZ || back.Revision != 1 {
		t.Fatal(err)
	}
	if err := back.validate(); err != nil {
		t.Fatal(err)
	}
}

// Two subscriptions at one source: a missing compressed file of one is not
// held against the other.
func TestZMissingIsKeptPerSubscription(t *testing.T) {
	a := newZFiles(t)
	srv := newZServer(t, a.s)
	b := a
	b.s.ID = hex.EncodeToString(bytes.Repeat([]byte{4}, 16))
	b.b.Sub = bytes.Repeat([]byte{4}, 16)
	b.b.Routes = []links.Route{subRoute("two")}
	seal := func(f zFiles, z bool, rev uint64) []byte {
		bb := f.b
		bb.Revision = rev
		var blob []byte
		var err error
		if z {
			blob, err = links.SealSubFileZ(bb, bb.Sub, f.s.ReadKey, f.key)
		} else {
			blob, err = links.SealSubFile(bb, bb.Sub, f.s.ReadKey, f.key)
		}
		if err != nil {
			t.Fatal(err)
		}
		return blob
	}
	srv.serve(a.s.ID+".bin", "", seal(a, false, 1))
	srv.serve(b.s.ID+".z.bin", "", seal(b, true, 1))
	srv.serve(b.s.ID+".bin", "", seal(b, false, 1))
	a.s.Sources = []string{srv.URL + "/base"}
	b.s.Sources = []string{srv.URL + "/base"}
	var ref SubscriptionRefresher
	out := refresh(&ref, Config{Subscriptions: []Subscription{a.s, b.s}})
	if reqs := srv.asked(); len(reqs) != 3 || reqs[0] != a.s.ID+".z.bin" || reqs[1] != a.s.ID+".bin" || reqs[2] != b.s.ID+".z.bin" {
		t.Fatalf("requests %v", reqs)
	}
	if !out.Config.Subscriptions[1].ETagZ || !out.Config.Subscriptions[1].AppliedZ || out.Config.Subscriptions[0].AppliedZ {
		t.Fatalf("%+v", out.Config.Subscriptions)
	}
	// A is remembered as missing, B is not.
	out = refresh(&ref, out.Config)
	reqs := srv.asked()
	if len(reqs) == 0 || reqs[0] != a.s.ID+".bin" {
		t.Fatalf("requests %v", reqs)
	}
	for _, r := range reqs {
		if r == a.s.ID+".z.bin" {
			t.Fatalf("requests %v", reqs)
		}
	}
}

// A source that keeps an old compressed file must not hide a newer
// first-format file for good.
func TestStaleCompressedFileDoesNotHideANewerFirstFormatFile(t *testing.T) {
	p := newZPair(t, 40)
	srv := newZServer(t, p.s)
	srv.serve(p.s.ID+".z.bin", `"z5"`, p.full(5))
	srv.serve(p.s.ID+".bin", `"b6"`, p.trimmed(6))
	cfg := p.applyLegacy(t, srv.URL+"/base", 5)
	z5, _ := links.OpenSubFileZ(p.full(5), p.b.Sub, p.s.ReadKey, p.s.Signer)
	cfg, err := ApplySubFileZ(cfg, cfg.Subscriptions[0], z5.Bundle, true)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Subscriptions[0].ETag, cfg.Subscriptions[0].ETagSource, cfg.Subscriptions[0].ETagZ = `"z5"`, srv.URL+"/base", true
	var ref SubscriptionRefresher
	out := refresh(&ref, cfg)
	got := out.Config.Subscriptions[0]
	if !out.Changed || got.Revision != 6 || got.AppliedZ || got.ETag != `"b6"` {
		t.Fatalf("%+v", got)
	}
	if reqs := srv.asked(); len(reqs) != 2 || reqs[0] != p.s.ID+".z.bin" || reqs[1] != p.s.ID+".bin" {
		t.Fatalf("requests %v", reqs)
	}
	// Within the period the first-format file is not asked for again.
	srv.serve(p.s.ID+".z.bin", `"z6"`, p.full(6))
	cfg = out.Config
	out = refresh(&ref, cfg)
	if got = out.Config.Subscriptions[0]; got.Revision != 6 || !got.AppliedZ || siteHosts(got) != 40 {
		t.Fatalf("%+v", got)
	}
	srv.asked()
	// Later it is compared again, with the tag, so an unchanged file is a 304.
	srv.serve(p.s.ID+".bin", `"b6"`, p.trimmed(6))
	for k, v := range ref.legacyProbe {
		v.until = time.Now().Add(-time.Second)
		ref.legacyProbe[k] = v
	}
	refresh(&ref, out.Config)
	reqs := srv.asked()
	if len(reqs) != 2 || reqs[1] != p.s.ID+".bin" || srv.ifNone[p.s.ID+".bin"] != `"b6"` && srv.ifNone[p.s.ID+".bin"] != "" {
		t.Fatalf("requests %v", reqs)
	}
	srv.asked()
	for k, v := range ref.legacyProbe {
		v.until = time.Now().Add(-time.Second)
		ref.legacyProbe[k] = v
	}
	refresh(&ref, out.Config)
	if srv.ifNone[p.s.ID+".bin"] != `"b6"` {
		t.Fatalf("no tag on the second comparison: %q", srv.ifNone[p.s.ID+".bin"])
	}
}

// stall answers with headers and part of the body, then waits for the client to give up.
func stall(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Length", "4000")
	w.Write(make([]byte, 10))
	w.(http.Flusher).Flush()
	<-r.Context().Done()
}

func TestStalledCompressedRequestIsRememberedBriefly(t *testing.T) {
	old := subscriptionZTimeout
	subscriptionZTimeout = 300 * time.Millisecond
	t.Cleanup(func() { subscriptionZTimeout = old })
	f := newZFiles(t)
	srv := newZServer(t, f.s)
	srv.mu.Lock()
	srv.handlers[f.s.ID+".z.bin"] = stall
	srv.mu.Unlock()
	srv.serve(f.s.ID+".bin", "", f.legacy(1))
	f.s.Sources = []string{srv.URL + "/base"}
	var ref SubscriptionRefresher
	start := time.Now()
	out := refresh(&ref, Config{Subscriptions: []Subscription{f.s}})
	if !out.Changed || out.Config.Subscriptions[0].Revision != 1 || time.Since(start) > 3*time.Second {
		t.Fatalf("%+v", out.Config.Subscriptions[0])
	}
	if reqs := srv.asked(); len(reqs) != 2 {
		t.Fatalf("requests %v", reqs)
	}
	until := ref.zMissing[subscriptionZStallKey(subscriptionZKey(f.s.Sources[0], f.s.ID), false)]
	if left := time.Until(until); left < subscriptionZStalledFor-10*time.Second || left > subscriptionZStalledFor {
		t.Fatalf("remembered for %v", left)
	}
	// Not asked again while remembered.
	out = refresh(&ref, out.Config)
	if reqs := srv.asked(); len(reqs) != 1 || reqs[0] != f.s.ID+".bin" {
		t.Fatalf("requests %v", reqs)
	}
	// A plain miss is kept longer than a stall, and a stall does not shorten it.
	srv.status(f.s.ID+".z.bin", 404)
	ref = SubscriptionRefresher{}
	f.s.Revision = 0
	refresh(&ref, Config{Subscriptions: []Subscription{f.s}})
	key := subscriptionZKey(f.s.Sources[0], f.s.ID)
	if left := time.Until(ref.zMissing[key]); left < subscriptionZMissingFor-10*time.Second {
		t.Fatalf("remembered for %v", left)
	}
}

// The compressed request adds to the window, it does not take from the
// first-format file: a slow first-format answer that fits the original window
// still arrives after a stalled compressed request.
func TestStalledCompressedRequestDoesNotShrinkTheFirstFormatWindow(t *testing.T) {
	oldZ, oldPlain := subscriptionZTimeout, subscriptionPlainTimeout
	subscriptionZTimeout, subscriptionPlainTimeout = 400*time.Millisecond, 1500*time.Millisecond
	t.Cleanup(func() { subscriptionZTimeout, subscriptionPlainTimeout = oldZ, oldPlain })
	f := newZFiles(t)
	srv := newZServer(t, f.s)
	srv.mu.Lock()
	srv.handlers[f.s.ID+".z.bin"] = stall
	srv.mu.Unlock()
	blob := f.legacy(1)
	srv.mu.Lock()
	srv.handlers[f.s.ID+".bin"] = func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(1300 * time.Millisecond) // more than plain - z, less than plain
		w.Header().Set("Content-Length", strconv.Itoa(len(blob)))
		w.Write(blob)
	}
	srv.mu.Unlock()
	var stats subscriptionFetchStats
	got, _, code := fetchSubscriptionLadder(context.Background(), withSources(f.s, srv.URL+"/base"), srv.URL+"/base", (&netDialer{}).dial, nil, &stats)
	if code != "" || len(got) == 0 || !stats.zStalled {
		t.Fatalf("code %q, stats %+v", code, stats)
	}
}

type netDialer struct{}

func (netDialer) dial(ctx context.Context, network, address string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, address)
}

// However the compressed request fails, the first-format file gets its whole
// original window and the source is not marked failed for it.
func TestCompressedFailureNeverShortensTheFirstFormatWindow(t *testing.T) {
	oldZ, oldPlain := subscriptionZTimeout, subscriptionPlainTimeout
	subscriptionZTimeout, subscriptionPlainTimeout = 500*time.Millisecond, 1500*time.Millisecond
	t.Cleanup(func() { subscriptionZTimeout, subscriptionPlainTimeout = oldZ, oldPlain })
	reset := func(w http.ResponseWriter, r *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			conn.Close()
		}
	}
	cases := []struct {
		name string
		z    http.HandlerFunc
		dial time.Duration // delay before the first connection is made
		// How long the first-format answer takes: more than the original
		// window minus what the compressed request used, less than the window.
		bin time.Duration
	}{
		{"never answers", func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }, 0, 1300 * time.Millisecond},
		{"headers after the budget", func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-time.After(800 * time.Millisecond):
				w.Write(make([]byte, 10))
			case <-r.Context().Done():
			}
		}, 0, 1300 * time.Millisecond},
		{"headers then a stalled body", stall, 0, 1300 * time.Millisecond},
		{"reset after the handshake", reset, 0, 1300 * time.Millisecond},
		{"slow first byte (dial)", nil, 600 * time.Millisecond, 1100 * time.Millisecond},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newZFiles(t)
			srv := newZServer(t, f.s)
			srv.mu.Lock()
			if c.z != nil {
				srv.handlers[f.s.ID+".z.bin"] = c.z
			}
			srv.mu.Unlock()
			blob := f.legacy(1)
			srv.mu.Lock()
			srv.handlers[f.s.ID+".bin"] = func(w http.ResponseWriter, r *http.Request) {
				time.Sleep(c.bin)
				w.Header().Set("Content-Length", strconv.Itoa(len(blob)))
				w.Write(blob)
			}
			srv.mu.Unlock()
			sub := withSources(f.s, srv.URL+"/base")
			var first sync.Once
			dial := func(ctx context.Context, network, address string) (net.Conn, error) {
				if c.dial > 0 {
					first.Do(func() { time.Sleep(c.dial) })
				}
				return (&net.Dialer{}).DialContext(ctx, network, address)
			}
			var stats subscriptionFetchStats
			got, _, code := fetchSubscriptionLadder(context.Background(), sub, srv.URL+"/base", dial, nil, &stats)
			if code != "" || len(got) == 0 || stats.failure != "" {
				t.Fatalf("code %q, stats %+v", code, stats)
			}
			// Through the refresher: applied, and the source is not marked failed.
			var ref SubscriptionRefresher
			ref.directDial = dial
			first = sync.Once{}
			out := refresh(&ref, Config{Subscriptions: []Subscription{sub}})
			if !out.Changed || out.Config.Subscriptions[0].Revision != 1 || len(ref.directFailed) != 0 {
				t.Fatalf("%+v failed %v", out.Config.Subscriptions[0], ref.directFailed)
			}
		})
	}
}

// A source without the compressed file costs no extra time.
func TestMissingCompressedFileCostsNoDelay(t *testing.T) {
	f := newZFiles(t)
	srv := newZServer(t, f.s)
	srv.serve(f.s.ID+".bin", "", f.legacy(1))
	var ref SubscriptionRefresher
	start := time.Now()
	out := refresh(&ref, Config{Subscriptions: []Subscription{withSources(f.s, srv.URL+"/base")}})
	if !out.Changed || time.Since(start) > time.Second {
		t.Fatalf("%v %+v", time.Since(start), out.Config.Subscriptions[0])
	}
}

// A compressed file that opens but cannot be applied here (it carries more
// routes than the configuration takes) leaves the source to the first-format
// file of the same refresh, and is not asked for again for a while.
func TestCompressedFileThatCannotApplyFallsBack(t *testing.T) {
	f := newZFiles(t)
	srv := newZServer(t, f.s)
	bigger := f.b
	bigger.Revision = 2
	bigger.Routes = []links.Route{subRoute("one"), subRoute("two")}
	z, err := links.SealSubFileZ(bigger, bigger.Sub, f.s.ReadKey, f.key)
	if err != nil {
		t.Fatal(err)
	}
	srv.serve(f.s.ID+".z.bin", "", z)
	srv.serve(f.s.ID+".bin", `"b2"`, f.legacy(2))
	f.s.Sources = []string{srv.URL + "/base"}
	cfg := Config{Subscriptions: []Subscription{f.s}}
	for i := range 31 {
		cfg.Routes = append(cfg.Routes, subRoute(fmt.Sprintf("own%d", i)))
	}
	var ref SubscriptionRefresher
	out := refresh(&ref, cfg)
	got := out.Config.Subscriptions[0]
	if !out.Changed || got.Revision != 2 || got.AppliedZ || got.ETag != `"b2"` || len(out.Config.Routes) != 32 {
		t.Fatalf("revision %d, error %q, routes %d", got.Revision, got.LastError, len(out.Config.Routes))
	}
	if reqs := srv.asked(); len(reqs) != 2 || reqs[0] != f.s.ID+".z.bin" || reqs[1] != f.s.ID+".bin" {
		t.Fatalf("requests %v", reqs)
	}
	refresh(&ref, out.Config)
	if reqs := srv.asked(); len(reqs) != 1 || reqs[0] != f.s.ID+".bin" {
		t.Fatalf("requests %v", reqs)
	}
}

// A busy answer on the compressed name without a time to come back sends the
// next refresh to the first-format file; one with a time keeps the source off.
func TestBusyCompressedFileIsSkippedNextTime(t *testing.T) {
	f := newZFiles(t)
	srv := newZServer(t, f.s)
	srv.status(f.s.ID+".z.bin", http.StatusBadGateway)
	srv.serve(f.s.ID+".bin", "", f.legacy(1))
	f.s.Sources = []string{srv.URL + "/base"}
	var ref SubscriptionRefresher
	out := refresh(&ref, Config{Subscriptions: []Subscription{f.s}})
	if out.Changed || len(srv.asked()) != 1 {
		t.Fatalf("%+v", out.Config.Subscriptions[0])
	}
	out = refresh(&ref, out.Config)
	if reqs := srv.asked(); !out.Changed || len(reqs) != 1 || reqs[0] != f.s.ID+".bin" {
		t.Fatalf("requests %v, %+v", reqs, out.Config.Subscriptions[0])
	}
	srv.mu.Lock()
	srv.handlers[f.s.ID+".z.bin"] = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(http.StatusTooManyRequests)
	}
	srv.mu.Unlock()
	ref = SubscriptionRefresher{}
	refresh(&ref, Config{Subscriptions: []Subscription{f.s}})
	if len(ref.zMissing) != 0 || ref.retryAfter[srv.URL+"/base"].IsZero() {
		t.Fatalf("held %v, retry %v", ref.zMissing, ref.retryAfter)
	}
}

// Only a source that gave the first-format file shows that the compressed
// one is missing there: a failing source is not remembered as without it.
func TestZMissingNeedsAFirstFormatAnswer(t *testing.T) {
	f := newZFiles(t)
	srv := newZServer(t, f.s)
	srv.mu.Lock()
	srv.handlers[f.s.ID+".bin"] = func(w http.ResponseWriter, r *http.Request) {
		if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
			conn.Close()
		}
	}
	srv.mu.Unlock()
	f.s.Sources = []string{srv.URL + "/base"}
	var ref SubscriptionRefresher
	refresh(&ref, Config{Subscriptions: []Subscription{f.s}})
	if len(ref.zMissing) != 0 {
		t.Fatalf("held %v", ref.zMissing)
	}
}

// A stall on the direct path does not keep the tunnel from the compressed file.
func TestZStallIsKeptPerPath(t *testing.T) {
	f := newZFiles(t)
	srv := newZServer(t, f.s)
	srv.serve(f.s.ID+".z.bin", "", f.z(1))
	srv.serve(f.s.ID+".bin", "", f.legacy(1))
	f.s.Sources = []string{srv.URL + "/base"}
	ref := SubscriptionRefresher{directDial: func(context.Context, string, string) (net.Conn, error) {
		return nil, fmt.Errorf("unreachable")
	}}
	key := subscriptionZKey(f.s.Sources[0], f.s.ID)
	ref.holdZ(subscriptionZStallKey(key, false), time.Minute)
	out := ref.Refresh(context.Background(), Config{Subscriptions: []Subscription{f.s}}, []SubscriptionDial{(&net.Dialer{}).DialContext})
	if got := out.Config.Subscriptions[0]; !out.Changed || !got.AppliedZ {
		t.Fatalf("%+v", got)
	}
	if reqs := srv.asked(); len(reqs) != 1 || reqs[0] != f.s.ID+".z.bin" {
		t.Fatalf("requests %v", reqs)
	}
}

// The source whose compressed file upgraded a copy of the same revision keeps
// the tag and the first slot, even when a first-format source answered first.
func TestSameRevisionUpgradeKeepsItsSource(t *testing.T) {
	p := newZPair(t, 40)
	legacyOnly := newZServer(t, p.s)
	legacyOnly.serve(p.s.ID+".bin", `"b1"`, p.trimmed(1))
	both := newZServer(t, p.s)
	both.serve(p.s.ID+".z.bin", `"z1"`, p.full(1))
	both.serve(p.s.ID+".bin", `"b1"`, p.trimmed(1))
	cfg := p.applyLegacy(t, legacyOnly.URL+"/base", 1)
	cfg.Subscriptions[0].Sources = []string{legacyOnly.URL + "/base", both.URL + "/base"}
	var ref SubscriptionRefresher
	out := refresh(&ref, cfg)
	got := out.Config.Subscriptions[0]
	if !out.Changed || !got.AppliedZ || siteHosts(got) != 40 || got.ETagSource != both.URL+"/base" || !got.ETagZ || got.ETag != `"z1"` {
		t.Fatalf("%+v", got)
	}
	for _, last := range ref.last {
		if last.source != both.URL+"/base" {
			t.Fatalf("last %v", last)
		}
	}
}

// A comparison of the first-format file that got no answer is due again next time.
func TestLegacyProbeWithoutAnswerIsNotRecorded(t *testing.T) {
	p := newZPair(t, 40)
	srv := newZServer(t, p.s)
	srv.serve(p.s.ID+".z.bin", "", p.full(5))
	srv.mu.Lock()
	srv.handlers[p.s.ID+".bin"] = func(w http.ResponseWriter, r *http.Request) {
		if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
			conn.Close()
		}
	}
	srv.mu.Unlock()
	cfg := p.applyLegacy(t, srv.URL+"/base", 5)
	z5, _ := links.OpenSubFileZ(p.full(5), p.b.Sub, p.s.ReadKey, p.s.Signer)
	cfg, err := ApplySubFileZ(cfg, cfg.Subscriptions[0], z5.Bundle, true)
	if err != nil {
		t.Fatal(err)
	}
	var ref SubscriptionRefresher
	refresh(&ref, cfg)
	if reqs := srv.asked(); len(reqs) < 2 || len(ref.legacyProbe) != 0 {
		t.Fatalf("requests %v, probes %v", reqs, ref.legacyProbe)
	}
	srv.status(p.s.ID+".bin", 404)
	refresh(&ref, cfg)
	if len(ref.legacyProbe) != 1 {
		t.Fatalf("probes %v", ref.legacyProbe)
	}
}
