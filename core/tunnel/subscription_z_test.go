package tunnel

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	links "github.com/mrgluek/passage-link/link"
)

// zServer serves the two subscription files of one subscription and records
// what was asked for.
type zServer struct {
	*httptest.Server
	mu       sync.Mutex
	paths    []string
	ifNone   map[string]string
	handlers map[string]http.HandlerFunc
}

func newZServer(t *testing.T, s Subscription) *zServer {
	t.Helper()
	z := &zServer{ifNone: map[string]string{}, handlers: map[string]http.HandlerFunc{}}
	z.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		z.mu.Lock()
		z.paths = append(z.paths, strings.TrimPrefix(r.URL.Path, "/base/"))
		z.ifNone[strings.TrimPrefix(r.URL.Path, "/base/")] = r.Header.Get("If-None-Match")
		h := z.handlers[strings.TrimPrefix(r.URL.Path, "/base/")]
		z.mu.Unlock()
		if h == nil {
			http.NotFound(w, r)
			return
		}
		h(w, r)
	}))
	t.Cleanup(z.Close)
	subscriptionTestHTTP, subscriptionTestNoZ = true, false
	t.Cleanup(func() { subscriptionTestHTTP, subscriptionTestNoZ = false, true })
	return z
}

func (z *zServer) serve(name, etag string, blob []byte) {
	z.mu.Lock()
	defer z.mu.Unlock()
	z.handlers[name] = func(w http.ResponseWriter, r *http.Request) {
		if etag != "" {
			if r.Header.Get("If-None-Match") == etag {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", etag)
		}
		w.Write(blob)
	}
}

func (z *zServer) status(name string, code int) {
	z.mu.Lock()
	defer z.mu.Unlock()
	z.handlers[name] = func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(code) }
}

func (z *zServer) asked() []string {
	z.mu.Lock()
	defer z.mu.Unlock()
	out := z.paths
	z.paths = nil
	return out
}

type zFiles struct {
	s      Subscription
	key    ed25519.PrivateKey
	b      links.Bundle
	legacy func(rev uint64) []byte
	z      func(rev uint64) []byte
}

func newZFiles(t *testing.T) zFiles {
	t.Helper()
	s, key, b := subFixture(t)
	f := zFiles{s: s, key: key, b: b}
	seal := func(z bool) func(uint64) []byte {
		return func(rev uint64) []byte {
			bb := b
			bb.Revision = rev
			var blob []byte
			var err error
			if z {
				blob, err = links.SealSubFileZ(bb, bb.Sub, s.ReadKey, key)
			} else {
				blob, err = links.SealSubFile(bb, bb.Sub, s.ReadKey, key)
			}
			if err != nil {
				t.Fatal(err)
			}
			return blob
		}
	}
	f.legacy, f.z = seal(false), seal(true)
	return f
}

func refresh(ref *SubscriptionRefresher, cfg Config) SubscriptionRefreshResult {
	return ref.Refresh(context.Background(), cfg, nil)
}

func TestCompressedFileIsAskedForFirst(t *testing.T) {
	f := newZFiles(t)
	srv := newZServer(t, f.s)
	srv.serve(f.s.ID+".z.bin", `"z1"`, f.z(1))
	srv.serve(f.s.ID+".bin", `"b1"`, f.legacy(1))
	f.s.Sources = []string{srv.URL + "/base"}
	var ref SubscriptionRefresher
	out := refresh(&ref, Config{Subscriptions: []Subscription{f.s}})
	got := out.Config.Subscriptions[0]
	if !out.Changed || got.Revision != 1 || got.ETag != `"z1"` || !got.ETagZ || len(out.Config.Routes) != 1 {
		t.Fatalf("%+v", got)
	}
	if p := srv.asked(); len(p) != 1 || p[0] != f.s.ID+".z.bin" {
		t.Fatalf("requests %v", p)
	}
	// The tag belongs to the compressed file: the next request is conditional on it.
	again := refresh(&ref, out.Config)
	if again.Changed || again.Config.Subscriptions[0].LastError != "unchanged" || !again.Config.Subscriptions[0].ETagZ {
		t.Fatalf("%+v", again.Config.Subscriptions[0])
	}
	if srv.ifNone[f.s.ID+".z.bin"] != `"z1"` {
		t.Fatal("no conditional request")
	}
}

func TestMissingCompressedFileFallsBackAndIsRemembered(t *testing.T) {
	f := newZFiles(t)
	srv := newZServer(t, f.s)
	srv.serve(f.s.ID+".bin", `"b1"`, f.legacy(1))
	f.s.Sources = []string{srv.URL + "/base"}
	var ref SubscriptionRefresher
	out := refresh(&ref, Config{Subscriptions: []Subscription{f.s}})
	got := out.Config.Subscriptions[0]
	if !out.Changed || got.Revision != 1 || got.ETagZ || got.ETag != `"b1"` {
		t.Fatalf("%+v", got)
	}
	if p := srv.asked(); len(p) != 2 || p[0] != f.s.ID+".z.bin" || p[1] != f.s.ID+".bin" {
		t.Fatalf("requests %v", p)
	}
	// Remembered: the next refresh goes straight to the first-format file.
	second := refresh(&ref, out.Config)
	if p := srv.asked(); len(p) != 1 || p[0] != f.s.ID+".bin" || second.Config.Subscriptions[0].LastError != "unchanged" {
		t.Fatalf("requests %v", p)
	}
	// Forgotten after the period: asked for again.
	for k := range ref.zMissing {
		ref.zMissing[k] = time.Now().Add(-time.Second)
	}
	refresh(&ref, out.Config)
	if p := srv.asked(); len(p) != 2 || p[0] != f.s.ID+".z.bin" {
		t.Fatalf("requests %v", p)
	}
}

func TestUnusableCompressedFileFallsBack(t *testing.T) {
	f := newZFiles(t)
	good := f.z(1)
	flipped := bytes.Clone(good)
	flipped[40] ^= 1
	huge := make([]byte, links.MaxSubFileBytesZ+links.SubFileOverhead+1)
	for name, served := range map[string][]byte{
		"flipped byte":      flipped,
		"truncated":         good[:len(good)-10],
		"wrong format":      f.legacy(1),
		"over the cap":      huge,
		"empty":             nil,
		"older than stored": f.z(1),
	} {
		t.Run(name, func(t *testing.T) {
			srv := newZServer(t, f.s)
			srv.serve(f.s.ID+".z.bin", "", served)
			srv.serve(f.s.ID+".bin", "", f.legacy(2))
			s := f.s
			s.Sources = []string{srv.URL + "/base"}
			if name == "older than stored" {
				s.Revision = 2
				srv.serve(f.s.ID+".bin", "", f.legacy(3))
			}
			var ref SubscriptionRefresher
			out := refresh(&ref, Config{Subscriptions: []Subscription{s}})
			got := out.Config.Subscriptions[0]
			want := uint64(2)
			if name == "older than stored" {
				want = 3
			}
			if !out.Changed || got.Revision != want || got.ETagZ {
				t.Fatalf("revision %d, error %q", got.Revision, got.LastError)
			}
			if p := srv.asked(); len(p) != 2 || p[1] != f.s.ID+".bin" {
				t.Fatalf("requests %v", p)
			}
		})
	}
}

// Neither file may take the stored revision back, whichever answers.
func TestNoDowngradeFromEitherFile(t *testing.T) {
	f := newZFiles(t)
	srv := newZServer(t, f.s)
	srv.serve(f.s.ID+".z.bin", "", f.z(3))
	srv.serve(f.s.ID+".bin", "", f.legacy(3))
	f.s.Sources = []string{srv.URL + "/base"}
	f.s.Revision = 5
	var ref SubscriptionRefresher
	out := refresh(&ref, Config{Subscriptions: []Subscription{f.s}})
	got := out.Config.Subscriptions[0]
	if out.Changed || got.Revision != 5 || got.LastError != "rollback" {
		t.Fatalf("%+v", got)
	}
	// The same revision from the compressed file is "unchanged", never applied twice.
	srv.serve(f.s.ID+".z.bin", "", f.z(5))
	ref = SubscriptionRefresher{}
	out = refresh(&ref, Config{Subscriptions: []Subscription{f.s}})
	if out.Config.Subscriptions[0].LastError != "unchanged" || out.Config.Subscriptions[0].Revision != 5 {
		t.Fatalf("%+v", out.Config.Subscriptions[0])
	}
	// A newer first-format file is taken when the compressed one is behind.
	srv.serve(f.s.ID+".z.bin", "", f.z(4))
	srv.serve(f.s.ID+".bin", "", f.legacy(6))
	ref = SubscriptionRefresher{}
	out = refresh(&ref, Config{Subscriptions: []Subscription{f.s}})
	if !out.Changed || out.Config.Subscriptions[0].Revision != 6 {
		t.Fatalf("%+v", out.Config.Subscriptions[0])
	}
}

func TestBusyCompressedFileIsNotRetriedOnTheOtherName(t *testing.T) {
	f := newZFiles(t)
	srv := newZServer(t, f.s)
	srv.status(f.s.ID+".z.bin", http.StatusServiceUnavailable)
	srv.serve(f.s.ID+".bin", "", f.legacy(1))
	f.s.Sources = []string{srv.URL + "/base"}
	var ref SubscriptionRefresher
	out := refresh(&ref, Config{Subscriptions: []Subscription{f.s}})
	if out.Changed || out.Config.Subscriptions[0].LastError != "http" {
		t.Fatalf("%+v", out.Config.Subscriptions[0])
	}
	if p := srv.asked(); len(p) != 1 {
		t.Fatalf("requests %v", p)
	}
}

func TestUnreachableSourceIsTriedOnce(t *testing.T) {
	f := newZFiles(t)
	f.s.Sources = []string{"http://192.0.2.1/base"}
	var dials int
	var mu sync.Mutex
	subscriptionTestHTTP, subscriptionTestNoZ = true, false
	t.Cleanup(func() { subscriptionTestHTTP, subscriptionTestNoZ = false, true })
	ref := SubscriptionRefresher{directDial: func(context.Context, string, string) (net.Conn, error) {
		mu.Lock()
		dials++
		mu.Unlock()
		return nil, fmt.Errorf("unreachable")
	}}
	out := refresh(&ref, Config{Subscriptions: []Subscription{f.s}})
	if out.Changed || dials != 1 {
		t.Fatalf("dials %d", dials)
	}
}

func TestCompressedFileCarriesMoreSiteGroups(t *testing.T) {
	f := newZFiles(t)
	old := AuthorKey
	AuthorKey = base64.RawURLEncoding.EncodeToString(f.s.Signer)
	t.Cleanup(func() { AuthorKey = old })
	for i := range 40 {
		f.b.Sites = append(f.b.Sites, links.SiteGroup{Via: links.SiteViaSmart, Hosts: []string{fmt.Sprintf("host%d.example.org", i)}})
	}
	z, err := links.SealSubFileZ(f.b, f.b.Sub, f.s.ReadKey, f.key)
	if err != nil {
		t.Fatal(err)
	}
	trimmed := f.b
	trimmed.Sites = f.b.Sites[:16]
	legacy, err := links.SealSubFile(trimmed, trimmed.Sub, f.s.ReadKey, f.key)
	if err != nil {
		t.Fatal(err)
	}
	srv := newZServer(t, f.s)
	srv.serve(f.s.ID+".z.bin", "", z)
	srv.serve(f.s.ID+".bin", "", legacy)
	f.s.Sources = []string{srv.URL + "/base"}
	var ref SubscriptionRefresher
	out := refresh(&ref, Config{Subscriptions: []Subscription{f.s}})
	got := out.Config.Subscriptions[0]
	var hosts int
	for _, g := range got.Sites {
		hosts += len(g.Hosts)
	}
	if !out.Changed || hosts != 40 {
		t.Fatalf("hosts %d, error %q", hosts, got.LastError)
	}
	// Without the compressed file only the first 16 groups arrive.
	srv.status(f.s.ID+".z.bin", 404)
	ref = SubscriptionRefresher{}
	f.s.Sites = nil
	out = refresh(&ref, Config{Subscriptions: []Subscription{f.s}})
	hosts = 0
	for _, g := range out.Config.Subscriptions[0].Sites {
		hosts += len(g.Hosts)
	}
	if hosts != 16 {
		t.Fatalf("hosts %d", hosts)
	}
}

// A closing file in both names closes the subscription; one served only as
// the first-format file is found when the compressed one is missing.
func TestClosedThroughCompressedFile(t *testing.T) {
	f := newZFiles(t)
	srv := newZServer(t, f.s)
	id := f.b.Sub
	closedZ, err := links.SealClosedSubFileZ(id, f.s.ReadKey, 2, f.key)
	if err != nil {
		t.Fatal(err)
	}
	srv.serve(f.s.ID+".z.bin", "", closedZ)
	srv.serve(f.s.ID+".bin", "", f.legacy(1))
	f.s.Sources = []string{srv.URL + "/base"}
	f.s.Revision = 1
	var ref SubscriptionRefresher
	out := refresh(&ref, Config{Subscriptions: []Subscription{f.s}})
	if !out.Changed || !out.Config.Subscriptions[0].Closed {
		t.Fatalf("%+v", out.Config.Subscriptions[0])
	}
}

func TestListedCapsAreSeparate(t *testing.T) {
	if links.MaxSubFileBytesZ >= links.MaxSubFileBytes {
		t.Fatal("the compressed cap is the smaller one")
	}
}

// A missing compressed file costs one small request on the connection that
// then carries the first-format request: no second connection, no waiting.
func TestMissingCompressedFileAddsNoConnection(t *testing.T) {
	f := newZFiles(t)
	srv := newZServer(t, f.s)
	srv.serve(f.s.ID+".bin", "", f.legacy(1))
	f.s.Sources = []string{srv.URL + "/base"}
	var dials int
	var mu sync.Mutex
	plain := &net.Dialer{}
	ref := SubscriptionRefresher{directDial: func(ctx context.Context, network, address string) (net.Conn, error) {
		mu.Lock()
		dials++
		mu.Unlock()
		return plain.DialContext(ctx, network, address)
	}}
	start := time.Now()
	out := refresh(&ref, Config{Subscriptions: []Subscription{f.s}})
	if !out.Changed || dials != 1 || time.Since(start) > 2*time.Second {
		t.Fatalf("dials %d, took %v", dials, time.Since(start))
	}
	if p := srv.asked(); len(p) != 2 {
		t.Fatalf("requests %v", p)
	}
}

// Any answer ends the direct ladder, a missing compressed file included, and
// the ladder keeps skipping the compressed file once it is known to be missing.
func TestLadderStopsAtTheFirstAnswerAndHonoursSkip(t *testing.T) {
	f := newZFiles(t)
	srv := newZServer(t, f.s)
	srv.serve(f.s.ID+".bin", "", f.legacy(1))
	var steps int
	next := func(context.Context, string, string) (net.Conn, error) {
		steps++
		return nil, fmt.Errorf("not reached")
	}
	var stats subscriptionFetchStats
	blob, _, code := fetchSubscriptionLadder(context.Background(), withSources(f.s, srv.URL+"/base"), srv.URL+"/base", (&net.Dialer{}).DialContext, []SubscriptionDial{next}, &stats)
	if code != "" || len(blob) == 0 || steps != 0 || !stats.zMissing || stats.z {
		t.Fatalf("code %q, steps %d, stats %+v", code, steps, stats)
	}
	srv.asked()
	stats = subscriptionFetchStats{skipZ: true}
	if _, _, code = fetchSubscriptionLadder(context.Background(), withSources(f.s, srv.URL+"/base"), srv.URL+"/base", (&net.Dialer{}).DialContext, []SubscriptionDial{next}, &stats); code != "" {
		t.Fatal(code)
	}
	if p := srv.asked(); len(p) != 1 || p[0] != f.s.ID+".bin" {
		t.Fatalf("requests %v", p)
	}
}

func withSources(s Subscription, sources ...string) Subscription {
	s.Sources = sources
	return s
}
