package tunnel

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	links "github.com/mrgluek/passage-link/link"
)

const testAddress = "https://files.example.org/hidden-path/"

// testList is two sources, the first of them the control.
func testList() []links.TestSource {
	return []links.TestSource{{Label: "cdn", URL: testAddress}, {Label: "direct", URL: "https://other.example.org/"}}
}

// labels are the labels of the sources cfg would use.
func labels(cfg Config) string {
	var out []string
	for _, s := range cfg.TestSources() {
		out = append(out, s.Label)
	}
	return strings.Join(out, ",")
}

// The trusted author sets the sources, an apply without them clears them, and
// nobody else can set them.
func TestSourcesFromTheTrustedAuthorOnly(t *testing.T) {
	sub, _, bundle := subFixture(t)
	bundle.TestSources = testList()
	untrusted, err := ApplySubFile(Config{Subscriptions: []Subscription{sub}}, sub, bundle)
	if err != nil {
		t.Fatal(err)
	}
	if untrusted.Subscriptions[0].TestSources != nil || labels(untrusted) != "" {
		t.Fatal("an untrusted file set sources")
	}
	trustSubscription(t, sub)
	cfg, err := ApplySubFile(Config{Subscriptions: []Subscription{sub}}, sub, bundle)
	if err != nil || labels(cfg) != "cdn,direct" {
		t.Fatalf("%v %q", err, labels(cfg))
	}
	bundle.Revision, bundle.TestSources = 2, testList()[1:]
	if cfg, err = ApplySubFile(cfg, cfg.Subscriptions[0], bundle); err != nil || labels(cfg) != "direct" {
		t.Fatalf("replaced: %v %q", err, labels(cfg))
	}
	bundle.Revision, bundle.TestSources = 3, nil
	cfg, err = ApplySubFile(cfg, cfg.Subscriptions[0], bundle)
	if err != nil || cfg.Subscriptions[0].TestSources != nil || labels(cfg) != "" {
		t.Fatalf("absent sources stayed: %v %q", err, labels(cfg))
	}
	bundle.Revision, bundle.TestSources = 4, testList()
	if cfg, err = ApplySubFile(cfg, cfg.Subscriptions[0], bundle); err != nil {
		t.Fatal(err)
	}
	bad := bundle
	bad.Revision, bad.TestSources = 5, []links.TestSource{{Label: "cdn", URL: "http://files.example.org/"}}
	if _, err = ApplySubFile(cfg, cfg.Subscriptions[0], bad); err == nil {
		t.Fatal("a plain address was applied")
	}
	closed := links.Bundle{V: 2, Kind: "routes", Mode: "replace", Sub: bundle.Sub, Revision: 6, Signer: bundle.Signer, Closed: true, Routes: []links.Route{}}
	cfg, err = ApplySubFile(cfg, cfg.Subscriptions[0], closed)
	if err != nil || cfg.Subscriptions[0].TestSources != nil {
		t.Fatalf("a closed subscription keeps sources: %v", err)
	}
}

func TestSourcesFromTheFirstSubscriptionThatHasThem(t *testing.T) {
	one := func(label string) []links.TestSource {
		return []links.TestSource{{Label: label, URL: "https://example.org/" + label}}
	}
	cfg := Config{Subscriptions: []Subscription{{ID: "a"}, {ID: "b", TestSources: one("b")}, {ID: "c", TestSources: one("c")}}}
	if got := labels(cfg); got != "b" {
		t.Fatal(got)
	}
	cfg.Subscriptions[0].TestSources = one("a")
	if got := labels(cfg); got != "a" {
		t.Fatal(got)
	}
	cfg.Subscriptions[0].Closed, cfg.Subscriptions[1].TestSources = true, nil
	if got := labels(cfg); got != "c" {
		t.Fatal(got)
	}
	cfg.LadderURL = "https://own.example.org/"
	if got := labels(cfg); got != "own" || cfg.TestSources()[0].URL != cfg.LadderURL {
		t.Fatal(got)
	}
	// The override is never stored.
	if b, _ := json.Marshal(cfg); strings.Contains(string(b), "own.example.org") {
		t.Fatal(string(b))
	}
}

// The sources survive a restart and a re-import, a copy stored by an older
// release takes them from the same revision, and an untrusted state loses them.
func TestSourcesStateAndSchema(t *testing.T) {
	sub, key, bundle := subFixture(t)
	trustSubscription(t, sub)
	old := appliedByOlderRelease(t, sub, bundle) // applied without them
	bundle.TestSources = testList()
	cfg, err := ApplySubFile(old, old.Subscriptions[0], bundle)
	if err != nil || labels(cfg) != "cdn,direct" {
		t.Fatalf("same revision after an upgrade: %v %q", err, labels(cfg))
	}
	again, err := SubscribeLink(cfg, subInvite(t, sub, key, nil), false)
	if err != nil || labels(again.Config) != "cdn,direct" {
		t.Fatalf("re-import: %v %q", err, labels(again.Config))
	}
	path := filepath.Join(t.TempDir(), "subscriptions.json")
	if err = SaveSubscriptionState(path, cfg); err != nil {
		t.Fatal(err)
	}
	got, err := RestoreSubscriptionState(Config{Subscriptions: []Subscription{sub}}, path)
	if err != nil || labels(got) != "cdn,direct" {
		t.Fatalf("restore: %v %q", err, labels(got))
	}
	AuthorKey = ""
	got, err = RestoreSubscriptionState(Config{Subscriptions: []Subscription{sub}}, path)
	if err != nil || labels(got) != "" {
		t.Fatalf("restore without a trusted author: %v %q", err, labels(got))
	}
}

// The publisher's stored files, with sources and from before them, in both
// formats.
func TestSourcesVectors(t *testing.T) {
	raw, err := os.ReadFile("../third_party/passage-link/link/testdata/testsources-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		PublicKey   string             `json:"public_key_hex"`
		ID          string             `json:"id_hex"`
		ReadKey     string             `json:"read_key_hex"`
		TestSources []links.TestSource `json:"test_sources"`
		Bin         string             `json:"bin_hex"`
		ZBin        string             `json:"zbin_hex"`
		BinWithout  string             `json:"bin_without_hex"`
		ZBinWithout string             `json:"zbin_without_hex"`
	}
	if err = json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	unhex := func(text string) []byte {
		b, err := hex.DecodeString(text)
		if err != nil || len(b) == 0 {
			t.Fatal(err)
		}
		return b
	}
	id, read, pub := unhex(v.ID), unhex(v.ReadKey), ed25519.PublicKey(unhex(v.PublicKey))
	sub := Subscription{ID: v.ID, Name: "Example", Signer: pub, Sources: []string{"https://example.org/sub"}, ReadKey: read}
	trustSubscription(t, sub)
	if len(v.TestSources) != 2 {
		t.Fatal(v.TestSources)
	}
	for name, c := range map[string]struct {
		file string
		z    bool
		want []links.TestSource
	}{
		".bin": {v.Bin, false, v.TestSources}, ".z.bin": {v.ZBin, true, v.TestSources},
		"old .bin": {v.BinWithout, false, nil}, "old .z.bin": {v.ZBinWithout, true, nil},
	} {
		open := links.OpenSubFile
		if c.z {
			open = links.OpenSubFileZ
		}
		opened, err := open(unhex(c.file), id, read, pub)
		if err != nil {
			t.Fatal(name, err)
		}
		cfg, err := ApplySubFileZ(Config{Subscriptions: []Subscription{sub}}, sub, opened.Bundle, c.z)
		if err != nil || len(cfg.Routes) != 1 || !slices.Equal(cfg.TestSources(), c.want) {
			t.Fatalf("%s: %v, %d routes, %v", name, err, len(cfg.Routes), labels(cfg))
		}
	}
}

// The traffic the apps announce, from the sources and routes there are.
func TestLadderPlan(t *testing.T) {
	const climb = 7_667_712
	sources := func(n int) []Subscription {
		list := []links.TestSource{{Label: "cdn", URL: testAddress}, {Label: "direct", URL: testAddress}, {Label: "cf", URL: testAddress}, {Label: "x", URL: testAddress}}
		return []Subscription{{ID: "a", TestSources: list[:n]}}
	}
	routes := []links.Route{subRoute("one"), subRoute("two"), subRoute("three")}
	var many []links.Route
	for i := range 15 {
		many = append(many, subRoute(fmt.Sprintf("r%d", i)))
	}
	soar := links.Route{ID: "dns", Type: "soar", Wire: "soar-v1", Priority: 100, Params: map[string]any{"zone": "t.example.org", "key": bytes.Repeat([]byte{4}, 32)}}
	for name, c := range map[string]struct {
		cfg    Config
		routes int
		bytes  int
		capped bool
	}{
		"no sources":          {Config{Routes: routes}, 0, 0, false},
		"direct only":         {Config{Subscriptions: sources(1)}, 0, climb, false},
		"routes use one":      {Config{Subscriptions: sources(3), Routes: routes[:2]}, 2, 5 * climb, false},
		"three and three":     {Config{Subscriptions: sources(3), Routes: routes}, 3, 6 * climb, false},
		"under the limit":     {Config{Subscriptions: sources(2), Routes: many[:11]}, 11, 13 * climb, false},
		"more than the limit": {Config{Subscriptions: sources(2), Routes: many}, 15, 100_000_000, true},
		"dns and off routes":  {Config{Subscriptions: sources(1), Routes: append([]links.Route{soar}, routes...), RouteEdits: map[string]RouteEdit{"one": {Off: true}}}, 2, 3 * climb, false},
	} {
		p := c.cfg.LadderPlan()
		if p.Routes != c.routes || p.Bytes != c.bytes || p.Capped != c.capped || strings.Join(p.Sources, ",") != labels(c.cfg) {
			t.Errorf("%s: %+v", name, p)
		}
	}
}

// Nothing the app shows, reports or logs carries the address, also when the
// downloads fail with errors that name it.
func TestTestFilesAddressIsNeverShown(t *testing.T) {
	ladderVars(t, time.Second, 2*time.Second, ladderBudget)
	failing := func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("cannot reach files.example.org")
	}
	tt := ladderTunnel(t, "", failing, failing)
	tt.cfg.Subscriptions = []Subscription{{ID: strings.Repeat("01", 16), Name: "Example", TestSources: testList()[:1]}}
	if !tt.ExtendedAvailable() {
		t.Fatal("not available")
	}
	var progress []LadderProgress
	d := tt.DiagnoseExtended(context.Background(), func(p LadderProgress) { progress = append(progress, p) })
	rows := ladderRows(d)
	if len(rows) != 2 || rows[0].Ladder.Failed == 0 || rows[0].Ladder.Source != "cdn" {
		t.Fatalf("%+v", rows)
	}
	seen := []any{d, tt.Status(500), progress}
	b, err := json.Marshal(seen)
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"files.example.org", "hidden-path"} {
		if strings.Contains(string(b), part) {
			t.Fatalf("%q is in %s", part, b)
		}
	}
}

func TestSizeLadderWithoutSources(t *testing.T) {
	for name, set := range map[string]func(*Config){
		"none":                   func(*Config) {},
		"a subscription without": func(c *Config) { c.Subscriptions = []Subscription{{ID: strings.Repeat("01", 16)}} },
		"plain override":         func(c *Config) { c.LadderURL = "http://example.org/files" },
		"user info":              func(c *Config) { c.LadderURL = "https://u:p@example.org/" },
		"query":                  func(c *Config) { c.LadderURL = "https://example.org/?key=1" },
		"no host":                func(c *Config) { c.LadderURL = "https:///files" },
	} {
		t.Run(name, func(t *testing.T) {
			var dials atomic.Int32
			tt := ladderTunnel(t, "", failDialer(&dials), failDialer(&dials))
			set(&tt.cfg)
			d := tt.DiagnoseExtended(context.Background(), nil)
			if tt.ExtendedAvailable() || len(ladderRows(d)) != 0 || dials.Load() != 0 {
				t.Fatalf("%d dials, %+v", dials.Load(), d.Rows)
			}
		})
	}
}
