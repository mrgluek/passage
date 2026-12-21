package tunnel

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	links "github.com/mrgluek/passage-link/link"
)

func subscribedConfig(t *testing.T) Config {
	t.Helper()
	sub, _, bundle := subFixture(t)
	cfg, err := ApplySubFile(Config{Subscriptions: []Subscription{sub}}, sub, bundle)
	if err != nil || len(cfg.Subscriptions[0].RouteIDs) != 1 {
		t.Fatal("subscription fixture", err)
	}
	return cfg
}

func TestLegacyLinkKeepsSubscriptions(t *testing.T) {
	existing := subscribedConfig(t)
	key := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	result, err := ImportLink(existing, "passage://tunnel?v=1&zone=tunnel.example.org&key="+key, false)
	if err != nil {
		t.Fatal(err)
	}
	got := result.Config
	if len(got.Subscriptions) != 1 || len(got.Subscriptions[0].RouteIDs) != 1 || got.Subscriptions[0].Revision != 1 {
		t.Fatalf("subscriptions lost: %+v", got.Subscriptions)
	}
	ids := map[string]bool{}
	for _, r := range got.Routes {
		ids[r.ID] = true
	}
	if !ids["one"] || !ids["legacy-dns"] || len(got.Routes) != 2 {
		t.Fatalf("routes %v, want the subscription route and the legacy one", ids)
	}
}

func TestReplaceLinkLetsSubscriptionApplyAgain(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	old := AuthorKey
	AuthorKey = base64.RawURLEncoding.EncodeToString(pub)
	t.Cleanup(func() { AuthorKey = old })
	existing := subscribedConfig(t)
	existing.Subscriptions[0].ETag, existing.Subscriptions[0].ETagSource = `"one"`, "https://example.org/sub"
	other := links.Route{ID: "second", Type: "soar", Wire: "soar-v1", Priority: 100, Params: map[string]any{"zone": "tunnel.example.org", "key": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))}}
	raw, err := links.Encode(links.Bundle{V: 2, Kind: "routes", Mode: "replace", Routes: []links.Route{other}}, key)
	if err != nil {
		t.Fatal(err)
	}
	uri, _ := links.URI(raw, "")
	result, err := ImportLink(existing, uri, false)
	if err != nil {
		t.Fatal(err)
	}
	sub := result.Config.Subscriptions[0]
	if len(sub.RouteIDs) != 0 {
		t.Fatalf("route ids %v after replace", sub.RouteIDs)
	}
	if sub.Revision != 0 || sub.ETag != "" {
		t.Fatalf("revision %d tag %q: the same revision would never be applied again", sub.Revision, sub.ETag)
	}
	_, _, bundle := subFixture(t)
	bundle.Signer = sub.Signer
	again, err := ApplySubFile(result.Config, sub, bundle)
	if err != nil || len(again.Subscriptions[0].RouteIDs) != 1 {
		t.Fatalf("re-apply: %v", err)
	}
}

func TestClosedSubscriptionDropsSitesAndApps(t *testing.T) {
	sub, _, bundle := subFixture(t)
	sub.Sites = []links.SiteGroup{{Via: links.SiteViaTunnel, Hosts: []string{"example.org"}}}
	sub.Apps = []links.AppGroup{{Label: "app", Via: links.AppViaTunnelOnly, Targets: []string{"example.org:443"}}}
	sub.Canaries = []string{"a.example.org:443"}
	sub.Revision, sub.RouteIDs = 1, []string{"one"}
	cfg := Config{Subscriptions: []Subscription{sub}, Routes: []links.Route{subRoute("one")}}
	bundle.Revision, bundle.Closed, bundle.Routes = 2, true, nil
	next, err := ApplySubFile(cfg, sub, bundle)
	if err != nil {
		t.Fatal(err)
	}
	closed := next.Subscriptions[0]
	if !closed.Closed || len(closed.Sites) != 0 || len(closed.Apps) != 0 || len(closed.Canaries) != 0 {
		t.Fatalf("closed subscription keeps rules: %+v", closed)
	}
	if len(next.SiteGroups()) != 0 || len(next.AppGroups()) != 0 {
		t.Fatal("rules of a closed subscription still apply")
	}
}

func TestRemoveSubscriptionByIDPrefix(t *testing.T) {
	a, _, _ := subFixture(t)
	b, c := a, a
	b.ID = "aabbccdd" + a.ID[8:]
	c.ID = "aabbccee" + a.ID[8:]
	cfg := Config{Subscriptions: []Subscription{a, b, c}}
	if _, err := RemoveSubscription(cfg, "aabbcc"); err == nil || err.Error() != "ambiguous subscription id" {
		t.Fatalf("ambiguous prefix: %v", err)
	}
	if _, err := RemoveSubscription(cfg, "aab"); err == nil {
		t.Fatal("a 3 character prefix removed something")
	}
	if _, err := RemoveSubscription(cfg, "ffffffff"); err == nil || err.Error() != "unknown subscription" {
		t.Fatalf("unknown prefix: %v", err)
	}
	got, err := RemoveSubscription(cfg, b.ID[:8]) // what status shows
	if err != nil || len(got.Subscriptions) != 2 || got.Subscriptions[0].ID != a.ID || got.Subscriptions[1].ID != c.ID {
		t.Fatalf("prefix removal: %v %+v", err, got.Subscriptions)
	}
	if got, err = RemoveSubscription(cfg, c.ID); err != nil || len(got.Subscriptions) != 2 {
		t.Fatalf("exact id: %v", err)
	}
	if len(cfg.Subscriptions) != 3 {
		t.Fatal("input changed")
	}
}

func TestParseLinkErrorDoesNotEchoTheLink(t *testing.T) {
	for _, link := range []string{
		"passage://tunnel?v=1&zone=secret.example.org&key=SECRET\x01KEY",
		"pass age://tunnel?zone=secret.example.org&key=SECRETKEY",
		"passage://tunnel:99999999?zone=secret.example.org&key=SECRETKEY%zz",
	} {
		_, err := ParseLink(link)
		if err == nil {
			t.Fatalf("%q accepted", link)
		}
		if strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "secret.example.org") {
			t.Fatalf("error echoes the link: %v", err)
		}
	}
}

func TestSavedStateKeepsOnlySubscriptionLists(t *testing.T) {
	sub, _, _ := subFixture(t)
	sub.Canaries = []string{"a.example.org:443"}
	sub.References = []string{"r.example.org:443"}
	cfg := Config{
		Subscriptions: []Subscription{sub},
		// What -canaries, -references and a static link put on top.
		Canaries: []string{"flag.example.org:443"}, References: []string{"flag-ref.example.org:443"},
		DoT: []string{"dot.example.org:853"}, DoH: []links.DoHServer{{URL: "https://doh.example.org/dns-query"}}, UpdateSources: []string{"https://example.org/repo"},
	}
	path := t.TempDir() + "/state.json"
	if err := SaveSubscriptionStateTo(PlainState(path), cfg); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var saved Config
	if err := json.Unmarshal(raw, &saved); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(saved.Canaries, sub.Canaries) || !slices.Equal(saved.References, sub.References) {
		t.Fatalf("canaries %v references %v: a run's own lists were saved", saved.Canaries, saved.References)
	}
	if len(saved.DoT) != 0 || len(saved.DoH) != 0 || len(saved.UpdateSources) != 0 {
		t.Fatalf("static settings saved: %v %v %v", saved.DoT, saved.DoH, saved.UpdateSources)
	}
}
