package tunnel

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"testing"

	links "github.com/mrgluek/passage-link/link"
)

func guestRoute(id string) links.Route {
	return links.Route{ID: id, Type: "turn", Wire: "turn-v2", Use: "reserve", Params: map[string]any{
		"exit": "198.51.100.1:34780", "key": bytes.Repeat([]byte{5}, 32),
		"providers": []any{map[string]any{"kind": "service-guest", "cfg": map[string]any{"call1": `{"url":"https://api.example.org/"}`}}}}}
}
func secretRoute(id string) links.Route {
	return links.Route{ID: id, Type: "turn", Wire: "turn-v2", Use: "reserve", Params: map[string]any{
		"exit": "198.51.100.1:34780", "key": bytes.Repeat([]byte{5}, 32),
		"providers": []any{map[string]any{"kind": "secret", "cfg": map[string]any{"secret": "s"}, "relays": []any{"turn:turn.example.org:3478"}}}}}
}

func routeIDs(cfg Config) []string {
	var ids []string
	for _, r := range cfg.Routes {
		ids = append(ids, r.ID)
	}
	return ids
}

// A provider script is a list of requests its publisher wrote. A plain link
// or a link signed by anyone but the trusted author must not install one.
func TestProviderScriptsNeedTheTrustedAuthor(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	old := AuthorKey
	AuthorKey = base64.RawURLEncoding.EncodeToString(pub)
	defer func() { AuthorKey = old }()
	link := func(signer ed25519.PrivateKey) string {
		raw, err := links.Encode(links.Bundle{V: 2, Kind: "routes", Mode: "merge", Routes: []links.Route{guestRoute("script"), secretRoute("plain"), subRoute("other")}}, signer)
		if err != nil {
			t.Fatal(err)
		}
		uri, _ := links.URI(raw, "")
		return uri
	}
	for name, c := range map[string]struct {
		signer ed25519.PrivateKey
		want   int
	}{"unsigned": {nil, 2}, "other signer": {other, 2}, "trusted": {key, 3}} {
		result, err := ImportLink(Config{}, link(c.signer), false)
		if err != nil {
			t.Fatal(name, err)
		}
		if len(result.Config.Routes) != c.want || (c.want == 3) != containsID(routeIDs(result.Config), "script") {
			t.Fatalf("%s: installed %v", name, routeIDs(result.Config))
		}
		if !containsID(routeIDs(result.Config), "plain") {
			t.Fatalf("%s: a route without a script was dropped", name)
		}
	}
}

func containsID(ids []string, id string) bool {
	for _, i := range ids {
		if i == id {
			return true
		}
	}
	return false
}

func TestProviderScriptsInASubscriptionNeedTheTrustedAuthor(t *testing.T) {
	s, _, b := subFixture(t)
	b.Routes = []links.Route{guestRoute("script"), secretRoute("plain")}
	cfg, err := ApplySubFile(Config{Subscriptions: []Subscription{s}}, s, b)
	if err != nil {
		t.Fatal(err)
	}
	if ids := routeIDs(cfg); len(ids) != 1 || ids[0] != "plain" {
		t.Fatalf("untrusted subscription installed %v", ids)
	}
	// The trusted author's own subscription may.
	old := AuthorKey
	AuthorKey = base64.RawURLEncoding.EncodeToString(s.Signer)
	defer func() { AuthorKey = old }()
	cfg, err = ApplySubFile(Config{Subscriptions: []Subscription{s}}, s, b)
	if err != nil {
		t.Fatal(err)
	}
	if ids := routeIDs(cfg); len(ids) != 2 {
		t.Fatalf("trusted subscription installed %v", ids)
	}
}
