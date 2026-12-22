package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	links "github.com/mrgluek/passage-link/link"
	"github.com/mrgluek/passage/core/tunnel"
)

// A merge link given at every start must not collide with a route a trusted
// subscription has held since, as saved and read back.
func TestImportLinksKeepsTheTrustedSubscriptionRoute(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	old := tunnel.AuthorKey
	tunnel.AuthorKey = base64.RawURLEncoding.EncodeToString(pub)
	t.Cleanup(func() { tunnel.AuthorKey = old })
	route := func(id string, priority int) links.Route {
		return links.Route{ID: id, Type: "soar", Wire: "soar-v1", Priority: uint16(priority), Params: map[string]any{"zone": "tunnel.example.org", "key": bytes.Repeat([]byte{7}, 32)}}
	}
	link := func(signer ed25519.PrivateKey, routes ...links.Route) string {
		raw, err := links.Encode(links.Bundle{V: 2, Kind: "routes", Mode: "merge", Routes: routes}, signer)
		if err != nil {
			t.Fatal(err)
		}
		uri, _ := links.URI(raw, "")
		return uri
	}
	file := tunnel.PlainState(filepath.Join(t.TempDir(), "state.json"))
	if err := tunnel.SaveSubscriptionStateTo(file, tunnel.Config{
		Routes: []links.Route{route("a", 100)},
		Subscriptions: []tunnel.Subscription{{
			ID: strings.Repeat("01", 16), Name: "Example", Signer: pub, Revision: 3, RouteIDs: []string{"a"},
			Sources: []string{"https://example.org/sub"}, ReadKey: bytes.Repeat([]byte{2}, 32),
		}},
	}); err != nil {
		t.Fatal(err)
	}
	raw, err := file.Read()
	if err != nil {
		t.Fatal(err)
	}
	var saved tunnel.Config
	if err := json.Unmarshal(raw, &saved); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"identical route":          link(key, route("a", 100)),
		"replaced by the takeover": link(key, route("a", 10)),
		"untrusted link":           link(other, route("a", 1)),
		"with a new route":         link(other, route("a", 1), route("b", 200)),
	} {
		t.Run(name, func(t *testing.T) {
			var warn bytes.Buffer
			cfg, err := importLinks(saved, []linkItem{{text, "-link-file line 1"}}, &warn)
			if err != nil {
				t.Fatal(err)
			}
			want := 1
			if name == "with a new route" {
				want = 2
			}
			if len(cfg.Routes) != want || cfg.Routes[0].ID != "a" || cfg.Routes[0].Priority != 100 {
				t.Fatalf("routes %d, first priority %d", len(cfg.Routes), cfg.Routes[0].Priority)
			}
			sub := cfg.Subscriptions[0]
			if len(sub.RouteIDs) != 1 || sub.Revision != 3 {
				t.Fatalf("subscription lost its route: %v revision %d", sub.RouteIDs, sub.Revision)
			}
			if !strings.Contains(warn.String(), "-link-file line 1: route a ") || strings.Contains(warn.String(), text) {
				t.Fatalf("warning %q", warn.String())
			}
		})
	}
	// A route of a subscription by someone else is still a collision.
	foreign := saved
	foreign.Subscriptions = []tunnel.Subscription{saved.Subscriptions[0]}
	foreign.Subscriptions[0].Signer = other.Public().(ed25519.PublicKey)
	if _, err := importLinks(foreign, []linkItem{{link(key, route("a", 10)), "-link 1"}}, &bytes.Buffer{}); err == nil {
		t.Fatal("collision with another signer's subscription was not reported")
	}
}
