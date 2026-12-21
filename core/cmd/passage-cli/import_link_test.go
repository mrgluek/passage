package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	links "github.com/mrgluek/passage-link/link"
	"github.com/mrgluek/passage/core/tunnel"
)

func TestImportLinkItem(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	old := tunnel.AuthorKey
	tunnel.AuthorKey = base64.RawURLEncoding.EncodeToString(pub)
	t.Cleanup(func() { tunnel.AuthorKey = old })
	route := func(id string, priority int) links.Route {
		return links.Route{ID: id, Type: "soar", Wire: "soar-v1", Priority: uint16(priority), Params: map[string]any{"zone": "tunnel.example.org", "key": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))}}
	}
	link := func(mode string, r links.Route) string {
		raw, err := links.Encode(links.Bundle{V: 2, Kind: "routes", Mode: mode, Routes: []links.Route{r}}, key)
		if err != nil {
			t.Fatal(err)
		}
		uri, _ := links.URI(raw, "")
		return uri
	}
	existing := tunnel.Config{Routes: []links.Route{route("first", 100)}}
	legacy := "passage://tunnel?v=1&zone=tunnel.example.org&key=" + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	tests := []struct {
		name    string
		text    string
		several bool
		routes  int
		wantErr string
	}{
		{name: "merge with others", text: link("merge", route("second", 100)), several: true, routes: 2},
		{name: "replace alone", text: link("replace", route("second", 100)), routes: 1},
		{name: "replace with others", text: link("replace", route("second", 100)), several: true, wantErr: "replaces the saved routes"},
		{name: "legacy with others", text: legacy, several: true, wantErr: "replaces the saved routes"},
		{name: "route id collision", text: link("merge", route("first", 1)), several: true, wantErr: "route id or signer collision; remove the old subscription first"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := importLinkItem(existing, tt.text, tt.several)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) || strings.Contains(err.Error(), tt.text) {
					t.Fatalf("error %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || len(cfg.Routes) != tt.routes {
				t.Fatalf("routes %d err %v, want %d", len(cfg.Routes), err, tt.routes)
			}
		})
	}
}

func TestRestartConfigKeepsRequestedMode(t *testing.T) {
	route := links.Route{ID: "first", Type: "soar", Wire: "soar-v1", Priority: 100, Params: map[string]any{"zone": "tunnel.example.org", "key": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))}}
	// The first start had no route, so Normalize made the mode auto.
	update, err := tunnel.Config{Mode: "always"}.Normalize()
	if err != nil || update.Mode != tunnel.ModeAuto {
		t.Fatalf("mode %q err %v, want auto before routes", update.Mode, err)
	}
	update.Routes = []links.Route{route}
	cfg, err := restartConfig(update, "always", "127.0.0.1:1080", "")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Mode != tunnel.ModeAlways || cfg.Listen != "127.0.0.1:1080" {
		t.Fatalf("mode %q listen %q, want always on the bound address", cfg.Mode, cfg.Listen)
	}
	// Still no route after the update: auto, not an error.
	if cfg, err = restartConfig(tunnel.Config{}, "always", "127.0.0.1:1080", ""); err != nil || cfg.Mode != tunnel.ModeAuto {
		t.Fatalf("mode %q err %v, want auto without routes", cfg.Mode, err)
	}
}

func TestImportLinksSkipsClosedSubscription(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	old := tunnel.AuthorKey
	tunnel.AuthorKey = base64.RawURLEncoding.EncodeToString(pub)
	t.Cleanup(func() { tunnel.AuthorKey = old })
	id := bytes.Repeat([]byte{1}, 16)
	raw, err := links.EncodeInvite(links.Invite{V: 2, Kind: "sub", ID: id, Name: "Example", Sources: []string{"https://example.org/sub"}, ReadKey: bytes.Repeat([]byte{2}, 32), Required: []string{"sub"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	invite, _ := links.InviteURI(raw, "")
	cfg := tunnel.Config{Subscriptions: []tunnel.Subscription{{
		ID: hex.EncodeToString(id), Name: "Example", Signer: pub, Closed: true, Revision: 2,
		Sources: []string{"https://example.org/sub"}, ReadKey: bytes.Repeat([]byte{2}, 32),
	}}}
	legacy := "passage://tunnel?v=1&zone=tunnel.example.org&key=" + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	var warn bytes.Buffer
	got, err := importLinks(cfg, []linkItem{{invite, "-link-file line 1"}, {legacy, "-link-file line 2"}}, &warn)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(warn.String(), "-link-file line 1") || strings.Contains(warn.String(), invite) {
		t.Fatalf("warning %q", warn.String())
	}
	if len(got.Subscriptions) != 1 || !got.Subscriptions[0].Closed {
		t.Fatalf("subscriptions %+v", got.Subscriptions)
	}
}
