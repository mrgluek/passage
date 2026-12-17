package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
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
