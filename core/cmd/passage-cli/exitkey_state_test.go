package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"testing"

	links "github.com/mrgluek/passage-link/link"
	"github.com/mrgluek/passage/core/tunnel"
)

// passage-cli reads the state itself. A state that an older release wrote back
// without the exit fields takes its revision again, and the fields with it.
func TestCLIStateRewrittenByOlderRelease(t *testing.T) {
	public, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	old := tunnel.AuthorKey
	tunnel.AuthorKey = base64.RawURLEncoding.EncodeToString(public)
	t.Cleanup(func() { tunnel.AuthorKey = old })
	id := bytes.Repeat([]byte{1}, 16)
	sub := tunnel.Subscription{ID: hex.EncodeToString(id), Name: "Example", Signer: public, Sources: []string{"https://example.org/sub"}, ReadKey: bytes.Repeat([]byte{2}, 32)}
	exitPub := links.ExitKey(bytes.Repeat([]byte{9}, 32))
	bundle := links.Bundle{V: 2, Kind: "routes", Mode: "replace", Sub: id, Revision: 1, Signer: public, Routes: []links.Route{{
		ID: "web", Type: "wss", Wire: "wss-v2", Priority: 100, ExitPub: exitPub, ExitSuite: links.ExitSuite1,
		Params: map[string]any{"endpoint": "wss://example.org/route", "key": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32))},
	}}}
	if _, err := links.SealSubFile(bundle, id, sub.ReadKey, key); err != nil {
		t.Fatal(err) // the fixture is a file the publisher could make
	}
	applied, err := tunnel.ApplySubFile(tunnel.Config{Subscriptions: []tunnel.Subscription{sub}}, sub, bundle)
	if err != nil {
		t.Fatal(err)
	}
	file := tunnel.PlainState(filepath.Join(t.TempDir(), "subscriptions.json"))
	if err := tunnel.SaveSubscriptionStateTo(file, applied); err != nil {
		t.Fatal(err)
	}

	raw, err := file.Read()
	if err != nil {
		t.Fatal(err)
	}
	var state map[string]any
	if err := json.Unmarshal(raw, &state); err != nil {
		t.Fatal(err)
	}
	delete(state["subscriptions"].([]any)[0].(map[string]any), "exit_fields")
	route := state["routes"].([]any)[0].(map[string]any)
	delete(route, "exit_pub")
	delete(route, "exit_suite")
	if raw, err = json.Marshal(state); err != nil {
		t.Fatal(err)
	}
	if err := file.Write(raw); err != nil {
		t.Fatal(err)
	}

	cfg, _, err := loadSubscriptions(file)
	if err != nil || len(cfg.Routes) != 1 || cfg.Routes[0].ExitPub != nil {
		t.Fatal(cfg.Routes, err)
	}
	again, err := tunnel.ApplySubFile(cfg, cfg.Subscriptions[0], bundle)
	if err != nil {
		t.Fatal("the revision was not applied again:", err)
	}
	if len(again.Routes) != 1 || !bytes.Equal(again.Routes[0].ExitPub, exitPub) {
		t.Fatalf("%+v", again.Routes)
	}
}
