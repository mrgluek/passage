package tunnel

import (
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func shareFixture(t *testing.T) (Config, string, Subscription) {
	t.Helper()
	s, key, _ := subFixture(t)
	old := AuthorKey
	AuthorKey = base64.RawURLEncoding.EncodeToString(s.Signer)
	t.Cleanup(func() { AuthorKey = old })
	uri := subInvite(t, s, key, nil)
	r, err := SubscribeLink(Config{}, uri, false)
	if err != nil {
		t.Fatal(err)
	}
	return r.Config, uri, s
}

func TestShareKeepsOriginalInvite(t *testing.T) {
	cfg, uri, s := shareFixture(t)
	if cfg.Subscriptions[0].Invite != uri {
		t.Fatal("invite not kept on import")
	}
	got, err := ShareSubscription(cfg, s.ID)
	if err != nil || got.Invite != uri {
		t.Fatal(got.Invite, err)
	}
	if len(got.QR) == 0 || len(got.QR) != len(got.QR[0]) {
		t.Fatalf("qr is not a square matrix: %d rows", len(got.QR))
	}
	for _, row := range got.QR {
		if strings.Trim(row, "01") != "" {
			t.Fatal("qr row has other characters")
		}
	}
	// Importing the same link again keeps it.
	again, err := SubscribeLink(cfg, uri, false)
	if err != nil || again.Config.Subscriptions[0].Invite != uri {
		t.Fatal("repeat import", err)
	}
}

func TestShareSurvivesStateFile(t *testing.T) {
	cfg, uri, s := shareFixture(t)
	path := filepath.Join(t.TempDir(), "subscriptions.json")
	if err := SaveSubscriptionState(path, cfg); err != nil {
		t.Fatal(err)
	}
	bare := cfg
	bare.Subscriptions = slices.Clone(cfg.Subscriptions)
	bare.Subscriptions[0].Invite = ""
	restored, err := RestoreSubscriptionState(bare, path)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ShareSubscription(restored, s.ID); err != nil || got.Invite != uri {
		t.Fatal(got.Invite, err)
	}
	// A state file from before 0.9.15 has no invite and still loads.
	cfg.Subscriptions[0].Invite = ""
	raw, _ := json.Marshal(cfg)
	if strings.Contains(string(raw), `"invite"`) {
		t.Fatal("empty invite must not be written")
	}
	if err := SaveSubscriptionState(path, cfg); err != nil {
		t.Fatal(err)
	}
	old, err := RestoreSubscriptionState(cfg, path)
	if err != nil || old.Subscriptions[0].CanShare() {
		t.Fatal("legacy subscription", err)
	}
}

func TestShareRefusesWithoutValidInvite(t *testing.T) {
	cfg, uri, s := shareFixture(t)
	for name, mutate := range map[string]func(*Subscription){
		"missing":   func(x *Subscription) { x.Invite = "" },
		"garbage":   func(x *Subscription) { x.Invite = "passage://add#v2.AAAA" },
		"other id":  func(x *Subscription) { x.ID = strings.Repeat("0", 32) },
		"not a url": func(x *Subscription) { x.Invite = "hello" },
	} {
		c := cfg
		c.Subscriptions = append([]Subscription(nil), cfg.Subscriptions...)
		c.Subscriptions[0].Invite = uri
		mutate(&c.Subscriptions[0])
		if _, err := ShareSubscription(c, c.Subscriptions[0].ID); err != ErrNoInvite {
			t.Errorf("%s: %v", name, err)
		}
		if c.Subscriptions[0].CanShare() {
			t.Errorf("%s: CanShare", name)
		}
	}
	cfg.Subscriptions[0].Closed = true
	if _, err := ShareSubscription(cfg, s.ID); err == nil || err == ErrNoInvite {
		t.Fatal("closed subscription must not share", err)
	}
	if _, err := ShareSubscription(cfg, "nope"); err == nil {
		t.Fatal("unknown id")
	}
}

func TestShareQRTooLong(t *testing.T) {
	if rows := qrRows(strings.Repeat("a", 4000)); rows != nil {
		t.Fatal("expected no QR for an oversized invite")
	}
}
