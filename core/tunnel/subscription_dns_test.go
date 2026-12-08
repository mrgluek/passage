package tunnel

import (
	"path/filepath"
	"slices"
	"testing"

	links "github.com/mrgluek/passage-link/link"
)

func TestSubscriptionDNSFromTheTrustedAuthorOnly(t *testing.T) {
	sub, _, bundle := subFixture(t)
	bundle.DoT = []string{"192.0.2.53:853"}
	bundle.DoH = []links.DoHServer{{URL: "https://doh.example.org/dns-query", IPs: []string{"192.0.2.54"}}}
	cfg, err := ApplySubFile(Config{Subscriptions: []Subscription{sub}}, sub, bundle)
	if err != nil || len(cfg.DoT) != 0 || len(cfg.DoH) != 0 {
		t.Fatal("an untrusted subscription set DNS servers", err)
	}
	trustSubscription(t, sub)
	cfg, err = ApplySubFile(Config{Subscriptions: []Subscription{sub}}, sub, bundle)
	if err != nil || !slices.Equal(cfg.DoT, bundle.DoT) || len(cfg.DoH) != 1 || cfg.DoH[0].URL != bundle.DoH[0].URL {
		t.Fatalf("%v %v %v", cfg.DoT, cfg.DoH, err)
	}
}

func TestSchemaBumpAppliesDNSToTheSameRevision(t *testing.T) {
	sub, _, bundle := subFixture(t)
	trustSubscription(t, sub)
	cfg := appliedByOlderRelease(t, sub, bundle)
	cfg.Subscriptions[0].Schema = 4
	bundle.DoT = []string{"192.0.2.53:853"}
	next, err := ApplySubFile(cfg, cfg.Subscriptions[0], bundle)
	if err != nil || len(next.DoT) != 1 || next.Subscriptions[0].Schema != subscriptionSchema {
		t.Fatalf("%v %v", next.DoT, err)
	}
	if sameApplied(cfg, next, 0) {
		t.Fatal("new DNS servers would not restart the router")
	}
}

func TestSubscriptionDNSSurvivesARestart(t *testing.T) {
	sub, _, bundle := subFixture(t)
	trustSubscription(t, sub)
	bundle.DoT = []string{"192.0.2.53:853"}
	bundle.DoH = []links.DoHServer{{URL: "https://doh.example.org/dns-query"}}
	cfg, err := ApplySubFile(Config{Subscriptions: []Subscription{sub}}, sub, bundle)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "state.json")
	if err := SaveSubscriptionState(path, cfg); err != nil {
		t.Fatal(err)
	}
	base := Config{Subscriptions: []Subscription{sub}}
	got, err := RestoreSubscriptionState(base, path)
	if err != nil || !slices.Equal(got.DoT, bundle.DoT) || len(got.DoH) != 1 {
		t.Fatalf("%v %v %v", got.DoT, got.DoH, err)
	}
}
