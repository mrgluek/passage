package tunnel

import (
	"context"
	"testing"
	"time"
)

// A pause nothing was asked for is no failure: the first real error after it
// gets the shortest backoff.
func TestCredManagerPacedDoesNotRaiseFailures(t *testing.T) {
	clock := newFakeClock()
	p := &countingProvider{kind: "x", result: func(n int64) (Credentials, error) {
		if n <= 20 {
			return Credentials{}, &providerError{class: classPaced}
		}
		return Credentials{}, &providerError{class: classNetwork}
	}}
	m := newCredManager(p, nil)
	m.now = clock.Now
	for range 20 {
		m.Get(context.Background())
		clock.Advance(6 * time.Minute)
	}
	m.Get(context.Background())
	m.mu.Lock()
	failures := m.failures
	m.mu.Unlock()
	if failures != 1 {
		t.Fatalf("failures %d, want 1: only the real error counts", failures)
	}
	if b := m.Backoff(); b > errorBackoffMin*5/4+time.Second {
		t.Fatalf("backoff %v after the first real error, want about %v", b, errorBackoffMin)
	}
}

// Credentials past their expiry are not handed out when the refresh fails or
// the provider is in backoff.
func TestCredManagerDoesNotServeExpiredCredentials(t *testing.T) {
	clock := newFakeClock()
	p := &countingProvider{kind: "x", result: func(n int64) (Credentials, error) {
		if n == 1 {
			c, _ := okCreds(n)
			c.Expires = clock.Now().Add(10 * time.Minute)
			return c, nil
		}
		return Credentials{}, &providerError{class: classRefused}
	}}
	m := newCredManager(p, nil)
	m.now = clock.Now
	if _, _, err := m.Get(context.Background()); err != nil {
		t.Fatal(err)
	}
	clock.Advance(9 * time.Minute) // inside the margin, not expired: the old ones still serve
	if _, _, err := m.Get(context.Background()); err != nil {
		t.Fatalf("unexpired credentials refused after a failed refresh: %v", err)
	}
	clock.Advance(2 * time.Minute) // expired; the provider refuses and is in backoff
	if _, _, err := m.Get(context.Background()); err == nil {
		t.Fatal("expired credentials served after a failed refresh")
	}
	if _, _, err := m.Get(context.Background()); err == nil {
		t.Fatal("expired credentials served during backoff")
	}
}
