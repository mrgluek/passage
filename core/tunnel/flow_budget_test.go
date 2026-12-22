package tunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

// offlineClient fails every request before a connection is made.
func offlineClient(dials *atomic.Int32) *http.Client {
	return &http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		if dials != nil {
			dials.Add(1)
		}
		return nil, errors.New("network is unreachable")
	}}}
}

// registeredGuest is a provider that has its guest and one flow behind it.
func registeredGuest(t *testing.T) (*guestProvider, *fakeClock, *fakeCallService) {
	t.Helper()
	f := newFakeCallService(t)
	g, clock, _ := testGuest(t, f.cfgNoTTL(), f, t.TempDir())
	if _, err := g.Fetch(context.Background()); err != nil {
		t.Fatal(err)
	}
	clock.Advance(2 * time.Hour)
	return g, clock, f
}

func TestGuestOutageKeepsTheFlowBudget(t *testing.T) {
	g, clock, f := registeredGuest(t)
	g.client = offlineClient(nil)
	for i := range guestFlowsPerHour + 3 {
		_, err := g.Fetch(context.Background())
		if class, _ := providerClassOf(err); class != classNetwork {
			t.Fatalf("flow %d offline: %v", i+1, err)
		}
		clock.Advance(time.Minute)
	}
	g.client = f.srv.Client()
	if _, err := g.Fetch(context.Background()); err != nil {
		t.Fatalf("back online: %v", err)
	}
}

func TestGuestCancelledFlowKeepsTheFlowBudget(t *testing.T) {
	g, _, _ := registeredGuest(t)
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	g.sleep = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	g.floor, g.lastAt = time.Hour, g.now() // every request is still waiting its turn
	for range guestFlowsPerHour + 3 {
		g.Fetch(cancelled)
	}
	g.floor = 0
	if _, err := g.Fetch(context.Background()); err != nil {
		t.Fatalf("after cancelled flows: %v", err)
	}
}

// A flow the caller cancels after the service got its request still counts.
func TestGuestCancelledAfterConnectingIsCounted(t *testing.T) {
	g, _, f := registeredGuest(t)
	var cancel context.CancelFunc
	h := f.srv.Config.Handler
	f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cancel != nil {
			io.Copy(io.Discard, r.Body) // only then the server notices the client leaving
			cancel()
			<-r.Context().Done()
			return
		}
		h.ServeHTTP(w, r)
	})
	for range guestFlowsPerHour {
		var ctx context.Context
		ctx, cancel = context.WithCancel(context.Background())
		g.Fetch(ctx)
	}
	cancel = nil
	_, err := g.Fetch(context.Background())
	if class, _ := providerClassOf(err); class != classPaced {
		t.Fatalf("seventh flow: %v", err)
	}
}

// Attempts during an outage are spaced by the manager's backoff, and the
// credentials come soon after the network does.
func TestGuestOutageRetriesStayBounded(t *testing.T) {
	g, clock, f := registeredGuest(t)
	var dials atomic.Int32
	g.client = offlineClient(&dials)
	m := newCredManager(g, nil)
	m.now = clock.Now
	for range 360 { // an hour, asked every 10 s
		m.Get(context.Background())
		clock.Advance(10 * time.Second)
	}
	if n := dials.Load(); n < 8 || n > 20 {
		t.Fatalf("%d attempts in an hour without a network", n)
	}
	g.client = f.srv.Client()
	for waited := time.Duration(0); ; waited += 10 * time.Second {
		if _, _, err := m.Get(context.Background()); err == nil {
			break
		}
		if waited > errorBackoffMax*5/4+10*time.Second {
			t.Fatalf("still nothing %v after the network came back", waited)
		}
		clock.Advance(10 * time.Second)
	}
}

// stuckProvider answers once, then only when released or stopped.
type stuckProvider struct {
	calls   atomic.Int64
	release chan struct{}
}

func (p *stuckProvider) Kind() string { return "x" }
func (p *stuckProvider) Fetch(ctx context.Context) (Credentials, error) {
	n := p.calls.Add(1)
	if n > 1 {
		select {
		case <-p.release:
		case <-ctx.Done():
			return Credentials{}, ctx.Err()
		}
	}
	return okCreds(n)
}

func TestCredManagerRefreshDoesNotBlockCallers(t *testing.T) {
	clock := newFakeClock()
	p := &stuckProvider{release: make(chan struct{})}
	m := newCredManager(p, nil)
	m.now = clock.Now
	if _, _, err := m.Get(context.Background()); err != nil {
		t.Fatal(err)
	}
	clock.Advance(credRefetchAge + time.Minute)
	for i := range 3 {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		c, gen, err := m.Get(ctx)
		cancel()
		if err != nil || gen != 1 || c.Username != "user1" {
			t.Fatalf("caller %d during the refresh: gen %d, %v", i+1, gen, err)
		}
	}
	waitUntil(t, 5*time.Second, func() bool { return p.calls.Load() == 2 })
	close(p.release)
	waitUntil(t, 5*time.Second, func() bool {
		_, gen, _ := m.Get(context.Background())
		return gen == 2
	})
	if n := p.calls.Load(); n != 2 {
		t.Fatalf("%d fetches, want one refresh at a time", n)
	}
}

func TestCredManagerRefreshEndsWithTheRoute(t *testing.T) {
	clock := newFakeClock()
	p := &stuckProvider{release: make(chan struct{})}
	base, stop := context.WithCancel(context.Background())
	defer stop()
	m := newCredManager(p, nil)
	m.now, m.base = clock.Now, base
	m.Get(context.Background())
	clock.Advance(credRefetchAge + time.Minute)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, _, err := m.Get(ctx); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	f := m.flight
	m.mu.Unlock()
	if f == nil {
		t.Fatal("no refresh running")
	}
	stop()
	select {
	case <-f.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the refresh outlived the route")
	}
}
