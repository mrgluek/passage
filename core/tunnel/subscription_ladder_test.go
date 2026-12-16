package tunnel

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// A source whose name the system resolver cannot answer is reached through the
// own resolver; failure classes stay as they were.
func TestSubscriptionDirectLadderUsesOwnResolver(t *testing.T) {
	withMissingZ(t, func(t *testing.T) {
		cfg, raw := subscriptionTestConfig(t, "http://example.org")
		synctest.Test(t, func(t *testing.T) {
			var mu sync.Mutex
			var plain, direct []string
			reply := subscriptionTestDial(func(context.Context, *http.Request) *http.Response {
				return subscriptionTestResponse(http.StatusOK, string(raw))
			})
			tt := &Tunnel{mode: ModeAuto}
			tt.siteDNS = fakeSiteDNS(nil, nil)
			tt.ways[RouteDirect] = way{dial: func(ctx context.Context, n, a string) (net.Conn, error) {
				mu.Lock()
				direct = append(direct, a)
				mu.Unlock()
				if a == "192.0.2.1:80" {
					return reply(ctx, n, a)
				}
				return nil, errors.New("system dns failed")
			}}
			ref := SubscriptionRefresher{directSteps: tt.subscriptionDirectSteps, directDial: func(_ context.Context, _, a string) (net.Conn, error) {
				plain = append(plain, a)
				return nil, errors.New("system dns failed")
			}}
			start := time.Now()
			out := ref.Refresh(context.Background(), cfg, nil)
			if !out.Changed || out.Config.Subscriptions[0].LastError != "" {
				t.Fatalf("changed %v, error %q", out.Changed, out.Config.Subscriptions[0].LastError)
			}
			if len(plain) != 1 || len(direct) != 1 || direct[0] != "192.0.2.1:80" {
				t.Fatalf("plain %v, resolved %v", plain, direct)
			}
			if time.Since(start) > 40*time.Second {
				t.Fatalf("took %v", time.Since(start))
			}
		})
	})
}

// With a working smart strategy and a resolver that is down, the strategy dial
// is the last step, and it resolves the name too.
func TestSubscriptionDirectLadderReachesSmartStrategy(t *testing.T) {
	cfg, raw := subscriptionTestConfig(t, "http://example.org")
	synctest.Test(t, func(t *testing.T) {
		reply := subscriptionTestDial(func(context.Context, *http.Request) *http.Response {
			return subscriptionTestResponse(http.StatusOK, string(raw))
		})
		fail := func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("blocked") }
		var smartAddr string
		tt := &Tunnel{mode: ModeAuto}
		tt.siteDNS = fakeSiteDNS(nil, nil)
		tt.ways[RouteDirect] = way{dial: fail}
		tt.ways[RouteSmart] = way{dial: func(ctx context.Context, n, a string) (net.Conn, error) {
			smartAddr = a
			return reply(ctx, n, a)
		}}
		ref := SubscriptionRefresher{directSteps: tt.subscriptionDirectSteps, directDial: fail}
		out := ref.Refresh(context.Background(), cfg, nil)
		if !out.Changed || smartAddr != "192.0.2.1:80" {
			t.Fatalf("changed %v, smart dialed %q, error %q", out.Changed, smartAddr, out.Config.Subscriptions[0].LastError)
		}
	})
}

// Every step failing keeps the "network" class and ends within the direct window.
func TestSubscriptionDirectLadderFailureIsBounded(t *testing.T) {
	cfg, _ := subscriptionTestConfig(t, "http://example.org")
	synctest.Test(t, func(t *testing.T) {
		hang := func(ctx context.Context, _, _ string) (net.Conn, error) { <-ctx.Done(); return nil, ctx.Err() }
		tt := &Tunnel{mode: ModeAuto}
		tt.siteDNS = fakeSiteDNS(nil, nil)
		tt.ways[RouteDirect] = way{dial: hang}
		tt.ways[RouteSmart] = way{dial: hang}
		ref := SubscriptionRefresher{directSteps: tt.subscriptionDirectSteps, directDial: hang}
		start := time.Now()
		out := ref.Refresh(context.Background(), cfg, nil)
		if out.Changed || out.Config.Subscriptions[0].LastError != "network" {
			t.Fatalf("changed %v, error %q", out.Changed, out.Config.Subscriptions[0].LastError)
		}
		if took := time.Since(start); took > 40*time.Second {
			t.Fatalf("took %v", took)
		}
	})
}

// An answer from the network, even an error, ends the ladder: no further dials.
func TestSubscriptionDirectLadderStopsOnAnswer(t *testing.T) {
	cfg, _ := subscriptionTestConfig(t, "http://example.org")
	synctest.Test(t, func(t *testing.T) {
		dials := 0
		ref := SubscriptionRefresher{
			directDial: subscriptionTestDial(func(context.Context, *http.Request) *http.Response {
				return subscriptionTestResponse(http.StatusNotFound, "")
			}),
			directSteps: func() []SubscriptionDial {
				return []SubscriptionDial{func(context.Context, string, string) (net.Conn, error) { dials++; return nil, errors.New("x") }}
			},
		}
		ref.Refresh(context.Background(), cfg, nil)
		if dials != 0 {
			t.Fatalf("%d extra dials after an answer", dials)
		}
	})
}

// Pinned to the tunnel, the direct window gets no extra steps.
func TestSubscriptionDirectStepsRespectMode(t *testing.T) {
	tt := &Tunnel{mode: ModeAlways}
	tt.ways[RouteDirect] = way{dial: func(context.Context, string, string) (net.Conn, error) { return nil, nil }}
	if got := tt.subscriptionDirectSteps(); got != nil {
		t.Fatalf("%d steps", len(got))
	}
}
