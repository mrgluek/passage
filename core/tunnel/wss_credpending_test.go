package tunnel

import (
	"context"
	"errors"
	"testing"
	"time"

	links "github.com/mrgluek/passage-link/link"
)

// A dial cut off while a credential fetch is still running reports the
// pending fetch through the WSS client, and the route pool does not cool the
// route for it.
func TestWSSDialKeepsPendingCredentialError(t *testing.T) {
	env := v2Fixture(t, v2Opts{provs: []v2Prov{{paths: 1}}})
	pr := env.params
	r := links.Route{ID: "relay2", Type: "turn", Wire: "turn-v2", Use: "reserve", Params: map[string]any{
		"exit": pr.Exit, "key": pr.Key,
		"providers": []any{map[string]any{"kind": "secret", "cfg": map[string]any{"secret": turnTestSecret}, "relays": []any{pr.Providers[0].Relays[0]}, "paths": 1, "dial_ip": pr.Providers[0].DialIP}}}}
	cfg, err := (Config{Mode: "turn", Routes: []links.Route{r}}).Normalize()
	if err != nil {
		t.Fatal(err)
	}
	pool, err := newRoutePool(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	rp := pool.(*routePool)
	w := rp.clients[0].(*WSSClient)
	gate := make(chan struct{})
	t.Cleanup(func() { close(gate) })
	w.turnV2.entries[0].creds = newCredManager(&countingProvider{kind: "x", gate: gate, result: func(int64) (Credentials, error) { return Credentials{}, errors.New("x") }}, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, err := w.DialContext(ctx, "tcp", "mail.example.org:443"); !errors.Is(err, errCredPending) {
		t.Fatalf("client dial returned %v, want errCredPending", err)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel2()
	if _, err := rp.DialContext(ctx2, "tcp", "mail.example.org:443"); err == nil {
		t.Fatal("dial worked with the credentials pending")
	}
	rp.mu.Lock()
	cooled := len(rp.failedUntil)
	rp.mu.Unlock()
	if cooled != 0 {
		t.Fatal("the route was cooled while credentials were still being fetched")
	}
}
