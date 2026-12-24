package tunnel

import (
	"bytes"
	"encoding/base64"
	"slices"
	"testing"

	links "github.com/mrgluek/passage-link/link"
)

// The iOS import is two steps: a preview, then a subscribe call. A subscribe
// invite must only be activated by the second call; routes from the seed
// (including types this build skips) must keep the supported ones.
func TestSubscribeInviteMixedRoutes(t *testing.T) {
	s, key, b := subFixture(t)
	old := AuthorKey
	AuthorKey = base64.RawURLEncoding.EncodeToString(s.Signer)
	t.Cleanup(func() { AuthorKey = old })
	k := bytes.Repeat([]byte{3}, 32)
	enc := base64.StdEncoding.EncodeToString(k)
	b.Routes = []links.Route{
		{ID: "ya", Type: "http", Wire: "http-v1", Priority: 10, Params: map[string]any{"endpoint": "https://example.org/x", "key": enc}},
		{ID: "tire-de", Type: "turn", Wire: "turn-v1", Priority: 20, Params: map[string]any{"relay": "turn:192.0.2.1:3478", "exit": "192.0.2.2:443", "key": enc, "secret": "s"}},
		subRoute("cf2"),
		{ID: "soar-a", Type: "soar", Wire: "soar-v1", Priority: 40, Params: map[string]any{"zone": "example.org", "key": enc}},
		{ID: "soar-b", Type: "soar", Wire: "soar-v1", Priority: 41, Params: map[string]any{"zone": "example.net", "key": enc}},
		{ID: "future-1", Type: "future", Wire: "future-v9", Priority: 50, Params: map[string]any{"a": 1}},
	}
	seed, err := links.SealSubFile(b, b.Sub, s.ReadKey, key)
	if err != nil {
		t.Fatal(err)
	}
	uri := subInvite(t, s, key, seed)
	existing := Config{}
	// Without the subscribe step nothing is installed and no error is reported.
	noop, err := ImportLink(existing, uri, true)
	if err != nil || noop.Mode != "subscribe" || len(noop.Config.Routes) != 0 || len(noop.Config.Subscriptions) != 0 {
		t.Fatal("import without subscribe must not change config", noop, err)
	}
	got, err := SubscribeLink(existing, uri, true)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, r := range got.Config.Routes {
		ids = append(ids, r.ID)
	}
	slices.Sort(ids)
	if !slices.Equal(ids, []string{"cf2", "soar-a", "soar-b", "tire-de", "ya"}) || len(got.Config.Subscriptions) != 1 || len(got.Config.Subscriptions[0].RouteIDs) != 5 {
		t.Fatal(ids, got.Config.Subscriptions)
	}
}
