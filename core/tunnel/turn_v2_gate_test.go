package tunnel

import (
	"testing"

	links "github.com/mrgluek/passage-link/link"
)

// The trusted-author gate is an allow list: a kind this version does not know
// is never stored from an unsigned link.
func TestGateIsAnAllowList(t *testing.T) {
	route := func(kinds ...string) links.Route {
		var list []links.ProviderEntry
		for _, k := range kinds {
			list = append(list, links.ProviderEntry{Kind: k, Cfg: map[string]string{"site": "meet.example.org"}, Relays: []string{"turn:turn.example.org"}})
		}
		return links.Route{ID: "turn", Type: "turn", Wire: "turn-v2", Params: turnV2RouteParams(links.TURNV2Params{Exit: "8.8.8.8:443", Key: make([]byte, 32), Providers: list})}
	}
	for _, kinds := range [][]string{{"static", "future-kind"}, {"future-kind"}, {"secret", "external-services"}, {"static", "service-guest"}} {
		if !needsTrustedAuthor(route(kinds...)) || len(withoutScripts([]links.Route{route(kinds...)})) != 0 {
			t.Errorf("%v installable from an unsigned link", kinds)
		}
	}
	for _, kinds := range [][]string{{"static"}, {"secret"}, {"static", "secret"}} {
		if needsTrustedAuthor(route(kinds...)) {
			t.Errorf("%v needs the trusted author", kinds)
		}
	}
	bad := links.Route{ID: "turn", Type: "turn", Wire: "turn-v2", Params: map[string]any{"providers": "not a list"}}
	if !needsTrustedAuthor(bad) {
		t.Error("an unreadable route was kept")
	}
	if needsTrustedAuthor(links.Route{ID: "x", Type: "wss", Wire: "wss-v1", Params: map[string]any{}}) {
		t.Error("another wire needs the trusted author")
	}
}
