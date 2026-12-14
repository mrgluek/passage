package link

import (
	"slices"
	"strings"
	"testing"
)

func secretEntry(extra map[string]any) map[string]any {
	e := map[string]any{"kind": "secret", "cfg": map[string]any{"secret": "s"}, "relays": []any{"turn:turn.example.com:3478"}}
	for k, v := range extra {
		e[k] = v
	}
	return e
}

func turnV2Route(providers ...map[string]any) Route {
	list := make([]any, len(providers))
	for i, p := range providers {
		list[i] = p
	}
	return Route{ID: "relay2", Type: "turn", Wire: "turn-v2", Use: "reserve", Params: map[string]any{
		"exit": "198.51.100.1:34780", "key": make([]byte, 32), "providers": list, "cloak": "srtp",
	}}
}

func TestTURNV2Route(t *testing.T) {
	for name, providers := range map[string][]map[string]any{
		"static":        {{"kind": "static", "cfg": map[string]any{"username": "u", "credential": "c"}, "relays": []any{"turn:turn.example.com"}}},
		"secret":        {secretEntry(nil)},
		"service-guest": {{"kind": "service-guest", "cfg": map[string]any{"call1": `{"url":"https://api.example.org/"}`}, "paths": 4, "rate_kb": 200}},
		"several":       {{"kind": "service-guest", "cfg": map[string]any{"call1": `{"url":"https://api.example.org/"}`}, "paths": 4, "rate_kb": 200}, secretEntry(map[string]any{"paths": 4, "rate_kb": 2000})},
	} {
		r := turnV2Route(providers...)
		if ok, err := ValidateRoute(r); err != nil || !ok {
			t.Fatalf("%s: %v", name, err)
		}
		raw, err := Encode(bundle(r, fixture("wss")), nil)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := Decode(raw, nil)
		if err != nil || len(decoded.Unsupported) != 0 {
			t.Fatalf("decode: %v %v", err, decoded.Unsupported)
		}
		p, err := Params[TURNV2Params](decoded.Bundle.Routes[0])
		if err != nil || len(p.Providers) != len(providers) || p.Providers[0].Kind != providers[0]["kind"] || p.Exit != "198.51.100.1:34780" {
			t.Fatalf("round trip: %+v %v", p, err)
		}
	}
}

func TestTURNV2PathPlan(t *testing.T) {
	entries := func(paths ...uint8) []ProviderEntry {
		out := make([]ProviderEntry, len(paths))
		for i, n := range paths {
			out[i] = ProviderEntry{Paths: n}
		}
		return out
	}
	for name, c := range map[string]struct {
		p    TURNV2Params
		want []int
	}{
		"one entry gets the default total": {TURNV2Params{Providers: entries(0)}, []int{8}},
		"one entry with a total":           {TURNV2Params{Providers: entries(0), Paths: 12}, []int{12}},
		"one entry with its own count":     {TURNV2Params{Providers: entries(3)}, []int{3}},
		"two entries share the default":    {TURNV2Params{Providers: entries(0, 0)}, []int{4, 4}},
		"explicit counts stay":             {TURNV2Params{Providers: entries(4, 4)}, []int{4, 4}},
		"the open entry takes the rest":    {TURNV2Params{Providers: entries(2, 0)}, []int{2, 6}},
		"every entry carries at least one": {TURNV2Params{Providers: entries(8, 0)}, []int{8, 1}},
		"three share an odd total":         {TURNV2Params{Providers: entries(0, 0, 0), Paths: 10}, []int{3, 3, 3}},
	} {
		if got := c.p.PathPlan(); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

func TestTURNV2RejectsInvalidParameters(t *testing.T) {
	good := func() Route { return turnV2Route(secretEntry(nil)) }
	if ok, err := ValidateRoute(good()); !ok || err != nil {
		t.Fatal(err)
	}
	setEntry := func(r Route, k string, v any) {
		r.Params["providers"].([]any)[0].(map[string]any)[k] = v
	}
	for name, mutate := range map[string]func(Route){
		"short key":      func(r Route) { r.Params["key"] = make([]byte, 31) },
		"exit name":      func(r Route) { r.Params["exit"] = "example.org:443" },
		"too many paths": func(r Route) { r.Params["paths"] = 21 },
		"entry too many": func(r Route) { setEntry(r, "paths", 21) },
		"sum too many": func(r Route) {
			r.Params["providers"] = []any{secretEntry(map[string]any{"paths": 12}), secretEntry(map[string]any{"paths": 12})}
		},
		"fast":             func(r Route) { setEntry(r, "rate_kb", 9000) },
		"cloak":            func(r Route) { r.Params["cloak"] = "dtls" },
		"dial ip":          func(r Route) { r.Params["dial_ip"] = "example.org" },
		"relay":            func(r Route) { setEntry(r, "relays", []any{"https://turn.example.com"}) },
		"no relay":         func(r Route) { setEntry(r, "relays", []any{}) },
		"kind":             func(r Route) { setEntry(r, "kind", "other") },
		"no secret":        func(r Route) { setEntry(r, "cfg", map[string]any{}) },
		"cfg key":          func(r Route) { setEntry(r, "cfg", map[string]any{"secret": "s", "Bad Key": "x"}) },
		"cfg long":         func(r Route) { setEntry(r, "cfg", map[string]any{"secret": strings.Repeat("s", 256)}) },
		"cfg value":        func(r Route) { setEntry(r, "cfg", map[string]any{"secret": "s", "x": strings.Repeat("v", 2049)}) },
		"unknown key":      func(r Route) { r.Params["extra"] = "x" },
		"unknown in entry": func(r Route) { setEntry(r, "extra", "x") },
		"no providers":     func(r Route) { r.Params["providers"] = []any{} },
		"one bad of two": func(r Route) {
			r.Params["providers"] = []any{secretEntry(nil), map[string]any{"kind": "service-guest"}}
		},
		"too many entries": func(r Route) {
			list := make([]any, TURNV2MaxProviders+1)
			for i := range list {
				list[i] = secretEntry(map[string]any{"paths": 1})
			}
			r.Params["providers"] = list
		},
		"old single provider": func(r Route) {
			delete(r.Params, "providers")
			r.Params["provider"] = map[string]any{"kind": "secret"}
		},
	} {
		r := good()
		mutate(r)
		if _, err := ValidateRoute(r); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
	// The wire is part of the identity: v1 parameters are not v2 parameters.
	r := good()
	r.Wire = "turn-v1"
	if _, err := ValidateRoute(r); err == nil {
		t.Error("v2 parameters accepted on the v1 wire")
	}
}

// An app that predates turn-v2 knows only the old wires: the route must be
// reported as unsupported, not decoded, so the bundle still imports.
func TestTURNV2IsUnknownToTheV1Wire(t *testing.T) {
	r := turnV2Route(secretEntry(nil))
	if _, err := Params[TURNParams](r); err == nil {
		t.Fatal("v2 parameters parse as TURNParams: an older app would drop the whole subscription")
	}
	// A v2 route with an unknown wire stays skippable.
	r.Wire = "turn-v9"
	if ok, err := ValidateRoute(r); ok || err != nil {
		t.Fatalf("unknown wire: %v %v", ok, err)
	}
}
