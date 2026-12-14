package link

import (
	"strings"
	"testing"
)

func turnV2Route(provider map[string]any) Route {
	return Route{ID: "relay2", Type: "turn", Wire: "turn-v2", Use: "reserve", Params: map[string]any{
		"exit": "198.51.100.1:34780", "key": make([]byte, 32), "relays": []any{"turn:turn.example.com:3478"},
		"provider": provider, "paths": 4, "rate_kb": 200, "cloak": "srtp",
	}}
}

func TestTURNV2Route(t *testing.T) {
	for _, provider := range []map[string]any{
		{"kind": "static", "cfg": map[string]any{"username": "u", "credential": "c"}},
		{"kind": "secret", "cfg": map[string]any{"secret": "s"}},
		{"kind": "service-guest", "cfg": map[string]any{"call1": `{"url":"https://api.example.org/"}`}},
	} {
		r := turnV2Route(provider)
		if ok, err := ValidateRoute(r); err != nil || !ok {
			t.Fatalf("%v: %v", provider["kind"], err)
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
		if err != nil || p.Provider.Kind != provider["kind"] || p.Paths != 4 || p.Exit != "198.51.100.1:34780" {
			t.Fatalf("round trip: %+v %v", p, err)
		}
	}
}

func TestTURNV2RejectsInvalidParameters(t *testing.T) {
	good := func() Route {
		return turnV2Route(map[string]any{"kind": "secret", "cfg": map[string]any{"secret": "s"}})
	}
	if ok, err := ValidateRoute(good()); !ok || err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(Route){
		"short key":      func(r Route) { r.Params["key"] = make([]byte, 31) },
		"exit name":      func(r Route) { r.Params["exit"] = "example.org:443" },
		"too many paths": func(r Route) { r.Params["paths"] = 21 },
		"fast":           func(r Route) { r.Params["rate_kb"] = 5000 },
		"cloak":          func(r Route) { r.Params["cloak"] = "dtls" },
		"dial ip":        func(r Route) { r.Params["dial_ip"] = "example.org" },
		"relay":          func(r Route) { r.Params["relays"] = []any{"https://turn.example.com"} },
		"no relay":       func(r Route) { r.Params["relays"] = []any{} },
		"kind":           func(r Route) { r.Params["provider"] = map[string]any{"kind": "other"} },
		"no secret":      func(r Route) { r.Params["provider"] = map[string]any{"kind": "secret"} },
		"cfg key":        func(r Route) { r.Params["provider"] = map[string]any{"kind": "secret", "cfg": map[string]any{"secret": "s", "Bad Key": "x"}} },
		"cfg long":       func(r Route) { r.Params["provider"] = map[string]any{"kind": "secret", "cfg": map[string]any{"secret": strings.Repeat("s", 256)}} },
		"cfg value":      func(r Route) { r.Params["provider"] = map[string]any{"kind": "secret", "cfg": map[string]any{"secret": "s", "x": strings.Repeat("v", 2049)}} },
		"unknown key":    func(r Route) { r.Params["extra"] = "x" },
		"no guest steps": func(r Route) { r.Params["provider"] = map[string]any{"kind": "service-guest"} },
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
	r := turnV2Route(map[string]any{"kind": "secret", "cfg": map[string]any{"secret": "s"}})
	if _, err := Params[TURNParams](r); err == nil {
		t.Fatal("v2 parameters parse as TURNParams: an older app would drop the whole subscription")
	}
	// A v2 route with an unknown wire stays skippable.
	r.Wire = "turn-v9"
	if ok, err := ValidateRoute(r); ok || err != nil {
		t.Fatalf("unknown wire: %v %v", ok, err)
	}
}
