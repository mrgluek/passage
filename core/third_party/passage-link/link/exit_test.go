package link

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"testing"
)

func testExitKey() ExitKey { return bytes.Repeat([]byte{5}, ExitKeySize) }

// exitRoute is a valid route on the wire, without exit fields.
func exitRoute(wire string) Route {
	var r Route
	switch wire {
	case "wss-v1", "wss-v2", "wss-v3":
		r = Route{ID: "wss1", Type: "wss", Priority: 100, Params: map[string]any{"endpoint": "wss://example.org/route", "key": bytes.Repeat([]byte{7}, 32)}}
		if wire != "wss-v1" {
			r.Params["sni"] = "tls.example.org"
		}
	case "http-v1", "http-v2":
		r = Route{ID: "http1", Type: "http", Priority: 90, Params: map[string]any{"endpoint": "https://example.org/passage", "key": bytes.Repeat([]byte{8}, 32)}}
	case "turn-v1":
		r = Route{ID: "relay1", Type: "turn", Params: map[string]any{"relay": "turn:turn.example.com", "exit": "198.51.100.1:34780", "key": make([]byte, 32), "secret": "s"}}
	case "turn-v2", "turn-v3":
		r = turnV2Route(secretEntry(nil))
	case "soar-v1":
		r = fixture("dns")
	}
	r.Wire = wire
	return r
}

func withExit(r Route) Route {
	r.ExitPub, r.ExitSuite = testExitKey(), ExitSuite1
	return r
}

var (
	wiresWithExit = []string{"wss-v1", "wss-v2", "wss-v3", "http-v1", "http-v2", "turn-v2", "turn-v3"}
	newExitWires  = []string{"wss-v3", "http-v2", "turn-v3"}
)

// decodeRoute sends the route through a link next to a plain one and returns
// it with whether the decoder lists it as unsupported.
func decodeRoute(t *testing.T, r Route) (Route, bool) {
	t.Helper()
	other := fixture("other")
	raw, err := Encode(bundle(r, other), nil)
	if err != nil {
		t.Fatal(err)
	}
	d, err := Decode(raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	return d.Bundle.Routes[0], len(d.Unsupported) == 1 && d.Unsupported[0] == r.ID
}

func TestExitKeyWires(t *testing.T) {
	for _, wire := range wiresWithExit {
		r := withExit(exitRoute(wire))
		if ok, err := ValidateRoute(r); !ok || err != nil {
			t.Errorf("%s: %v %v", wire, ok, err)
			continue
		}
		got, unsupported := decodeRoute(t, r)
		if unsupported || !bytes.Equal(got.ExitPub, r.ExitPub) || got.ExitSuite != ExitSuite1 || got.Wire != wire {
			t.Errorf("%s: round trip %+v", wire, got)
		}
		if RouteHash(r) == RouteHash(exitRoute(wire)) {
			t.Errorf("%s: the key must change the route hash", wire)
		}
	}
	for _, wire := range []string{"turn-v1", "soar-v1"} {
		r := exitRoute(wire)
		if ok, err := ValidateRoute(r); !ok || err != nil {
			t.Fatalf("%s without a key: %v %v", wire, ok, err)
		}
		if ok, err := ValidateRoute(withExit(r)); ok || err != nil {
			t.Errorf("%s with a key: %v %v", wire, ok, err)
		}
	}
}

func TestExitKeyInvalid(t *testing.T) {
	cases := map[string]func(*Route){
		"empty key":         func(r *Route) { r.ExitPub = ExitKey{} },
		"short key":         func(r *Route) { r.ExitPub = make(ExitKey, 31) },
		"long key":          func(r *Route) { r.ExitPub = make(ExitKey, 33) },
		"no suite":          func(r *Route) { r.ExitSuite = 0 },
		"unknown suite":     func(r *Route) { r.ExitSuite = 2 },
		"suite without key": func(r *Route) { r.ExitPub = nil },
	}
	for _, wire := range wiresWithExit {
		for name, mutate := range cases {
			r := withExit(exitRoute(wire))
			mutate(&r)
			if ok, err := ValidateRoute(r); ok || err != nil {
				t.Errorf("%s, %s: %v %v", wire, name, ok, err)
			}
			got, unsupported := decodeRoute(t, r)
			// An invalid key must not come out as no key.
			if !unsupported || (got.ExitPub == nil) != (r.ExitPub == nil) {
				t.Errorf("%s, %s: decoded %+v, unsupported %v", wire, name, got, unsupported)
			}
		}
	}
	for _, wire := range newExitWires {
		if ok, err := ValidateRoute(exitRoute(wire)); ok || err != nil {
			t.Errorf("%s without a key: %v %v", wire, ok, err)
		}
	}
}

// A newer wire follows turn-v2: parameters this version cannot read skip the
// route and keep the bundle.
func TestExitWireUnreadableParamsAreSkipped(t *testing.T) {
	for _, wire := range newExitWires {
		for name, mutate := range map[string]func(Route){
			"unknown param": func(r Route) { r.Params["later"] = 1 },
			"bad key":       func(r Route) { r.Params["key"] = make([]byte, 31) },
		} {
			r := withExit(exitRoute(wire))
			mutate(r)
			if ok, err := ValidateRoute(r); ok || err != nil {
				t.Errorf("%s, %s: %v %v", wire, name, ok, err)
			}
			if _, unsupported := decodeRoute(t, r); !unsupported {
				t.Errorf("%s, %s: not listed", wire, name)
			}
		}
	}
}

// The encodings a Go value cannot express: the raw map is edited.
func TestExitKeyWrongCBORType(t *testing.T) {
	for name, value := range map[string]any{
		"null":  nil,
		"text":  string(testExitKey()),
		"array": make([]any, ExitKeySize),
		"uint":  uint64(32),
		"map":   map[string]any{},
		"bool":  false,
	} {
		for _, wire := range wiresWithExit {
			raw, err := Encode(bundle(withExit(exitRoute(wire)), fixture("other")), nil)
			if err != nil {
				t.Fatal(err)
			}
			var m map[string]any
			if err = dec.Unmarshal(raw, &m); err != nil {
				t.Fatal(err)
			}
			route := m["routes"].([]any)[0].(map[string]any)
			route["exit_pub"] = value
			// Without the suite too: the key alone must still count.
			for _, suite := range []bool{true, false} {
				if !suite {
					delete(route, "exit_suite")
				}
				if raw, err = enc.Marshal(m); err != nil {
					t.Fatal(err)
				}
				d, err := Decode(raw, nil)
				if err != nil {
					t.Fatalf("%s, %s: the bundle was dropped: %v", name, wire, err)
				}
				got := d.Bundle.Routes[0]
				if len(d.Unsupported) != 1 || got.ExitPub == nil || len(got.ExitPub) != 0 {
					t.Errorf("%s, %s: %q %v", name, wire, got.ExitPub, d.Unsupported)
				}
			}
		}
	}
}

func TestExitKeyJSON(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(testExitKey())
	parse := func(value string) Route {
		t.Helper()
		var r Route
		if err := JSON([]byte(`{"id":"wss1","type":"wss","wire":"wss-v2","priority":1,"params":{}`+value+`}`), &r); err != nil {
			t.Fatalf("%s: %v", value, err)
		}
		return r
	}
	if r := parse(``); r.ExitPub != nil || r.ExitSuite != 0 {
		t.Fatalf("absent: %+v", r)
	}
	if r := parse(`,"exit_pub":"` + key + `","exit_suite":1`); !bytes.Equal(r.ExitPub, testExitKey()) || r.ExitSuite != 1 {
		t.Fatalf("key: %+v", r)
	}
	for _, value := range []string{`null`, `""`, `"not base64!"`, `[1,2]`, `7`, `{}`, `false`} {
		r := parse(`,"exit_pub":` + value)
		if r.ExitPub == nil || len(r.ExitPub) != 0 {
			t.Errorf("%s: %q", value, r.ExitPub)
		}
		// Stored and loaded again it still claims a key.
		stored, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		var back Route
		if err = json.Unmarshal(stored, &back); err != nil || back.ExitPub == nil || len(back.ExitPub) != 0 {
			t.Errorf("%s reloaded: %v %q from %s", value, err, back.ExitPub, stored)
		}
	}
	stored, err := json.Marshal(fixture("dns"))
	if err != nil || bytes.Contains(stored, []byte("exit_")) {
		t.Fatalf("a route without exit fields gained them: %s %v", stored, err)
	}
}

// The key is a route key: inside params it is an unknown parameter.
func TestExitKeyInsideParams(t *testing.T) {
	r := exitRoute("wss-v2")
	r.Params["exit_pub"] = []byte(testExitKey())
	if _, err := ValidateRoute(r); err == nil {
		t.Fatal("accepted in params")
	}
}
