package link

import "testing"

// A suite of the wrong type skips its route. It must neither reject the bundle
// nor turn the route into one without a key.
func TestExitSuiteWrongType(t *testing.T) {
	for name, value := range map[string]any{
		"null": nil, "zero": uint64(0), "text": "1", "negative": int64(-1),
		"array": []any{uint64(1)}, "map": map[string]any{}, "bool": true,
	} {
		for _, keyed := range []bool{true, false} {
			r := exitRoute("wss-v2")
			if keyed {
				r = withExit(r)
			}
			raw, err := Encode(bundle(r, fixture("other")), nil)
			if err != nil {
				t.Fatal(err)
			}
			var m map[string]any
			if err = generic.Unmarshal(raw, &m); err != nil {
				t.Fatal(err)
			}
			m["routes"].([]any)[0].(map[any]any)["exit_suite"] = value
			if raw, err = enc.Marshal(m); err != nil {
				t.Fatal(err)
			}
			d, err := Decode(raw, nil)
			if err != nil {
				t.Errorf("%s, key %v: bundle rejected: %v", name, keyed, err)
				continue
			}
			got := d.Bundle.Routes[0]
			if len(d.Unsupported) != 1 || d.Unsupported[0] != r.ID || !HasExitFields(got) {
				t.Errorf("%s, key %v: %+v, unsupported %v", name, keyed, got, d.Unsupported)
			}
		}
	}
	for _, raw := range []string{`null`, `0`, `"1"`, `-1`, `true`, `[1]`} {
		var r Route
		if err := JSON([]byte(`{"id":"a","exit_suite":`+raw+`}`), &r); err != nil || r.ExitSuite == ExitSuite1 || !HasExitFields(r) {
			t.Error(raw, r.ExitSuite, err)
		}
	}
}
