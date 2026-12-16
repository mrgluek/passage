package tunnel

import (
	"crypto/ed25519"
	"reflect"
	"testing"

	"github.com/fxamacker/cbor/v2"
	links "github.com/mrgluek/passage-link/link"
)

// The route keys added after 0.9.19 (direct, normal) sit next to the wire, so
// an older app, whose decoder has no such fields and ignores unknown keys,
// still reads and accepts the route. The decoder below has the options those
// releases use.
func TestOlderDecoderAcceptsNewRouteKeys(t *testing.T) {
	old, err := (cbor.DecOptions{DupMapKey: cbor.DupMapKeyEnforcedAPF, IndefLength: cbor.IndefLengthForbidden, MaxNestedLevels: 16, MaxArrayElements: 128, MaxMapPairs: 128, DefaultMapType: reflect.TypeOf(map[string]any{})}).DecMode()
	if err != nil {
		t.Fatal(err)
	}
	type oldRoute struct {
		Exit     string         `cbor:"exit,omitempty"`
		Use      string         `cbor:"use,omitempty"`
		ID       string         `cbor:"id"`
		Type     string         `cbor:"type"`
		Wire     string         `cbor:"wire"`
		Priority uint16         `cbor:"priority"`
		IPv6     bool           `cbor:"ipv6,omitempty"`
		Params   map[string]any `cbor:"params"`
	}
	_, key, _ := ed25519.GenerateKey(nil)
	direct := subRoute("direct")
	direct.Direct = true
	raw, err := links.Encode(links.Bundle{V: 2, Kind: "routes", Mode: "merge", Routes: []links.Route{normalV2Route("normal", true, ""), direct}}, key)
	if err != nil {
		t.Fatal(err)
	}
	var tag cbor.RawTag
	var parts []cbor.RawMessage
	var payload []byte
	if old.Unmarshal(raw, &tag) != nil || old.Unmarshal(tag.Content, &parts) != nil || len(parts) < 3 || old.Unmarshal(parts[2], &payload) != nil {
		t.Fatal("envelope")
	}
	var body struct {
		Routes []oldRoute `cbor:"routes"`
	}
	if err := old.Unmarshal(payload, &body); err != nil || len(body.Routes) != 2 {
		t.Fatalf("older decoder: %v", err)
	}
	for _, got := range body.Routes {
		if ok, err := links.ValidateRoute(links.Route{ID: got.ID, Type: got.Type, Wire: got.Wire, Use: got.Use, Priority: got.Priority, Params: got.Params}); !ok || err != nil {
			t.Fatalf("%s: older app refuses the route: %v", got.ID, err)
		}
	}
	// The keys are there for the current decoder.
	decoded, err := links.Decode(raw, []ed25519.PublicKey{key.Public().(ed25519.PublicKey)})
	if err != nil || !decoded.Bundle.Routes[0].Normal || !decoded.Bundle.Routes[1].Direct {
		t.Fatalf("%v %+v", err, decoded.Bundle.Routes)
	}
}
