package link

import (
	"encoding/json"
	"math"
	"strconv"
)

const (
	// ExitKeySize is the length of an exit's public key.
	ExitKeySize = 32
	// ExitSuite1 is Noise NKpsk0 with X25519, AES-256-GCM and SHA-256.
	ExitSuite1 = 1
)

// ExitKey is the public key of a route's exit. Nil means the route has none.
// Any other value, however wrong, means the route claims one: a value that
// cannot be read decodes as an empty key, never as nil, and a route with a
// key that is not ExitKeySize bytes is unsupported.
type ExitKey []byte

// Suite is the number of an algorithm suite. Zero means the route has none.
// Like ExitKey, a value that cannot be read still claims a key: it decodes as
// a suite nobody knows, so the route is unsupported and the rest of the bundle
// stays readable.
type Suite uint64

const unreadableSuite = math.MaxUint64

// UnmarshalCBOR accepts a positive integer; anything else is unreadable.
func (s *Suite) UnmarshalCBOR(raw []byte) error {
	var n uint64
	if len(raw) == 0 || raw[0]>>5 != 0 || dec.Unmarshal(raw, &n) != nil || n == 0 {
		n = unreadableSuite
	}
	*s = Suite(n)
	return nil
}

// UnmarshalJSON accepts a positive integer; anything else is unreadable.
func (s *Suite) UnmarshalJSON(raw []byte) error {
	n, err := strconv.ParseUint(string(raw), 10, 64)
	if err != nil || n == 0 {
		n = unreadableSuite
	}
	*s = Suite(n)
	return nil
}

// UnmarshalCBOR accepts a byte string; anything else becomes an empty key.
func (k *ExitKey) UnmarshalCBOR(raw []byte) error {
	var b []byte
	// Major type 2 is a byte string. An array of small integers would also
	// decode into a byte slice.
	if len(raw) == 0 || raw[0]>>5 != 2 || dec.Unmarshal(raw, &b) != nil || b == nil {
		b = []byte{}
	}
	*k = b
	return nil
}

// UnmarshalJSON accepts a base64 string; anything else becomes an empty key.
func (k *ExitKey) UnmarshalJSON(raw []byte) error {
	var b []byte
	if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &b) != nil || b == nil {
		b = []byte{}
	}
	*k = b
	return nil
}

// exitWires maps each wire that requires an exit key to the wire whose
// parameters it carries.
var exitWires = map[string]string{"wss/wss-v3": "wss-v2", "http/http-v2": "http-v1", "turn/turn-v3": "turn-v2"}

// RequiresExitKey reports whether the route's wire exists only with an exit key.
func RequiresExitKey(r Route) bool { return exitWires[r.Type+"/"+r.Wire] != "" }

// HasExitFields reports whether the route says anything about an exit key.
// Such a route is run with that key or not at all.
func HasExitFields(r Route) bool { return r.ExitPub != nil || r.ExitSuite != 0 }

// validExitFields reports whether the route's wire takes an exit key and the
// route carries a readable one with a suite this version knows.
func validExitFields(r Route) bool {
	switch r.Type + "/" + r.Wire {
	case "wss/wss-v1", "wss/wss-v2", "http/http-v1", "turn/turn-v2":
	default:
		if !RequiresExitKey(r) {
			return false
		}
	}
	return len(r.ExitPub) == ExitKeySize && r.ExitSuite == ExitSuite1
}
