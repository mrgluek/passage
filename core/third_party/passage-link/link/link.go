// Package link encodes and validates portable Passage route collections.
package link

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/fxamacker/cbor/v2"
)

const MaxBytes = 65536
const MaxRoutes = 6
const MaxUpdates = 4
const CompactBytes = 1024

var exitPattern = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)

var idPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,47}$`)
var enc cbor.EncMode
var dec cbor.DecMode
var generic cbor.DecMode

func init() {
	var err error
	enc, err = cbor.CoreDetEncOptions().EncMode()
	if err != nil {
		panic(err)
	}
	dec, err = (cbor.DecOptions{DupMapKey: cbor.DupMapKeyEnforcedAPF, IndefLength: cbor.IndefLengthForbidden, MaxNestedLevels: 16, MaxArrayElements: 128, MaxMapPairs: 128, DefaultMapType: reflect.TypeOf(map[string]any{})}).DecMode()
	if err != nil {
		panic(err)
	}
	generic, err = (cbor.DecOptions{DupMapKey: cbor.DupMapKeyEnforcedAPF, IndefLength: cbor.IndefLengthForbidden, MaxNestedLevels: 16, MaxArrayElements: 128, MaxMapPairs: 128}).DecMode()
	if err != nil {
		panic(err)
	}
}

type Route struct {
	Exit     string `json:"exit,omitempty" cbor:"exit,omitempty"`
	Use      string `json:"use,omitempty" cbor:"use,omitempty"`
	ID       string `json:"id" cbor:"id"`
	Type     string `json:"type" cbor:"type"`
	Wire     string `json:"wire" cbor:"wire"`
	Priority uint16 `json:"priority" cbor:"priority"`
	IPv6     bool   `json:"ipv6,omitempty" cbor:"ipv6,omitempty"`
	// Direct lets an iroh route move from the relay to a direct UDP path
	// when one works. It sits next to the wire, not in params: older apps
	// ignore an unknown route key but reject an unknown parameter.
	Direct bool `json:"direct,omitempty" cbor:"direct,omitempty"`
	// Normal puts a turn-v2 route in the usual priority order. Without it a
	// turn-v2 route with no use value is a reserve route. It is a route key,
	// not a use value or a param: older apps ignore an unknown route key and
	// keep the route as a reserve route, while an unknown use value or
	// parameter makes them skip the route.
	Normal bool `json:"normal,omitempty" cbor:"normal,omitempty"`
	// ExitPub is the exit's public key and ExitSuite the algorithm suite the
	// exit speaks with it. Both are route keys, not params, for the same
	// reason as above. See HasExitFields.
	ExitPub   ExitKey        `json:"exit_pub,omitzero" cbor:"exit_pub,omitzero"`
	ExitSuite Suite          `json:"exit_suite,omitempty" cbor:"exit_suite,omitempty"`
	Params    map[string]any `json:"params" cbor:"params"`
}
type Bundle struct {
	Sources    []string `json:"sources,omitempty" cbor:"sources,omitempty"`
	Canaries   []string `json:"canaries,omitempty" cbor:"canaries,omitempty"`
	References []string `json:"references,omitzero" cbor:"references,omitzero"` // nil: key absent; empty: sent as [] (clears)
	// Sites lists host groups for browsers; old apps ignore the key.
	Sites []SiteGroup `json:"sites,omitempty" cbor:"sites,omitempty"`
	// Apps lists destination groups for apps that connect by address; old apps ignore the key.
	Apps        []AppGroup `json:"apps,omitempty" cbor:"apps,omitempty"`
	Closed      bool       `json:"closed,omitempty" cbor:"closed,omitempty"`
	Revision    uint64     `json:"revision,omitempty" cbor:"revision,omitempty"`
	Sub         []byte     `json:"sub,omitempty" cbor:"sub,omitempty"`
	V           uint64     `json:"v" cbor:"v"`
	Kind        string     `json:"kind" cbor:"kind"`
	Mode        string     `json:"mode" cbor:"mode"`
	Name        string     `json:"name,omitempty" cbor:"name,omitempty"`
	IssuedAt    uint64     `json:"issued_at,omitempty" cbor:"issued_at,omitempty"`
	ReviewAfter uint64     `json:"review_after,omitempty" cbor:"review_after,omitempty"`
	Signer      []byte     `json:"signer,omitempty" cbor:"signer,omitempty"`
	Routes      []Route    `json:"routes" cbor:"routes"`
	Required    []string   `json:"required,omitempty" cbor:"required,omitempty"`
	// Updates lists more addresses where app releases are published.
	Updates []string `json:"updates,omitempty" cbor:"updates,omitempty"`
	// DoT and DoH are the publisher's own DNS servers for site names, tried
	// before the built-in public ones; old apps ignore the keys.
	DoT []string    `json:"dot,omitempty" cbor:"dot,omitempty"`
	DoH []DoHServer `json:"doh,omitempty" cbor:"doh,omitempty"`
	// TestSources are where the apps' extended network test downloads its
	// files from, in order. Old apps ignore the field.
	TestSources []TestSource `json:"test_sources,omitempty" cbor:"test_sources,omitempty"`
}
type Decoded struct {
	Bundle      Bundle   `json:"bundle"`
	Signature   string   `json:"signature"`
	Fingerprint string   `json:"fingerprint,omitempty"`
	Unsupported []string `json:"unsupported,omitempty"`
}
type SoarParams struct {
	Zone      string   `json:"zone"`
	Key       []byte   `json:"key"`
	Resolvers []string `json:"resolvers,omitempty"`
	Canaries  []string `json:"canaries,omitempty"`
}
type SocksAuth struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// WSSV1Params is frozen; address overrides require wss-v2.
type WSSV1Params struct {
	Endpoint string `json:"endpoint"`
	Key      []byte `json:"key"`
}

// WSSParams carries wss-v2 parameters.
type WSSParams struct {
	Endpoint string `json:"endpoint"`
	Key      []byte `json:"key"`
	DialIP   string `json:"dial_ip,omitempty"`
	SNI      string `json:"sni,omitempty"`
}

type HTTPParams struct {
	Endpoint string `json:"endpoint"`
	Key      []byte `json:"key"`
	DialIP   string `json:"dial_ip,omitempty"`
	SNI      string `json:"sni,omitempty"`
}

type TURNParams struct {
	Relay      string `json:"relay"`
	Exit       string `json:"exit"`
	Key        []byte `json:"key"`
	Secret     string `json:"secret,omitempty"`
	Username   string `json:"username,omitempty"`
	Credential string `json:"credential,omitempty"`
	DialIP     string `json:"dial_ip,omitempty"`
	SNI        string `json:"sni,omitempty"`
}

// TURNV2Params carries turn-v2 parameters. TURNParams is frozen: a new key
// there would make every older app drop the whole subscription.
//
// One route is one session to one exit with one key; its paths (relay
// allocations) come from one or more providers, mixed in a single stream.
type TURNV2Params struct {
	Exit      string          `json:"exit"`
	Key       []byte          `json:"key"`
	Providers []ProviderEntry `json:"providers"`
	Paths     uint8           `json:"paths,omitempty"` // total paths to share out; 0 means TURNV2DefaultPaths
	Cloak     string          `json:"cloak,omitempty"` // "srtp" (default) or "none"
}

// ProviderEntry is one source of relay credentials and the paths it carries.
// Cfg holds strings the kind reads; they are passed through unparsed.
type ProviderEntry struct {
	Kind   string            `json:"kind"`
	Cfg    map[string]string `json:"cfg,omitempty"`
	Relays []string          `json:"relays,omitempty"`  // fixed relay URIs of the static and secret kinds
	Paths  uint8             `json:"paths,omitempty"`   // allocations from this provider; 0 means an equal share
	RateKB uint16            `json:"rate_kb,omitempty"` // per-path pace in KB/s; 0 means TURNV2DefaultRateKB
	DialIP string            `json:"dial_ip,omitempty"` // connect to this IP instead of the relay's host, for this provider's relays only
	SNI    string            `json:"sni,omitempty"`
}

const (
	TURNV2DefaultPaths  = 8
	TURNV2MaxPaths      = 20
	TURNV2MaxProviders  = 6
	TURNV2DefaultRateKB = 200
	TURNV2MaxRateKB     = 8192
)

// turnV2Kinds are the provider kinds this version runs.
var turnV2Kinds = map[string]bool{"static": true, "secret": true, "service-guest": true, "external-services": true}

// Usable returns p with the entries of kinds this version does not know
// left out. A later version may add kinds; a route that still has an entry
// this version runs keeps working on that entry.
func (p TURNV2Params) Usable() TURNV2Params {
	var keep []ProviderEntry
	for _, e := range p.Providers {
		if turnV2Kinds[e.Kind] {
			keep = append(keep, e)
		}
	}
	p.Providers = keep
	return p
}

// PathPlan says how many paths each provider entry carries. An entry with
// Paths set keeps its count; the others share what is left of the total
// (TURNV2DefaultPaths when Paths is 0), at least one each. A single entry
// without a count therefore gets the whole total.
func (p TURNV2Params) PathPlan() []int {
	total := int(p.Paths)
	if total == 0 {
		total = TURNV2DefaultPaths
	}
	plan := make([]int, len(p.Providers))
	used, open := 0, 0
	for i, e := range p.Providers {
		plan[i] = int(e.Paths)
		used += plan[i]
		if plan[i] == 0 {
			open++
		}
	}
	for i := range plan {
		if plan[i] == 0 {
			plan[i] = max(1, (total-used)/open)
		}
	}
	return plan
}

var providerCfgKey = regexp.MustCompile(`^[a-z0-9_]{1,24}$`)

// validTURNV2 checks a turn-v2 route's parameters.
func validTURNV2(p TURNV2Params) error {
	if len(p.Key) != 32 {
		return errors.New("invalid TURN key")
	}
	if err := validateHostPort(p.Exit, true); err != nil {
		return err
	}
	if p.Paths > TURNV2MaxPaths {
		return errors.New("invalid TURN limits")
	}
	if p.Cloak != "" && p.Cloak != "srtp" && p.Cloak != "none" {
		return errors.New("invalid TURN cloak")
	}
	if len(p.Providers) == 0 || len(p.Providers) > TURNV2MaxProviders {
		return errors.New("invalid provider list")
	}
	paths := 0
	for _, e := range p.PathPlan() {
		paths += e
	}
	if paths > TURNV2MaxPaths {
		return errors.New("too many TURN paths")
	}
	for _, e := range p.Providers {
		if err := validProviderEntry(e); err != nil {
			return err
		}
	}
	return nil
}

// ValidateProviderEntry checks one provider entry the way a route's
// validation does.
func ValidateProviderEntry(e ProviderEntry) error { return validProviderEntry(e) }

func validProviderEntry(e ProviderEntry) error {
	if e.DialIP != "" && net.ParseIP(e.DialIP) == nil {
		return errors.New("invalid TURN dial IP")
	}
	if e.SNI != "" && (len(e.SNI) > 253 || net.ParseIP(e.SNI) != nil || !validZone(e.SNI)) {
		return errors.New("invalid TURN SNI")
	}
	if e.Paths > TURNV2MaxPaths || e.RateKB > TURNV2MaxRateKB {
		return errors.New("invalid TURN limits")
	}
	if len(e.Relays) > 8 {
		return errors.New("too many TURN relays")
	}
	for _, relay := range e.Relays {
		if _, err := TURNURL(relay); err != nil {
			return err
		}
	}
	if len(e.Cfg) > 32 {
		return errors.New("invalid provider")
	}
	for k, v := range e.Cfg {
		if !providerCfgKey.MatchString(k) || len(v) > 2048 || !utf8.ValidString(v) {
			return errors.New("invalid provider")
		}
	}
	cfg := e.Cfg
	switch e.Kind {
	case "static":
		if len(e.Relays) == 0 || cfg["username"] == "" || cfg["credential"] == "" || len(cfg["username"]) > 255 || len(cfg["credential"]) > 255 {
			return errors.New("invalid provider")
		}
	case "secret":
		if len(e.Relays) == 0 || cfg["secret"] == "" || len(cfg["secret"]) > 255 {
			return errors.New("invalid provider")
		}
	case "service-guest":
		if cfg["call1"] == "" {
			return errors.New("invalid provider")
		}
	case "external-services":
		if err := validExternalServices(cfg); err != nil {
			return err
		}
	default:
		return errors.New("invalid provider")
	}
	return nil
}

// validExternalServices checks the settings of the external-services kind:
// "site" (host or host:port), optional "config_url" (https) and "ws_url"
// (wss), "relay" (udp, tcp or tls), "ua" (the browser string to send) and
// "own" ("1" for a trusted own server).
func validExternalServices(cfg map[string]string) error {
	bad := errors.New("invalid provider")
	for k := range cfg {
		switch k {
		case "site", "config_url", "ws_url", "relay", "own", "ua":
		default:
			return bad
		}
	}
	host := cfg["site"]
	if h, _, err := net.SplitHostPort(host); err == nil {
		if err := validateHostPort(host, false); err != nil {
			return bad
		}
		host = h
	}
	if net.ParseIP(host) == nil && !validZone(host) {
		return bad
	}
	for key, scheme := range map[string]string{"config_url": "https", "ws_url": "wss"} {
		if v := cfg[key]; v != "" {
			u, err := url.Parse(v)
			if err != nil || u.Scheme != scheme || u.Hostname() == "" || u.User != nil || u.Fragment != "" || len(v) > 512 {
				return bad
			}
			if net.ParseIP(u.Hostname()) == nil && !validZone(u.Hostname()) {
				return bad
			}
		}
	}
	switch cfg["relay"] {
	case "", "udp", "tcp", "tls":
	default:
		return bad
	}
	if v := cfg["own"]; v != "" && v != "1" {
		return bad
	}
	if v := cfg["ua"]; len(v) > 256 || strings.ContainsFunc(v, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return bad
	}
	return nil
}

// TURNURL accepts the hierarchical and opaque TURN URI forms.
func TURNURL(raw string) (*url.URL, error) {
	if len(raw) > 1024 || strings.ContainsAny(raw, "#\\") {
		return nil, errors.New("invalid TURN relay")
	}
	for _, c := range raw {
		if unicode.IsSpace(c) || unicode.IsControl(c) {
			return nil, errors.New("invalid TURN relay")
		}
	}
	scheme, rest, ok := strings.Cut(raw, ":")
	if !ok || (scheme != "turn" && scheme != "turns") {
		return nil, errors.New("invalid TURN scheme")
	}
	if !strings.HasPrefix(rest, "//") {
		rest = "//" + rest
	}
	u, err := url.Parse(scheme + ":" + rest)
	if err != nil {
		return nil, err
	}
	host := u.Hostname()
	if host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.ForceQuery || (u.RawQuery != "" && u.RawQuery != "transport=udp" && u.RawQuery != "transport=tcp") || (scheme == "turns" && u.RawQuery == "transport=udp") {
		return nil, errors.New("invalid TURN relay")
	}
	if net.ParseIP(host) == nil && !validZone(strings.ToLower(host)) {
		return nil, errors.New("invalid TURN host")
	}
	if strings.HasSuffix(u.Host, ":") {
		return nil, errors.New("invalid TURN port")
	}
	if u.Port() != "" {
		if err := validateHostPort(u.Host, false); err != nil {
			return nil, err
		}
	}
	return u, nil
}

type IrohParams struct {
	Ticket string    `json:"ticket"`
	Relay  string    `json:"relay"`
	Socks  SocksAuth `json:"socks"`
}

func ValidID(s string) bool         { return idPattern.MatchString(s) }
func Fingerprint(pub []byte) string { sum := sha256.Sum256(pub); return fmt.Sprintf("%x", sum[:]) }
func canonical(data []byte, out any) error {
	if len(data) == 0 || len(data) > MaxBytes {
		return errors.New("CBOR size limit")
	}
	var value any
	if err := generic.Unmarshal(data, &value); err != nil {
		return errors.New("invalid CBOR")
	}
	if err := plain(value); err != nil {
		return err
	}
	encoded, err := enc.Marshal(value)
	if err != nil || !bytes.Equal(data, encoded) {
		return errors.New("non-deterministic CBOR")
	}
	if err := dec.Unmarshal(data, out); err != nil {
		return errors.New("invalid CBOR shape")
	}
	return nil
}
func plain(v any) error {
	switch x := v.(type) {
	case float32, float64, cbor.Tag:
		return errors.New("unsupported CBOR value")
	case []any:
		for _, v := range x {
			if err := plain(v); err != nil {
				return err
			}
		}
	case map[any]any:
		for k, v := range x {
			switch k.(type) {
			case string, uint64, int64:
			default:
				return errors.New("invalid map key")
			}
			if err := plain(v); err != nil {
				return err
			}
		}
	}
	return nil
}
func JSON(data []byte, out any) error {
	if len(data) > MaxBytes || !utf8.Valid(data) {
		return errors.New("JSON size limit")
	}
	check := json.NewDecoder(bytes.NewReader(data))
	check.UseNumber()
	if err := jsonValue(check, 0); err != nil {
		return err
	}
	if _, err := check.Token(); err != io.EOF {
		return errors.New("trailing JSON data")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return errors.New("invalid JSON fields or types")
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("trailing JSON data")
	}
	return nil
}
func jsonValue(d *json.Decoder, depth int) error {
	if depth > 16 {
		return errors.New("JSON nesting limit")
	}
	token, err := d.Token()
	if err != nil {
		return errors.New("invalid JSON")
	}
	switch token {
	case json.Delim('{'):
		seen := map[string]bool{}
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return errors.New("invalid JSON")
			}
			text, ok := key.(string)
			if !ok || seen[text] {
				return errors.New("duplicate JSON key")
			}
			seen[text] = true
			if len(seen) > 128 {
				return errors.New("JSON map limit")
			}
			if err := jsonValue(d, depth+1); err != nil {
				return err
			}
		}
		end, err := d.Token()
		if err != nil || end != json.Delim('}') {
			return errors.New("invalid JSON")
		}
	case json.Delim('['):
		n := 0
		for d.More() {
			n++
			if n > 128 {
				return errors.New("JSON array limit")
			}
			if err := jsonValue(d, depth+1); err != nil {
				return err
			}
		}
		end, err := d.Token()
		if err != nil || end != json.Delim(']') {
			return errors.New("invalid JSON")
		}
	default:
		if number, ok := token.(json.Number); ok && strings.ContainsAny(string(number), ".eE") {
			return errors.New("non-integer JSON number")
		}
		if _, ok := token.(json.Delim); ok {
			return errors.New("invalid JSON")
		}
	}
	return nil
}
func Params[T any](r Route) (T, error) {
	var out T
	b, err := json.Marshal(r.Params)
	if err != nil {
		return out, errors.New("invalid parameters")
	}
	err = JSON(b, &out)
	return out, err
}
func validateHostPort(s string, ipOnly bool) error {
	host, port, err := net.SplitHostPort(s)
	if err != nil || host == "" {
		return errors.New("invalid host:port")
	}
	var n int
	if _, err := fmt.Sscanf(port, "%d", &n); err != nil || fmt.Sprint(n) != port || n < 1 || n > 65535 {
		return errors.New("invalid port")
	}
	if ipOnly && net.ParseIP(host) == nil {
		return errors.New("resolver must be an IP address")
	}
	return nil
}
func ValidateRoute(r Route) (bool, error) {
	if r.Exit != "" && !exitPattern.MatchString(r.Exit) {
		return false, errors.New("invalid exit label")
	}
	if !ValidID(r.ID) || len(r.Type) > 48 || len(r.Wire) > 96 || r.Type == "" || r.Wire == "" || r.Params == nil {
		return false, errors.New("invalid route fields")
	}
	if r.Use != "" && r.Use != "reserve" {
		return false, nil
	}
	if (HasExitFields(r) || RequiresExitKey(r)) && !validExitFields(r) {
		return false, nil
	}
	if older := exitWires[r.Type+"/"+r.Wire]; older != "" {
		// As with turn-v2: what this version cannot read is skipped, never an
		// error that would drop the bundle.
		r.Wire = older
		ok, err := ValidateRoute(r)
		return ok && err == nil, nil
	}
	switch r.Type + "/" + r.Wire {
	case "turn/turn-v1":
		p, err := Params[TURNParams](r)
		if err != nil {
			return true, err
		}
		if len(p.Key) != 32 || len(p.Secret) > 255 || len(p.Username) > 255 || len(p.Credential) > 255 || (p.Username == "") != (p.Credential == "") || (p.Secret != "" && p.Username != "") || (p.Secret == "" && p.Username == "") {
			return true, errors.New("invalid TURN credentials")
		}
		if _, err := TURNURL(p.Relay); err != nil {
			return true, err
		}
		if err := validateHostPort(p.Exit, true); err != nil {
			return true, err
		}
		if p.DialIP != "" && net.ParseIP(p.DialIP) == nil {
			return true, errors.New("invalid TURN dial IP")
		}
		if p.SNI != "" && (len(p.SNI) > 253 || net.ParseIP(p.SNI) != nil || !validZone(p.SNI)) {
			return true, errors.New("invalid TURN SNI")
		}
	case "turn/turn-v2":
		// A route this version cannot read or run is unsupported, never an
		// error: an error would drop the whole bundle, and a later version
		// may add kinds, cloaks and keys that this one has to step over.
		p, err := Params[TURNV2Params](r)
		if err != nil {
			return false, nil
		}
		if p = p.Usable(); validTURNV2(p) != nil {
			return false, nil
		}
	case "soar/soar-v1":
		p, err := Params[SoarParams](r)
		if err != nil {
			return true, err
		}
		if len(p.Key) != 32 || len(p.Zone) > 200 || !validZone(p.Zone) || len(p.Resolvers) > 64 {
			return true, errors.New("invalid DNS route parameters")
		}
		for _, v := range p.Resolvers {
			if err := validateHostPort(v, true); err != nil {
				return true, err
			}
		}
		if err := validateCanaries(p.Canaries, false); err != nil {
			return true, err
		}
	case "http/http-v1":
		p, err := Params[HTTPParams](r)
		if err != nil {
			return true, err
		}
		if p.DialIP != "" && net.ParseIP(p.DialIP) == nil {
			return true, errors.New("invalid HTTP dial IP")
		}
		if p.SNI != "" && (len(p.SNI) > 253 || net.ParseIP(p.SNI) != nil || !validZone(p.SNI)) {
			return true, errors.New("invalid HTTP SNI")
		}
		if len(p.Endpoint) > 1024 || !strings.HasPrefix(p.Endpoint, "https://") {
			return true, errors.New("invalid HTTP endpoint")
		}
		copy := r
		copy.Type, copy.Wire = "wss", "wss-v1"
		copy.Params = map[string]any{"endpoint": "wss://" + strings.TrimPrefix(p.Endpoint, "https://"), "key": p.Key}
		return ValidateRoute(copy)
	case "wss/wss-v2":
		p, err := Params[WSSParams](r)
		if err != nil {
			return true, err
		}
		if p.DialIP != "" && net.ParseIP(p.DialIP) == nil {
			return true, errors.New("invalid WSS dial IP")
		}
		if p.SNI != "" && (len(p.SNI) > 253 || net.ParseIP(p.SNI) != nil || !validZone(p.SNI)) {
			return true, errors.New("invalid WSS SNI")
		}
		copy := r
		copy.Wire = "wss-v1"
		copy.Params = map[string]any{"endpoint": p.Endpoint, "key": p.Key}
		return ValidateRoute(copy)
	case "wss/wss-v1":
		p, err := Params[WSSV1Params](r)
		if err != nil {
			return true, err
		}
		u, err := url.Parse(p.Endpoint)
		if err != nil || len(p.Endpoint) > 2048 || u.Scheme != "wss" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(p.Endpoint, "#") || strings.ContainsAny(p.Endpoint, "\\\r\n\t ") || strings.Contains(u.Hostname(), "%") {
			return true, errors.New("invalid WSS endpoint")
		}
		host := u.Hostname()
		if net.ParseIP(host) == nil && !validZone(strings.ToLower(host)) {
			return true, errors.New("invalid WSS endpoint host")
		}
		if strings.HasSuffix(u.Host, ":") {
			return true, errors.New("invalid WSS endpoint port")
		}
		if u.Port() != "" {
			if err := validateHostPort(u.Host, false); err != nil {
				return true, err
			}
		}
		if len(p.Key) != 32 {
			return true, errors.New("invalid WSS key")
		}
	case "iroh/dumbpipe-v0/iroh-0.35":
		p, err := Params[IrohParams](r)
		if err != nil {
			return true, err
		}
		if err := validateTicket(p.Ticket, p.Relay); err != nil {
			return true, err
		}
		u, err := url.Parse(p.Relay)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" || u.Port() != "" && u.Port() != "443" {
			return true, errors.New("invalid relay URL")
		}
		if len(p.Socks.Username) < 1 || len(p.Socks.Username) > 255 || len(p.Socks.Password) < 1 || len(p.Socks.Password) > 255 {
			return true, errors.New("invalid SOCKS credentials")
		}
	default:
		return false, nil
	}
	return true, nil
}
func validZone(zone string) bool {
	if len(zone) < 3 || !strings.Contains(zone, ".") || zone != strings.ToLower(zone) {
		return false
	}
	for _, label := range strings.Split(zone, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}
func (b Bundle) Validate() ([]string, error) { return b.validate(MaxSiteGroups) }

// validate checks a bundle with the given limit on site groups: the
// subscription file of the first format keeps 16, the compressed one allows more.
func (b Bundle) validate(maxSites int) ([]string, error) {
	if len(b.Required) > 0 {
		return nil, errors.New("unsupported required feature: update Passage")
	}
	limit := MaxRoutes
	if b.Sub != nil {
		if len(b.Sub) != 16 || b.Revision == 0 || b.Mode != "replace" {
			return nil, errors.New("invalid subscription bundle")
		}
		limit = MaxSubRoutes
	} else if b.Revision != 0 {
		return nil, errors.New("revision requires subscription id")
	}
	if b.Closed && (b.Sub == nil || b.Mode != "replace" || len(b.Routes) != 0 || len(b.Updates) != 0 || len(b.Sources) != 0 || len(b.Canaries) != 0 || len(b.References) != 0 || len(b.Sites) != 0 || len(b.Apps) != 0 || len(b.DoT) != 0 || len(b.DoH) != 0 || len(b.TestSources) != 0) {
		return nil, errors.New("invalid closed subscription")
	}
	if b.V != 2 || b.Kind != "routes" || b.Mode != "merge" && b.Mode != "replace" || len(b.Name) > 128 || !b.Closed && len(b.Routes) < 1 || len(b.Routes) > limit {
		return nil, errors.New("invalid route collection")
	}
	if b.ReviewAfter != 0 && b.ReviewAfter < b.IssuedAt {
		return nil, errors.New("invalid review date")
	}
	if err := ValidateSources(b.Sources); err != nil {
		return nil, err
	}
	if err := ValidateCanaries(b.Canaries); err != nil {
		return nil, err
	}
	if err := ValidateReferences(b.References); err != nil {
		return nil, err
	}
	if err := validateSites(b.Sites, maxSites); err != nil {
		return nil, err
	}
	if err := ValidateApps(b.Apps); err != nil {
		return nil, err
	}
	if err := ValidateUpdates(b.Updates); err != nil {
		return nil, err
	}
	if err := ValidateDoT(b.DoT); err != nil {
		return nil, err
	}
	if err := ValidateDoH(b.DoH); err != nil {
		return nil, err
	}
	if err := ValidateTestSources(b.TestSources); err != nil {
		return nil, err
	}
	ids := map[string]bool{}
	unsupported := []string{}
	usable := 0
	for _, r := range b.Routes {
		if ids[r.ID] {
			return nil, errors.New("duplicate route ID")
		}
		ids[r.ID] = true
		supported, err := ValidateRoute(r)
		if err != nil {
			return nil, fmt.Errorf("route %s: %w", r.ID, err)
		}
		if supported {
			usable++
		} else {
			unsupported = append(unsupported, r.ID)
		}
	}
	if usable == 0 && !b.Closed {
		return unsupported, errors.New("no supported routes: update Passage")
	}
	return unsupported, nil
}
func Encode(b Bundle, key ed25519.PrivateKey) ([]byte, error) {
	if len(key) != 0 && len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid signing key")
	}
	if len(key) == 0 {
		return EncodeWithSigner(b, nil)
	}
	return EncodeWithSigner(b, key)
}

// EncodeWithSigner keeps private-key storage outside the wire codec.
func EncodeWithSigner(b Bundle, signer crypto.Signer) ([]byte, error) {
	return encodeWithSigner(b, signer, MaxSiteGroups)
}
func encodeWithSigner(b Bundle, signer crypto.Signer, maxSites int) ([]byte, error) {
	b.Signer = nil
	if signer != nil {
		public, ok := signer.Public().(ed25519.PublicKey)
		if !ok || len(public) != ed25519.PublicKeySize {
			return nil, errors.New("signer must use Ed25519")
		}
		b.Signer = append([]byte(nil), public...)
	}
	if _, err := b.validate(maxSites); err != nil {
		return nil, err
	}
	body, err := enc.Marshal(b)
	if err != nil {
		return nil, err
	}
	if signer == nil {
		return body, nil
	}
	return signBody(body, b.Signer, signer)
}
func signBody(body, public []byte, signer crypto.Signer) ([]byte, error) {
	kid := sha256.Sum256(public)
	protected, _ := enc.Marshal(map[int]any{1: int64(-19), 4: kid[:]})
	toSign, _ := enc.Marshal([]any{"Signature1", protected, []byte("passage-link-v2"), body})
	signature, err := signer.Sign(rand.Reader, toSign, crypto.Hash(0))
	if err != nil {
		return nil, errors.New("signer refused signature")
	}
	if !ed25519.Verify(ed25519.PublicKey(public), toSign, signature) {
		return nil, errors.New("signer returned an invalid signature")
	}
	raw, err := enc.Marshal(cbor.Tag{Number: 18, Content: []any{protected, map[string]any{}, body, signature}})
	if len(raw) > MaxBytes {
		return nil, errors.New("link size limit")
	}
	return raw, err
}
func Decode(raw []byte, trusted []ed25519.PublicKey) (Decoded, error) {
	return decodeBundle(raw, trusted, MaxSiteGroups)
}
func decodeBundle(raw []byte, trusted []ed25519.PublicKey, maxSites int) (Decoded, error) {
	var b Bundle
	result, err := decodeEnvelope(raw, trusted, &b)
	if err != nil {
		return Decoded{}, err
	}
	result.Bundle = b
	result.Unsupported, err = b.validate(maxSites)
	if err != nil {
		return Decoded{}, err
	}
	return result, nil
}
func decodeEnvelope(raw []byte, trusted []ed25519.PublicKey, target any) (result Decoded, err error) {
	defer func() {
		if err != nil {
			result = Decoded{}
		}
	}()
	if len(raw) == 0 || len(raw) > MaxBytes {
		return result, errors.New("link size limit")
	}
	var body []byte
	var signer []byte
	if raw[0] == 0xd2 {
		var tag cbor.RawTag
		if err := dec.Unmarshal(raw, &tag); err != nil || tag.Number != 18 {
			return result, errors.New("invalid signature envelope")
		}
		var parts []cbor.RawMessage
		if err := canonical(tag.Content, &parts); err != nil || len(parts) != 4 {
			return result, errors.New("invalid signature envelope")
		}
		var protected, signature []byte
		var unprotected map[string]any
		if dec.Unmarshal(parts[0], &protected) != nil || dec.Unmarshal(parts[1], &unprotected) != nil || len(unprotected) != 0 || dec.Unmarshal(parts[2], &body) != nil || dec.Unmarshal(parts[3], &signature) != nil {
			return result, errors.New("invalid signature fields")
		}
		var headers map[int]any
		if err := canonical(protected, &headers); err != nil || len(headers) != 2 {
			return result, errors.New("invalid signature headers")
		}
		if headers[1] != int64(-19) {
			return result, errors.New("unsupported signature algorithm")
		}
		if err := canonical(body, target); err != nil {
			return result, err
		}
		var fields struct {
			Signer []byte `cbor:"signer"`
		}
		if err := dec.Unmarshal(body, &fields); err != nil {
			return result, err
		}
		signer = fields.Signer
		kid := sha256.Sum256(signer)
		given, ok := headers[4].([]byte)
		if !ok || !bytes.Equal(kid[:], given) || len(signer) != 32 || len(signature) != 64 {
			return result, errors.New("invalid signer")
		}
		toSign, _ := enc.Marshal([]any{"Signature1", protected, []byte("passage-link-v2"), body})
		if !ed25519.Verify(ed25519.PublicKey(signer), toSign, signature) {
			return result, errors.New("invalid signature")
		}
		result.Signature = "unknown_signer"
		result.Fingerprint = Fingerprint(signer)
		for _, pub := range trusted {
			if bytes.Equal(pub, signer) {
				result.Signature = "trusted_author"
				break
			}
		}
	} else {
		if err := canonical(raw, target); err != nil {
			return result, err
		}
		var fields struct {
			Signer []byte `cbor:"signer"`
		}
		if err := dec.Unmarshal(raw, &fields); err != nil {
			return result, err
		}
		if len(fields.Signer) != 0 {
			return result, errors.New("unsigned collection contains a signer")
		}
		result.Signature = "unsigned"
	}
	return result, nil
}
func URI(raw []byte, webBase string) (string, error) { return uri(raw, webBase, 16384) }
func uri(raw []byte, webBase string, limit int) (string, error) {
	prefix := "passage://add"
	if webBase != "" {
		u, err := url.Parse(webBase)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" {
			return "", errors.New("invalid HTTPS wrapper")
		}
		prefix = u.String()
	}
	s := prefix + "#v2." + base64.RawURLEncoding.EncodeToString(raw)
	if len(s) > limit {
		return "", fmt.Errorf("text link exceeds %d KiB; export a file", limit/1024)
	}
	return s, nil
}
func ParseURI(s string, trusted []ed25519.PublicKey) (Decoded, error) {
	if len(s) > 16384 {
		return Decoded{}, errors.New("text link size limit")
	}
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil {
		return Decoded{}, errors.New("invalid link")
	}
	if u.User != nil || u.RawQuery != "" || u.Scheme != "https" && !(u.Scheme == "passage" && u.Host == "add" && u.Path == "") || u.Scheme == "https" && u.Hostname() == "" {
		return Decoded{}, errors.New("invalid link envelope")
	}
	f := u.Fragment
	if !strings.HasPrefix(f, "v2.") {
		return Decoded{}, errors.New("not a v2 link")
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimPrefix(f, "v2."))
	if err != nil {
		return Decoded{}, errors.New("invalid link encoding")
	}
	return Decode(raw, trusted)
}
func ImportV1(s, id string) (Route, error) {
	r := Route{ID: id, Type: "soar", Wire: "soar-v1", Priority: 100}
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil {
		return r, errors.New("invalid v1 link")
	}
	var raw string
	switch {
	case (u.Scheme == "passage" || u.Scheme == "velta") && u.Host == "tunnel":
		raw = u.RawQuery
	case u.Scheme == "https" && strings.TrimSuffix(u.Path, "/") == "/link" && u.User == nil:
		raw = u.EscapedFragment()
	default:
		return r, errors.New("unsupported v1 envelope")
	}
	q, err := url.ParseQuery(raw)
	if err != nil {
		return r, errors.New("invalid v1 fields")
	}
	for _, v := range q {
		if len(v) != 1 {
			return r, errors.New("duplicate v1 field")
		}
	}
	if q.Get("v") != "" && q.Get("v") != "1" {
		return r, errors.New("unsupported link version")
	}
	text := strings.ReplaceAll(q.Get("key"), " ", "+")
	var key []byte
	for _, e := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if key, err = e.DecodeString(text); err == nil {
			break
		}
	}
	if err != nil || len(key) != 32 {
		return r, errors.New("invalid server key")
	}
	p := SoarParams{Zone: strings.TrimSuffix(strings.ToLower(q.Get("zone")), "."), Key: key}
	if q.Get("r") != "" {
		p.Resolvers = strings.Split(q.Get("r"), ",")
		for i, s := range p.Resolvers {
			if net.ParseIP(s) != nil {
				p.Resolvers[i] = net.JoinHostPort(s, "53")
			}
		}
	}
	if q.Get("c") != "" {
		p.Canaries = strings.Split(q.Get("c"), ",")
		for i, s := range p.Canaries {
			if !strings.Contains(s, ":") {
				p.Canaries[i] = net.JoinHostPort(s, "443")
			}
		}
	}
	if q.Get("ipv6") != "" && q.Get("ipv6") != "0" && q.Get("ipv6") != "1" {
		return r, errors.New("invalid IPv6 flag")
	}
	r.IPv6 = q.Get("ipv6") == "1"
	b, _ := json.Marshal(p)
	json.Unmarshal(b, &r.Params)
	_, err = ValidateRoute(r)
	return r, err
}
func Sorted(routes []Route) []Route {
	out := append([]Route(nil), routes...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority < out[j].Priority
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// Apply validates before changing anything. Collision replacement is explicit.
func Apply(existing []Route, incoming Bundle, replaceIDs bool) ([]Route, error) {
	if _, err := incoming.Validate(); err != nil {
		return nil, err
	}
	out := []Route{}
	if incoming.Mode == "merge" {
		out = append(out, existing...)
	}
	for _, r := range incoming.Routes {
		supported, _ := ValidateRoute(r)
		if !supported {
			continue
		}
		found := -1
		for i, x := range out {
			if x.ID == r.ID {
				found = i
				break
			}
		}
		if found >= 0 {
			a, _ := enc.Marshal(out[found])
			b, _ := enc.Marshal(r)
			if bytes.Equal(a, b) {
				continue
			}
			if !replaceIDs {
				return nil, errors.New("route ID collision requires confirmation")
			}
			out[found] = r
		} else {
			out = append(out, r)
		}
	}
	if len(out) > 32 {
		return nil, errors.New("installed route limit")
	}
	return Sorted(out), nil
}
func RouteHash(r Route) string {
	raw, _ := enc.Marshal(r)
	sum := sha256.Sum256(raw)
	return fmt.Sprintf("%x", sum[:])
}

// ValidateUpdates checks app release addresses.
func ValidateUpdates(updates []string) error {
	if len(updates) > MaxUpdates {
		return errors.New("too many update addresses")
	}
	for _, s := range updates {
		if u, err := url.Parse(s); err != nil || len(s) > 256 || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return errors.New("invalid update address")
		}
	}
	return nil
}

// ValidateCanaries checks up to eight host:port probe targets.
func ValidateCanaries(canaries []string) error {
	return validateCanaries(canaries, true)
}

// ValidateReferences checks up to eight host:port targets, like canaries.
func ValidateReferences(references []string) error {
	if len(references) > 8 {
		return errors.New("too many references")
	}
	return ValidateCanaries(references)
}

func validateCanaries(canaries []string, checkHost bool) error {
	if len(canaries) > 8 {
		return errors.New("too many canaries")
	}
	for _, v := range canaries {
		if err := validateHostPort(v, false); err != nil {
			return err
		}
		if host, _, _ := net.SplitHostPort(v); checkHost && net.ParseIP(host) == nil && !validSubDNS(host) {
			return errors.New("invalid canary host")
		}
	}
	return nil
}
