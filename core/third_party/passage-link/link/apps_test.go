package link

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

func appsBundle() Bundle { return referencesBundle() }

func TestBundleAppsRoundTrip(t *testing.T) {
	b := appsBundle()
	b.Apps = []AppGroup{
		{Label: "chat", Via: "tunnel-only", Targets: []string{"192.0.2.0/24:443,5222", "[2001:db8::/32]:443", "example.org:443"}},
		{Label: "calls", Via: "tunnel", Targets: []string{"198.51.100.7:3478"}},
	}
	encoded, err := Encode(b, nil)
	if err != nil {
		t.Fatal(err)
	}
	d, err := Decode(encoded, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Bundle.Apps) != 2 || d.Bundle.Apps[0].Targets[1] != "[2001:db8::/32]:443" || d.Bundle.Apps[1].Via != AppViaTunnel {
		t.Fatalf("apps lost: %v", d.Bundle.Apps)
	}
	again, err := Encode(d.Bundle, nil)
	if err != nil || !bytes.Equal(encoded, again) {
		t.Fatal("round trip changed", err)
	}
	old, err := Encode(appsBundle(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if d, err := Decode(old, nil); err != nil || len(d.Bundle.Apps) != 0 {
		t.Fatalf("bundle without apps: %v %v", d.Bundle.Apps, err)
	}
}

// An app that does not know the key must still accept the bundle.
func TestAppsKeyIgnoredByOldDecoder(t *testing.T) {
	b := appsBundle()
	b.Apps = []AppGroup{{Label: "chat", Via: "tunnel", Targets: []string{"192.0.2.0/24:443"}}}
	raw, err := cbor.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	var o struct {
		V    uint64 `cbor:"v"`
		Kind string `cbor:"kind"`
	}
	if err := cbor.Unmarshal(raw, &o); err != nil || o.Kind != "routes" {
		t.Fatal(err)
	}
}

func TestAppTargets(t *testing.T) {
	good := map[string]int{
		"192.0.2.0/24:443":          1,
		"192.0.2.0/24:443,5222":     2,
		"192.0.2.9:443":             1,
		"[2001:db8::/32]:443":       1,
		"[2001:db8::1]:443,80":      2,
		"example.org:443":           1,
		"a.example.net:443,80,8080": 3,
	}
	for e, ports := range good {
		got, err := ParseAppTarget(e)
		if err != nil || len(got.Ports) != ports {
			t.Errorf("%q: %v %v", e, got, err)
		}
	}
	got, _ := ParseAppTarget("192.0.2.9:443")
	if got.Prefix.String() != "192.0.2.9/32" || got.Host != "" {
		t.Errorf("bare address: %v", got)
	}
	for _, e := range []string{
		"", "192.0.2.0/24", "192.0.2.0/24:", "192.0.2.0/24:0", "192.0.2.0/24:65536", "192.0.2.0/24:443,443",
		"192.0.2.0/24:01", "192.0.2.0/24:80,81,82,83,84,85,86,87,88", "192.0.2.5/24:443", "192.0.2.0/33:443",
		"0.0.0.0/0:443", "192.0.0.0/7:443", "127.0.0.0/8:443", "10.0.0.0/8:443", "169.254.0.0/16:443", "224.0.0.0/8:443",
		"2001:db8::/32:443", "[2001::/15]:443", "[::1]:443", "[fe80::/16]:443", "[fc00::/16]:443", "[::ffff:192.0.2.1]:443",
		"192.0.0.0/8:443", "172.0.0.0/8:443", "100.0.0.0/8:443", "192.0.0.0/24:443", "240.0.0.0/8:443", "8.0.0.0/5:443",
		"[fe00::/9]:443", "[::/16]:443", "[fc00::/15]:443", "[ff00::/8]:443", "[::ffff:0:0/96]:443",
		"[2001:db8::1%eth0]:443", "Example.org:443", "*.example.org:443", "org:443", "co.uk:443", "example.org",
		"https://example.org:443", "example.org:443:80", "[example.org]:443",
	} {
		if _, err := ParseAppTarget(e); err == nil {
			t.Errorf("%q accepted", e)
		}
	}
}

func TestAppsLimits(t *testing.T) {
	targets := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("h%d.example.org:443", i)
		}
		return out
	}
	b := appsBundle()
	b.Apps = []AppGroup{{Label: "chat", Via: "tunnel", Targets: targets(MaxAppTargets)}}
	if _, err := Encode(b, nil); err != nil {
		t.Fatalf("max targets: %v", err)
	}
	b.Apps = []AppGroup{{Label: "chat", Via: "tunnel", Targets: targets(MaxAppTargets + 1)}}
	if _, err := Encode(b, nil); err == nil {
		t.Fatal("too many targets accepted")
	}
	b.Apps = nil
	for i := 0; i < MaxAppGroups; i++ {
		b.Apps = append(b.Apps, AppGroup{Label: fmt.Sprintf("app-%d", i), Via: "tunnel", Targets: []string{"192.0.2.0/24:443"}})
	}
	if _, err := Encode(b, nil); err != nil {
		t.Fatalf("max groups: %v", err)
	}
	b.Apps = append(b.Apps, AppGroup{Label: "extra", Via: "tunnel", Targets: []string{"192.0.2.0/24:443"}})
	if _, err := Encode(b, nil); err == nil {
		t.Fatal("too many groups accepted")
	}
	b.Apps = []AppGroup{{Label: "chat", Via: "tunnel"}}
	if _, err := Encode(b, nil); err == nil {
		t.Fatal("empty group accepted")
	}
}

func TestAppLabels(t *testing.T) {
	for _, l := range []string{"", "Chat", "-chat", "chat-", "a b", "telegram", "other", "relay", "app:x", strings.Repeat("a", 25)} {
		if ValidateAppLabel(l) == nil {
			t.Errorf("%q accepted", l)
		}
	}
	for _, l := range []string{"chat", "a", "chat-2", strings.Repeat("a", 24)} {
		if err := ValidateAppLabel(l); err != nil {
			t.Errorf("%q: %v", l, err)
		}
	}
}

func TestAppsUnknownKindIgnoredWhole(t *testing.T) {
	b := appsBundle()
	b.Apps = []AppGroup{{Label: "Not Valid", Via: "future", Targets: []string{"junk"}}, {Label: "chat", Via: "tunnel", Targets: []string{"192.0.2.0/24:443"}}}
	if _, err := Encode(b, nil); err != nil {
		t.Fatalf("future group rejected: %v", err)
	}
	if ValidateAppsStrict(b.Apps) == nil {
		t.Fatal("publisher accepted an unknown kind")
	}
	b.Apps = []AppGroup{{Label: "chat", Via: "tunnel", Targets: []string{"junk"}}}
	if _, err := Encode(b, nil); err == nil {
		t.Fatal("bad target in a known group accepted")
	}
	dup := []AppGroup{{Label: "chat", Via: "tunnel", Targets: []string{"192.0.2.0/24:443"}}, {Label: "chat", Via: "tunnel-only", Targets: []string{"198.51.100.0/24:443"}}}
	if ValidateAppsStrict(dup) == nil {
		t.Fatal("publisher accepted a duplicate label")
	}
}

func TestClosedSubscriptionRefusesApps(t *testing.T) {
	b := appsBundle()
	b.Closed = true
	b.Routes = nil
	b.Apps = []AppGroup{{Label: "chat", Via: "tunnel", Targets: []string{"192.0.2.0/24:443"}}}
	if _, err := Encode(b, nil); err == nil {
		t.Fatal("closed bundle with apps accepted")
	}
}
