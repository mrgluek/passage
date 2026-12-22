package link

import (
	"crypto/ed25519"
	"reflect"
	"strings"
	"testing"
)

func oneSource(label, address string) []TestSource {
	return []TestSource{{Label: label, URL: address}}
}

func TestValidateTestSources(t *testing.T) {
	long := "https://example.org/" + strings.Repeat("a", MaxTestURL-len("https://example.org/"))
	four := []TestSource{{"cdn", "https://example.org"}, {"direct", "https://files.example.org:8443/a/b/"}, {"cf", "https://192.0.2.1/t"}, {"Abcdefghij-12345", "https://[2001:db8::1]:443/t"}}
	for _, good := range [][]TestSource{nil, {}, four, oneSource("a", long)} {
		if err := ValidateTestSources(good); err != nil {
			t.Errorf("%v: %v", good, err)
		}
	}
	for _, label := range []string{"", "Abcdefghij-123456", "a b", "a_b", "a.b", "a/b", "метка", "a\n"} {
		if ValidateTestSources(oneSource(label, "https://example.org/")) == nil {
			t.Errorf("label %q accepted", label)
		}
	}
	for _, bad := range []string{"", "http://example.org/files", "https://user@example.org/", "https://u:p@example.org/", "https://example.org/?q=1", "https://example.org/?", "https://example.org/#part", "https://example.org/#", "https://", "https:///files", "example.org/files", "https:opaque", "https://exa mple.org/", "https://example.org:0/", "https://example.org:/", "https://example.org\\x", long + "a"} {
		err := ValidateTestSources(oneSource("a", bad))
		if err == nil {
			t.Errorf("%q accepted", bad)
		} else if strings.Contains(err.Error(), "example.org") {
			t.Errorf("error quotes the address: %v", err)
		}
	}
	for name, list := range map[string][]TestSource{
		"five":   append(four, TestSource{"e", "https://example.org/"}),
		"repeat": {{"cdn", "https://a.example.org/"}, {"cdn", "https://b.example.org/"}},
		"case":   {{"cdn", "https://a.example.org/"}, {"CDN", "https://b.example.org/"}},
	} {
		if ValidateTestSources(list) == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestBundleTestSources(t *testing.T) {
	b, id, read, key := subFixture()
	pub := key.Public().(ed25519.PublicKey)
	b.TestSources = []TestSource{{"cdn", "https://example.org/files/"}, {"direct", "https://files.example.org/"}}
	blob, err := SealSubFile(b, id, read, key)
	if err != nil {
		t.Fatal(err)
	}
	zblob, err := SealSubFileZ(b, id, read, key)
	if err != nil {
		t.Fatal(err)
	}
	for name, open := range map[string]func() (Decoded, error){
		".bin":   func() (Decoded, error) { return OpenSubFile(blob, id, read, pub) },
		".z.bin": func() (Decoded, error) { return OpenSubFileZ(zblob, id, read, pub) },
	} {
		if d, err := open(); err != nil || !reflect.DeepEqual(d.Bundle.TestSources, b.TestSources) {
			t.Fatalf("%s: %v %v", name, err, d.Bundle.TestSources)
		}
	}
	bad := b
	bad.TestSources = oneSource("cdn", "http://example.org/files/")
	if _, err := SealSubFile(bad, id, read, key); err == nil {
		t.Fatal("sealed a plain address")
	}
	closed := Bundle{V: 2, Kind: "routes", Mode: "replace", Sub: id, Revision: 3, Closed: true, Routes: []Route{}, TestSources: b.TestSources}
	if _, err := SealSubFileZ(closed, id, read, key); err == nil {
		t.Fatal("a closed subscription carries sources")
	}
}
