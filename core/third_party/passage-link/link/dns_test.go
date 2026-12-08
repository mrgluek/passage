package link

import (
	"bytes"
	"crypto/ed25519"
	"strings"
	"testing"
)

func dnsKey() ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
}

func dnsBundle() Bundle {
	b := referencesBundle()
	b.DoT = []string{"192.0.2.1:853", "[2001:db8::1]:853"}
	b.DoH = []DoHServer{
		{URL: "https://doh.example.org/t/secret/dns-query", IPs: []string{"192.0.2.2", "2001:db8::2"}},
		{URL: "https://doh.example.net/dns-query"},
	}
	return b
}

func TestBundleDNSRoundTrip(t *testing.T) {
	key := dnsKey()
	pub := key.Public().(ed25519.PublicKey)
	encoded, err := Encode(dnsBundle(), key)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := Decode(encoded, []ed25519.PublicKey{pub})
	if err != nil {
		t.Fatal(err)
	}
	b := decoded.Bundle
	if decoded.Signature != "trusted_author" || len(b.DoT) != 2 || b.DoT[1] != "[2001:db8::1]:853" || len(b.DoH) != 2 || b.DoH[0].IPs[1] != "2001:db8::2" || b.DoH[1].IPs != nil {
		t.Fatalf("dns lost: %+v", decoded)
	}
	again, err := Encode(b, key)
	if err != nil || !bytes.Equal(encoded, again) {
		t.Fatal("round trip changed", err)
	}
}

func TestBundleWithoutDNSUnchanged(t *testing.T) {
	// Empty and absent lists encode to the same bytes as before the keys existed.
	key := dnsKey()
	plain, err := Encode(referencesBundle(), key)
	if err != nil {
		t.Fatal(err)
	}
	empty := referencesBundle()
	empty.DoT, empty.DoH = []string{}, []DoHServer{}
	got, err := Encode(empty, key)
	if err != nil || !bytes.Equal(plain, got) {
		t.Fatal("empty lists changed the encoding", err)
	}
	if d, err := Decode(plain, nil); err != nil || len(d.Bundle.DoT) != 0 || len(d.Bundle.DoH) != 0 {
		t.Fatalf("old bundle: %+v %v", d.Bundle, err)
	}
}

func TestBundleDNSInvalid(t *testing.T) {
	long := "https://doh.example.org/" + strings.Repeat("a", 520)
	five := []string{"192.0.2.1:853", "192.0.2.2:853", "192.0.2.3:853", "192.0.2.4:853", "192.0.2.5:853"}
	server := DoHServer{URL: "https://doh.example.org/dns-query"}
	for name, change := range map[string]func(*Bundle){
		"dot_count":    func(b *Bundle) { b.DoT = five },
		"dot_no_port":  func(b *Bundle) { b.DoT = []string{"192.0.2.1"} },
		"dot_name":     func(b *Bundle) { b.DoT = []string{"dns.example.org:853"} },
		"dot_port":     func(b *Bundle) { b.DoT = []string{"192.0.2.1:0"} },
		"doh_count":    func(b *Bundle) { b.DoH = []DoHServer{server, server, server, server, server} },
		"doh_http":     func(b *Bundle) { b.DoH = []DoHServer{{URL: "http://doh.example.org/dns-query"}} },
		"doh_userinfo": func(b *Bundle) { b.DoH = []DoHServer{{URL: "https://u:p@doh.example.org/dns-query"}} },
		"doh_fragment": func(b *Bundle) { b.DoH = []DoHServer{{URL: "https://doh.example.org/dns-query#x"}} },
		"doh_long":     func(b *Bundle) { b.DoH = []DoHServer{{URL: long}} },
		"doh_ip":       func(b *Bundle) { b.DoH = []DoHServer{{URL: server.URL, IPs: []string{"not-an-ip"}}} },
		"doh_ips":      func(b *Bundle) { b.DoH = []DoHServer{{URL: server.URL, IPs: repeat08("192.0.2.1", 5)}} },
		"closed":       func(b *Bundle) { b.Closed = true; b.Routes = nil; b.DoT = []string{"192.0.2.1:853"} },
	} {
		b := referencesBundle()
		change(&b)
		if _, err := Encode(b, nil); err == nil {
			t.Errorf("%s: invalid dns accepted", name)
		}
	}
	b := referencesBundle()
	b.DoT = five[:4]
	b.DoH = []DoHServer{server, server, server, server}
	if _, err := Encode(b, nil); err != nil {
		t.Fatalf("limit rejected: %v", err)
	}
}
