package link

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"testing"
)

// exitVector is testdata/exitpub-v1.json: a signed link and one subscription
// in both file formats whose routes carry exit fields, valid and invalid,
// with the route ids a decoder must support.
type exitVector struct {
	PublicKey   string   `json:"public_key_hex"`
	ID          string   `json:"id_hex"`
	ReadKey     string   `json:"read_key_hex"`
	ExitPub     string   `json:"exit_pub_hex"`
	Link        string   `json:"link_hex"`
	Bin         string   `json:"bin_hex"`
	ZBin        string   `json:"zbin_hex"`
	LinkOK      []string `json:"link_supported"`
	LinkSkipped []string `json:"link_unsupported"`
	SubOK       []string `json:"sub_supported"`
	SubSkipped  []string `json:"sub_unsupported"`
}

const exitVectorPath = "testdata/exitpub-v1.json"

func readExitVector(t *testing.T) (v exitVector) {
	t.Helper()
	raw, err := os.ReadFile(exitVectorPath)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// UPDATE_EXIT_VECTOR=1 writes the file again.
func writeExitVector(t *testing.T) {
	t.Helper()
	b, id, read, key := subFixture()
	named := func(id, wire string, mutate func(*Route)) Route {
		r := withExit(exitRoute(wire))
		r.ID = id
		if mutate != nil {
			mutate(&r)
		}
		return r
	}
	plain := fixture("dns")
	subOK := []Route{
		plain,
		named("wss2", "wss-v2", nil), named("http1", "http-v1", nil), named("relay2", "turn-v2", nil),
		named("wss3", "wss-v3", nil), named("http2", "http-v2", nil), named("relay3", "turn-v3", nil),
	}
	subSkipped := []Route{
		named("short", "wss-v2", func(r *Route) { r.ExitPub = r.ExitPub[:31] }),
		named("long", "wss-v2", func(r *Route) { r.ExitPub = append(r.ExitPub, 0) }),
		named("empty", "wss-v2", func(r *Route) { r.ExitPub = ExitKey{} }),
		named("nosuite", "wss-v2", func(r *Route) { r.ExitSuite = 0 }),
		named("suite2", "wss-v2", func(r *Route) { r.ExitSuite = 2 }),
		named("suiteonly", "wss-v2", func(r *Route) { r.ExitPub = nil }),
		named("nokey", "wss-v3", func(r *Route) { r.ExitPub, r.ExitSuite = nil, 0 }),
		named("relay1", "turn-v1", nil),
		named("dnskey", "soar-v1", nil),
	}
	ids := func(routes []Route) (out []string) {
		for _, r := range routes {
			out = append(out, r.ID)
		}
		return out
	}
	// A route link holds six routes.
	linkOK := []Route{plain, subOK[1], subOK[4]}
	linkSkipped := []Route{subSkipped[0], subSkipped[6], subSkipped[7]}
	raw, err := EncodeWithSigner(bundle(slices.Concat(linkOK, linkSkipped)...), key)
	if err != nil {
		t.Fatal(err)
	}
	b.Routes = slices.Concat(subOK, subSkipped)
	blob, err := SealSubFile(b, id, read, key)
	if err != nil {
		t.Fatal(err)
	}
	zblob, err := SealSubFileZ(b, id, read, key)
	if err != nil {
		t.Fatal(err)
	}
	v := exitVector{
		PublicKey: hex.EncodeToString(key.Public().(ed25519.PublicKey)), ID: hex.EncodeToString(id), ReadKey: hex.EncodeToString(read),
		ExitPub: hex.EncodeToString(testExitKey()), Link: hex.EncodeToString(raw), Bin: hex.EncodeToString(blob), ZBin: hex.EncodeToString(zblob),
		LinkOK: ids(linkOK), LinkSkipped: ids(linkSkipped), SubOK: ids(subOK), SubSkipped: ids(subSkipped),
	}
	out, _ := json.MarshalIndent(v, "", "  ")
	if err := os.WriteFile(exitVectorPath, append(out, '\n'), 0644); err != nil {
		t.Fatal(err)
	}
}

// The stored files are opened, not sealed again: compressed bytes may differ
// between Go versions.
func TestExitKeyVectors(t *testing.T) {
	if os.Getenv("UPDATE_EXIT_VECTOR") == "1" {
		writeExitVector(t)
	}
	v := readExitVector(t)
	id, read, pub := unhex(t, v.ID), unhex(t, v.ReadKey), ed25519.PublicKey(unhex(t, v.PublicKey))
	for name, c := range map[string]struct {
		decode      func() (Decoded, error)
		ok, skipped []string
	}{
		"link":   {func() (Decoded, error) { return Decode(unhex(t, v.Link), []ed25519.PublicKey{pub}) }, v.LinkOK, v.LinkSkipped},
		".bin":   {func() (Decoded, error) { return OpenSubFile(unhex(t, v.Bin), id, read, pub) }, v.SubOK, v.SubSkipped},
		".z.bin": {func() (Decoded, error) { return OpenSubFileZ(unhex(t, v.ZBin), id, read, pub) }, v.SubOK, v.SubSkipped},
	} {
		d, err := c.decode()
		if err != nil || d.Signature != "trusted_author" || !slices.Equal(d.Unsupported, c.skipped) || len(d.Bundle.Routes) != len(c.ok)+len(c.skipped) {
			t.Errorf("%s: %v %+v", name, err, d.Unsupported)
			continue
		}
		installed, err := Apply(nil, d.Bundle, true)
		if err != nil || len(installed) != len(c.ok) {
			t.Errorf("%s: installed %d, %v", name, len(installed), err)
		}
		for _, r := range installed {
			if !slices.Contains(c.ok, r.ID) {
				t.Errorf("%s: installed %s", name, r.ID)
			}
			if r.ID != "dns" && (hex.EncodeToString(r.ExitPub) != v.ExitPub || r.ExitSuite != ExitSuite1) {
				t.Errorf("%s: %s lost its key", name, r.ID)
			}
		}
	}
}
