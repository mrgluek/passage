package link

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

// testSourcesVector is testdata/testsources-v1.json: one subscription in both file
// formats, with test sources and without them.
type testSourcesVector struct {
	PublicKey   string       `json:"public_key_hex"`
	ID          string       `json:"id_hex"`
	ReadKey     string       `json:"read_key_hex"`
	TestSources []TestSource `json:"test_sources"`
	Bin         string       `json:"bin_hex"`
	ZBin        string       `json:"zbin_hex"`
	BinWithout  string       `json:"bin_without_hex"`
	ZBinWithout string       `json:"zbin_without_hex"`
}

const testSourcesVectorPath = "testdata/testsources-v1.json"

func readTestSourcesVector(t *testing.T) (v testSourcesVector, id, read []byte, pub ed25519.PublicKey) {
	t.Helper()
	raw, err := os.ReadFile(testSourcesVectorPath)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v, unhex(t, v.ID), unhex(t, v.ReadKey), unhex(t, v.PublicKey)
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// UPDATE_TEST_SOURCES_VECTOR=1 writes the file again.
func writeTestSourcesVector(t *testing.T) {
	t.Helper()
	b, id, read, key := subFixture()
	v := testSourcesVector{PublicKey: hex.EncodeToString(key.Public().(ed25519.PublicKey)), ID: hex.EncodeToString(id), ReadKey: hex.EncodeToString(read), TestSources: []TestSource{{"cdn", "https://example.org/files/"}, {"direct", "https://files.example.org/"}}}
	seal := func(b Bundle) (string, string) {
		nonce := func() *bytes.Reader { return bytes.NewReader(bytes.Repeat([]byte{4}, 24)) }
		blob, err := sealSubFile(b, id, read, key, nonce())
		if err != nil {
			t.Fatal(err)
		}
		zblob, err := sealSubFileZ(b, id, read, key, nonce())
		if err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(blob), hex.EncodeToString(zblob)
	}
	v.BinWithout, v.ZBinWithout = seal(b)
	b.TestSources = v.TestSources
	v.Bin, v.ZBin = seal(b)
	raw, _ := json.MarshalIndent(v, "", "  ")
	if err := os.WriteFile(testSourcesVectorPath, append(raw, '\n'), 0644); err != nil {
		t.Fatal(err)
	}
}

// The stored files are opened, not sealed again: compressed bytes may differ
// between Go versions.
func TestTestSourcesVectors(t *testing.T) {
	if os.Getenv("UPDATE_TEST_SOURCES_VECTOR") == "1" {
		writeTestSourcesVector(t)
	}
	v, id, read, pub := readTestSourcesVector(t)
	for name, c := range map[string]struct {
		file string
		want []TestSource
		open func([]byte, []byte, []byte, ed25519.PublicKey) (Decoded, error)
	}{
		".bin":       {v.Bin, v.TestSources, OpenSubFile},
		".z.bin":     {v.ZBin, v.TestSources, OpenSubFileZ},
		"old .bin":   {v.BinWithout, nil, OpenSubFile},
		"old .z.bin": {v.ZBinWithout, nil, OpenSubFileZ},
	} {
		d, err := c.open(unhex(t, c.file), id, read, pub)
		if err != nil || d.Signature != "trusted_author" || !reflect.DeepEqual(d.Bundle.TestSources, c.want) || len(d.Bundle.Routes) != 1 {
			t.Errorf("%s: %v %v", name, err, d.Bundle.TestSources)
		}
	}
}
