package link

import (
	"bytes"
	"compress/flate"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

func zSites(groups, hosts int) []SiteGroup {
	var out []SiteGroup
	for g := range groups {
		sg := SiteGroup{Via: SiteViaSmart}
		if g%3 == 1 {
			sg.Via = SiteViaTunnel
		}
		for h := range hosts {
			sg.Hosts = append(sg.Hosts, fmt.Sprintf("host%d-%d.example.org", g, h))
		}
		out = append(out, sg)
	}
	return out
}

func TestSubZRoundTrip(t *testing.T) {
	b, id, read, key := subFixture()
	pub := key.Public().(ed25519.PublicKey)
	b.Sites = zSites(40, 10)
	blob, err := SealSubFileZ(b, id, read, key)
	if err != nil {
		t.Fatal(err)
	}
	if string(blob[:5]) != "PSUB2" || len(blob) > MaxSubFileBytesZ+SubFileOverhead {
		t.Fatalf("file: %q %d", blob[:5], len(blob))
	}
	d, err := OpenSubFileZ(blob, id, read, pub)
	if err != nil || d.Signature != "trusted_author" || len(d.Bundle.Sites) != 40 || d.Bundle.Revision != 1 {
		t.Fatalf("%v %+v", err, d)
	}
	// The first format cannot carry 40 groups and cannot read this file.
	if _, err = SealSubFile(b, id, read, key); err == nil {
		t.Fatal("PSUB1 sealed 40 site groups")
	}
	if _, err = OpenSubFile(blob, id, read, pub); err == nil {
		t.Fatal("PSUB1 opener accepted a PSUB2 file")
	}
	if _, err = SealSubFileZ(Bundle{V: 2, Kind: "routes", Mode: "replace", Sub: id, Revision: 1, Routes: b.Routes, Sites: zSites(MaxSiteGroupsZ+1, 1)}, id, read, key); err == nil {
		t.Fatal("more site groups than the limit")
	}
	small, _, _, _ := subFixture()
	one, err := SealSubFileZ(small, id, read, key)
	if err != nil || len(one) != 1024+SubFileOverhead {
		t.Fatalf("small file %d %v", len(one), err)
	}
}

func TestSubZClosed(t *testing.T) {
	_, id, read, key := subFixture()
	blob, err := SealClosedSubFileZ(id, read, 7, key)
	if err != nil {
		t.Fatal(err)
	}
	d, err := OpenSubFileZ(blob, id, read, key.Public().(ed25519.PublicKey))
	if err != nil || !d.Bundle.Closed || d.Bundle.Revision != 7 {
		t.Fatalf("%v %+v", err, d)
	}
}

func TestSubZBucketsAndNoLeak(t *testing.T) {
	b, id, read, key := subFixture()
	pub := key.Public().(ed25519.PublicKey)
	seen := map[int]bool{}
	for _, groups := range []int{0, 1, 8, 16, 32, 64} {
		b.Sites = zSites(groups, 30)
		blob, err := SealSubFileZ(b, id, read, key)
		if err != nil {
			t.Fatalf("%d groups: %v", groups, err)
		}
		seen[len(blob)-SubFileOverhead] = true
		if _, err = OpenSubFileZ(blob, id, read, pub); err != nil {
			t.Fatal(err)
		}
	}
	for n := range seen {
		if n != 1024 && n != 2048 && n != 4096 && n != 8192 {
			t.Fatalf("bucket %d", n)
		}
	}
	if len(seen) < 2 {
		t.Fatal("sizes did not move between buckets")
	}
}

func TestSubZRejectsMismatches(t *testing.T) {
	b, id, read, key := subFixture()
	pub := key.Public().(ed25519.PublicKey)
	blob, _ := SealSubFileZ(b, id, read, key)
	other := bytes.Repeat([]byte{9}, 16)
	wrongKey := bytes.Repeat([]byte{9}, 32)
	wrongPub := ed25519.NewKeyFromSeed(wrongKey).Public().(ed25519.PublicKey)
	legacy, _ := SealSubFile(b, id, read, key)
	relabeled := append([]byte("PSUB2"), legacy[5:]...)
	for name, run := range map[string]func() error{
		"key":     func() error { _, e := OpenSubFileZ(blob, id, wrongKey, pub); return e },
		"id":      func() error { _, e := OpenSubFileZ(blob, other, read, pub); return e },
		"signer":  func() error { _, e := OpenSubFileZ(blob, id, read, wrongPub); return e },
		"legacy":  func() error { _, e := OpenSubFileZ(legacy, id, read, pub); return e },
		"relabel": func() error { _, e := OpenSubFileZ(relabeled, id, read, pub); return e },
		"nil":     func() error { _, e := OpenSubFileZ(nil, id, read, pub); return e },
		"oversize": func() error {
			_, e := OpenSubFileZ(make([]byte, MaxSubFileBytesZ+SubFileOverhead+1), id, read, pub)
			return e
		},
		"signer0": func() error { _, e := OpenSubFileZ(blob, id, read, nil); return e },
	} {
		t.Run(name, func(t *testing.T) {
			if run() == nil {
				t.Fatal("accepted")
			}
		})
	}
	// Another author's file, sealed with the right read key: wrong signature.
	b2 := b
	forged, err := SealSubFileZ(b2, id, read, ed25519.NewKeyFromSeed(wrongKey))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = OpenSubFileZ(forged, id, read, pub); err == nil {
		t.Fatal("accepted a file signed by another key")
	}
}

// Every truncation, every one-byte extension and every single flipped byte of
// a valid file is rejected.
func TestSubZTamperEveryByte(t *testing.T) {
	b, id, read, key := subFixture()
	pub := key.Public().(ed25519.PublicKey)
	blob, err := SealSubFileZ(b, id, read, key)
	if err != nil {
		t.Fatal(err)
	}
	for n := range len(blob) {
		if _, err := OpenSubFileZ(blob[:n], id, read, pub); err == nil {
			t.Fatalf("truncated to %d accepted", n)
		}
	}
	if _, err := OpenSubFileZ(append(append([]byte(nil), blob...), 0), id, read, pub); err == nil {
		t.Fatal("trailing byte accepted")
	}
	for i := range blob {
		c := append([]byte(nil), blob...)
		c[i] ^= 1 << (i % 8)
		if _, err := OpenSubFileZ(c, id, read, pub); err == nil {
			t.Fatalf("flip at %d accepted", i)
		}
	}
}

func zSealPayload(t *testing.T, packed []byte, id, read []byte) []byte {
	t.Helper()
	blob, err := sealPlainZ(packed, id, read, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return blob
}

// zSealPlain encrypts arbitrary plaintext: what a holder of the read key could produce.
func zSealPlain(t *testing.T, plain, id, read []byte) []byte {
	t.Helper()
	aead, _ := chacha20poly1305.NewX(read)
	header := make([]byte, 29)
	copy(header, "PSUB2")
	rand.Read(header[5:])
	return aead.Seal(header, header[5:], plain, append([]byte("PSUB2"), id...))
}

func zDeflate(t *testing.T, raw []byte) []byte {
	t.Helper()
	p, err := deflateBytes(raw)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// Content that only a holder of the read key can produce must still be bounded.
func TestSubZHostileContent(t *testing.T) {
	b, id, read, key := subFixture()
	pub := key.Public().(ed25519.PublicKey)
	valid, err := EncodeWithSigner(b, key)
	if err != nil {
		t.Fatal(err)
	}
	good := zDeflate(t, valid)
	if _, err := OpenSubFileZ(zSealPayload(t, good, id, read), id, read, pub); err != nil {
		t.Fatalf("control: %v", err)
	}
	padded := func(n int, packed []byte, tail ...byte) []byte {
		p := make([]byte, n)
		binary.BigEndian.PutUint32(p, uint32(len(packed)))
		copy(p[4:], packed)
		copy(p[4+len(packed):], tail)
		return p
	}
	bomb := func(n int) []byte { return zDeflate(t, make([]byte, n)) }
	stored := func(data []byte) []byte { // a stored block
		var out bytes.Buffer
		out.WriteByte(1)
		binary.Write(&out, binary.LittleEndian, uint16(len(data)))
		binary.Write(&out, binary.LittleEndian, ^uint16(len(data)))
		out.Write(data)
		return out.Bytes()
	}
	var twoStreams bytes.Buffer
	twoStreams.Write(good)
	twoStreams.Write(good)
	tests := map[string][]byte{
		"zero bomb 1 MB":           zSealPayload(t, bomb(1<<20), id, read),
		"zero bomb 70 KB":          zSealPayload(t, bomb(70000), id, read),
		"zero bomb under MaxBytes": zSealPayload(t, bomb(9000), id, read),
		"ratio over the cap":       zSealPayload(t, zDeflate(t, bytes.Repeat([]byte("abcdefgh"), 2000)), id, read),
		"trailing byte":            zSealPayload(t, append(append([]byte(nil), good...), 0), id, read),
		"two streams":              zSealPayload(t, twoStreams.Bytes(), id, read),
		"truncated stream":         zSealPayload(t, good[:len(good)-3], id, read),
		"empty stream":             zSealPayload(t, zDeflate(t, nil), id, read),
		"garbage stream":           zSealPayload(t, bytes.Repeat([]byte{0xff}, 200), id, read),
		"stored garbage":           zSealPayload(t, stored([]byte("not a signed bundle")), id, read),
		"padding not zero":         zSealPlain(t, padded(1024, good, 1), id, read),
		"length zero":              zSealPlain(t, make([]byte, 1024), id, read),
		"length too large":         zSealPlain(t, padded(1024, bytes.Repeat([]byte{1}, 2000)[:1020]), id, read),
		"length over bucket":       zSealPlain(t, func() []byte { p := padded(1024, good); binary.BigEndian.PutUint32(p, 1021); return p }(), id, read),
		"length huge":              zSealPlain(t, func() []byte { p := padded(1024, good); binary.BigEndian.PutUint32(p, 0xffffffff); return p }(), id, read),
		"odd bucket":               zSealPlain(t, padded(3000, good), id, read),
		"bucket 16 KB":             zSealPlain(t, padded(16384, good), id, read),
		"unsigned bundle":          zSealPayload(t, zDeflate(t, func() []byte { r, _ := EncodeWithSigner(b, nil); return r }()), id, read),
	}
	for name, blob := range tests {
		t.Run(name, func(t *testing.T) {
			if d, err := OpenSubFileZ(blob, id, read, pub); err == nil {
				t.Fatalf("accepted: %+v", d)
			}
		})
	}
}

func TestInflateBoundedLimits(t *testing.T) {
	p := zDeflate(t, make([]byte, 5000))
	if _, err := inflateBounded(p); err == nil {
		t.Fatal("ratio cap")
	}
	big := zDeflate(t, bytes.Repeat([]byte{7}, MaxBytes+1))
	if _, err := inflateBounded(big); err == nil {
		t.Fatal("hard cap")
	}
	// Incompressible data at the hard cap is within the ratio and accepted by this layer.
	random := make([]byte, 2000)
	rand.Read(random)
	if out, err := inflateBounded(zDeflate(t, random)); err != nil || !bytes.Equal(out, random) {
		t.Fatalf("random data: %v", err)
	}
	// A reader that must not be read past the limit.
	if _, err := inflateBounded(nil); err == nil {
		t.Fatal("empty input")
	}
}

func TestSealZRefusesOverflow(t *testing.T) {
	b, id, read, key := subFixture()
	// Random host names do not compress: more than 8 KB must be refused, not cut.
	var groups []SiteGroup
	for g := range 30 {
		sg := SiteGroup{Via: SiteViaSmart}
		for h := range 60 {
			var raw [12]byte
			rand.Read(raw[:])
			sg.Hosts = append(sg.Hosts, fmt.Sprintf("%x%d-%d.example.org", raw, g, h))
		}
		groups = append(groups, sg)
	}
	b.Sites = groups
	if _, err := SealSubFileZ(b, id, read, key); err == nil {
		t.Fatal("sealed a bundle that does not fit the largest bucket")
	}
}

func FuzzOpenSubFileZ(f *testing.F) {
	b, id, read, key := subFixture()
	pub := key.Public().(ed25519.PublicKey)
	blob, _ := SealSubFileZ(b, id, read, key)
	raw, _ := EncodeWithSigner(b, key)
	big := b
	big.Sites = zSites(MaxSiteGroupsZ, 3)
	bigRaw, _ := encodeWithSigner(big, key, MaxSiteGroupsZ)
	f.Add(blob, []byte(nil))
	f.Add(blob[:100], []byte{1})
	f.Add([]byte("PSUB2"), raw)
	f.Add(make([]byte, 1024+SubFileOverhead), flateBomb())
	f.Add(blob, bigRaw)
	f.Fuzz(func(t *testing.T, blob, payload []byte) {
		check := func(d Decoded, err error) {
			// Whatever opens was signed by the author's key.
			if err == nil && (d.Signature != "trusted_author" || !bytes.Equal(d.Bundle.Signer, pub) || !bytes.Equal(d.Bundle.Sub, id)) {
				t.Fatalf("opened with signature %q", d.Signature)
			}
		}
		// Neither a hostile file nor hostile content under a valid seal may panic.
		check(OpenSubFileZ(blob, id, read, pub))
		if len(payload) <= 8000 {
			// The payload as the deflate stream itself.
			sealed, err := sealPlainZ(payload, id, read, rand.Reader)
			if err == nil {
				check(OpenSubFileZ(sealed, id, read, pub))
			}
		}
		if len(payload) <= MaxBytes {
			// The payload as the signed bytes behind a real deflate stream, so
			// mutated content reaches the bundle decoder.
			packed, err := deflateBytes(payload)
			if err == nil {
				if sealed, err := sealPlainZ(packed, id, read, rand.Reader); err == nil {
					check(OpenSubFileZ(sealed, id, read, pub))
				}
			}
		}
		inflateBounded(payload)
	})
}

func flateBomb() []byte {
	var out bytes.Buffer
	w, _ := flate.NewWriter(&out, flate.BestCompression)
	w.Write(make([]byte, 1<<20))
	w.Close()
	return out.Bytes()
}

func TestValidateSubFileAllowsTheWiderLimit(t *testing.T) {
	b, _, _, _ := subFixture()
	b.Sites = zSites(40, 2)
	if _, err := b.Validate(); err == nil {
		t.Fatal("Validate must keep the first-format limit")
	}
	if _, err := b.ValidateSubFile(); err != nil {
		t.Fatal(err)
	}
	b.Sites = zSites(MaxSiteGroupsZ+1, 1)
	if _, err := b.ValidateSubFile(); err == nil {
		t.Fatal("over the wider limit")
	}
}
