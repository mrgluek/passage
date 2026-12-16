package link

import (
	"bytes"
	"compress/flate"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
)

// The compressed subscription file (magic PSUB2) is served next to the first
// format under the name <id>.z.bin. It has the same trust model as PSUB1: the
// content is the same signed bundle, signed by the author, and the file is
// encrypted with the invite's read key. Differences:
//
//   - the signed bundle is compressed (raw deflate) before padding and encryption;
//   - the padding buckets are 1, 2, 4 and 8 KB;
//   - the bundle may carry up to MaxSiteGroupsZ site groups.
//
// Open order: size and bucket, authenticated decryption, length and padding,
// bounded inflate, then the unchanged signature and bundle checks. The
// signature covers the uncompressed bytes, so it cannot be checked before the
// inflate; decryption with the read key comes first and the inflate is capped.
const (
	MaxSubFileBytesZ = 8192
	// MaxSubZRatio bounds the inflated size to this many times the compressed size.
	MaxSubZRatio = 12
)

var subBucketsZ = [...]int{1024, 2048, 4096, 8192}

var errSubFileZ = errors.New("invalid subscription file")

// SealSubFileZ signs the bundle, compresses it and encrypts it as a PSUB2 file.
func SealSubFileZ(b Bundle, id, readKey []byte, signer crypto.Signer) ([]byte, error) {
	return sealSubFileZ(b, id, readKey, signer, rand.Reader)
}

// SealClosedSubFileZ is the compressed form of SealClosedSubFile.
func SealClosedSubFileZ(id, readKey []byte, revision uint64, signer crypto.Signer) ([]byte, error) {
	return SealSubFileZ(Bundle{V: 2, Kind: "routes", Mode: "replace", Sub: id, Revision: revision, Closed: true, Routes: []Route{}}, id, readKey, signer)
}

func sealSubFileZ(b Bundle, id, readKey []byte, signer crypto.Signer, random io.Reader) ([]byte, error) {
	if err := subInputs(id, readKey); err != nil {
		return nil, err
	}
	if signer == nil {
		return nil, errors.New("subscription requires signer")
	}
	if !bytes.Equal(b.Sub, id) {
		return nil, errors.New("subscription id mismatch")
	}
	raw, err := encodeWithSigner(b, signer, MaxSiteGroupsZ)
	if err != nil {
		return nil, err
	}
	packed, err := deflateBytes(raw)
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxSubZRatio*len(packed) {
		return nil, errors.New("subscription bundle compresses beyond the allowed ratio")
	}
	return sealPlainZ(packed, id, readKey, random)
}

// sealPlainZ pads and encrypts an already compressed payload.
func sealPlainZ(packed, id, readKey []byte, random io.Reader) ([]byte, error) {
	bucket := 0
	for _, n := range subBucketsZ {
		if len(packed)+4 <= n {
			bucket = n
			break
		}
	}
	if bucket == 0 {
		return nil, errors.New("subscription bundle exceeds largest padding bucket")
	}
	plain := make([]byte, bucket)
	binary.BigEndian.PutUint32(plain, uint32(len(packed)))
	copy(plain[4:], packed)
	aead, err := chacha20poly1305.NewX(readKey)
	if err != nil {
		return nil, err
	}
	header := make([]byte, 29)
	copy(header, "PSUB2")
	if _, err = io.ReadFull(random, header[5:]); err != nil {
		return nil, err
	}
	return aead.Seal(header, header[5:], plain, append([]byte("PSUB2"), id...)), nil
}

func deflateBytes(raw []byte) ([]byte, error) {
	var out bytes.Buffer
	w, err := flate.NewWriter(&out, flate.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err = w.Write(raw); err != nil {
		return nil, err
	}
	if err = w.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// inflateBounded inflates one complete deflate stream and nothing else. The
// output is limited to MaxBytes and to MaxSubZRatio times the input.
func inflateBounded(packed []byte) ([]byte, error) {
	limit := min(MaxBytes, MaxSubZRatio*len(packed))
	src := bytes.NewReader(packed)
	r := flate.NewReader(src)
	defer r.Close()
	out, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if err != nil || len(out) == 0 || len(out) > limit || src.Len() != 0 {
		return nil, errSubFileZ
	}
	return out, nil
}

// OpenSubFileZ opens a PSUB2 file. It fails closed on any defect and never
// returns partial content.
func OpenSubFileZ(blob, id, readKey []byte, signer ed25519.PublicKey) (Decoded, error) {
	if subInputs(id, readKey) != nil || len(signer) != 32 || len(blob) > MaxSubFileBytesZ+SubFileOverhead || len(blob) < SubFileOverhead || string(blob[:5]) != "PSUB2" {
		return Decoded{}, errSubFileZ
	}
	bucket := len(blob) - SubFileOverhead
	valid := false
	for _, n := range subBucketsZ {
		valid = valid || bucket == n
	}
	if !valid {
		return Decoded{}, errSubFileZ
	}
	aead, _ := chacha20poly1305.NewX(readKey)
	plain, err := aead.Open(nil, blob[5:29], blob[29:], append([]byte("PSUB2"), id...))
	if err != nil {
		return Decoded{}, errSubFileZ
	}
	n := int(binary.BigEndian.Uint32(plain))
	if n < 1 || n > len(plain)-4 {
		return Decoded{}, errSubFileZ
	}
	for _, v := range plain[4+n:] {
		if v != 0 {
			return Decoded{}, errSubFileZ
		}
	}
	raw, err := inflateBounded(plain[4 : 4+n])
	if err != nil {
		return Decoded{}, err
	}
	d, err := decodeBundle(raw, []ed25519.PublicKey{signer}, MaxSiteGroupsZ)
	if err != nil {
		return Decoded{}, err
	}
	if d.Signature != "trusted_author" || !bytes.Equal(d.Bundle.Sub, id) || d.Bundle.Revision == 0 || d.Bundle.Mode != "replace" {
		return Decoded{}, errSubFileZ
	}
	return d, nil
}

// ValidateSubFile checks a bundle that came out of a subscription file of
// either format. Opening a file already applied the limit of its own format;
// this is the check an app repeats before it stores the bundle.
func (b Bundle) ValidateSubFile() ([]string, error) { return b.validate(MaxSiteGroupsZ) }
