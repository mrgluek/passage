package tunnel

import (
	"bytes"
	"crypto/cipher"
	"encoding/binary"
	"encoding/hex"
	"testing"

	links "github.com/mrgluek/passage-link/link"
)

// maxMpathPacket is the largest packet the multipath transport makes.
const maxMpathPacket = 1179

func TestSealedCloak(t *testing.T) {
	routeKey := bytes.Repeat([]byte{5}, 32)
	c := newSealedCloak(newSealedKeys(routeKey))
	peer := newSealedCloak(newSealedKeys(routeKey))
	for _, size := range []int{1, 55, 1100, maxMpathPacket} {
		packet := bytes.Repeat([]byte{byte(size)}, size)
		for seq := range uint32(20) {
			framed := c.Wrap(seq, packet)
			if pad := len(framed) - size - sealedOverhead; pad < 0 || pad > srtpPadMax || len(framed) > srtpMaxFramed {
				t.Fatalf("%d bytes framed as %d", size, len(framed))
			}
			before := bytes.Clone(framed)
			got, ok := peer.Unwrap(framed)
			if !ok || !bytes.Equal(got, packet) {
				t.Fatal("round trip", size, ok)
			}
			if !bytes.Equal(framed, before) {
				t.Fatal("Unwrap changed its input")
			}
		}
	}
	framed := c.Wrap(1, []byte("a packet of some length"))
	for i := range framed {
		changed := bytes.Clone(framed)
		changed[i] ^= 1
		if _, ok := peer.Unwrap(changed); ok {
			t.Fatal("accepted a change at", i)
		}
	}
	for n := range len(framed) {
		if _, ok := peer.Unwrap(framed[:n]); ok {
			t.Fatal("accepted", n, "bytes")
		}
	}
	if _, ok := newSealedCloak(newSealedKeys(bytes.Repeat([]byte{6}, 32))).Unwrap(framed); ok {
		t.Error("another key opened it")
	}
	// The two forms do not take each other's packets.
	old, _ := newCloak("srtp", routeKey, false)
	sealed, _ := newCloak("", routeKey, true)
	if _, ok := old.Unwrap(sealed.Wrap(0, []byte("packet"))); ok {
		t.Error("the plain form took a sealed packet")
	}
	if _, ok := sealed.Unwrap(old.Wrap(0, []byte("packet"))); ok {
		t.Error("the sealed form took a plain packet")
	}
}

// Past the header no byte stays the same from packet to packet, and the
// numbering does not start at zero.
func TestSealedCloakShowsOnlyItsHeader(t *testing.T) {
	routeKey := bytes.Repeat([]byte{7}, 32)
	packet := bytes.Repeat([]byte("fixed packet content "), 4)
	var first [][]byte
	starts := map[uint16]bool{}
	for range 4 {
		c := newSealedCloak(newSealedKeys(routeKey))
		starts[binary.BigEndian.Uint16(c.Wrap(0, packet)[2:])] = true
		for seq := range uint32(64) {
			framed := c.Wrap(seq, packet)
			if framed[0] != srtpFirstByte || framed[1]&0x7f != srtpPayload {
				t.Fatal("header", framed[:2])
			}
			if bytes.Contains(framed, packet[:8]) {
				t.Fatal("the packet shows")
			}
			first = append(first, framed)
		}
	}
	if len(starts) == 1 {
		t.Error("every path starts at the same number")
	}
	for at := srtpHeader; at < sealedOverhead+len(packet); at++ {
		values := map[byte]bool{}
		for _, framed := range first {
			values[framed[at]] = true
		}
		if len(values) < 32 {
			t.Fatalf("byte %d takes %d values in %d packets", at, len(values), len(first))
		}
	}
}

// A length that does not fit is refused even under a good tag.
func TestSealedCloakBadLength(t *testing.T) {
	keys := newSealedKeys(bytes.Repeat([]byte{8}, 32))
	for _, length := range []uint16{0, 11, 0xffff} {
		plain := make([]byte, srtpHeader+srtpLenPrefix+10)
		plain[0], plain[1] = srtpFirstByte, srtpPayload
		binary.BigEndian.PutUint16(plain[srtpHeader:], length)
		tag := keys.tag(plain)
		cipher.NewCTR(keys.block, tag).XORKeyStream(plain[srtpHeader:], plain[srtpHeader:])
		if _, ok := keys.unwrap(append(plain, tag...)); ok {
			t.Error("accepted length", length)
		}
	}
}

// One packet with everything random fixed, so that a change of the format or
// of a key derivation shows.
func TestSealedCloakVector(t *testing.T) {
	c := newSealedCloak(newSealedKeys(bytes.Repeat([]byte{9}, 32)))
	c.first = 0x0102
	c.head.ssrc = [4]byte{1, 2, 3, 4}
	c.head.ts0 = 0x05060708
	c.head.intn = func(int) int { return 0 }
	framed := c.Wrap(3, []byte("vector packet"))
	if got := hex.EncodeToString(framed); got != sealedVector {
		t.Fatal(got)
	}
}

const sealedVector = "806401050506070801020304987a9d5eef40f2ace5240fbd58998294d9c3898df14f62dd4891e19517315e"

// The sealed form goes with the exit key, on the client too.
func TestTURNV2CloakFollowsExitKey(t *testing.T) {
	_, public := testExitKeys(t)
	params := v2Fixture(t, v2Opts{}).params
	for _, key := range []links.ExitKey{nil, public} {
		c, err := NewTURNV2Client(params, key, TURNV2Options{})
		if err != nil {
			t.Fatal(err)
		}
		if c.turnV2.sealed != (key != nil) {
			t.Error("exit key", key != nil, "sealed", c.turnV2.sealed)
		}
		c.Close()
	}
}
