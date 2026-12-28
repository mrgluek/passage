package tunnel

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sync"
)

// Cloak frames the turn-v2 packets of one relay path: it wraps each packet in
// a fixed header and authenticates it; the sealed form, of routes with an exit
// key, also encrypts it. Implementations must be safe for concurrent use.
type Cloak interface {
	// Wrap frames b; seq counts the packets of the sending path.
	Wrap(seq uint32, b []byte) []byte
	// Unwrap returns the packet inside b, or false when b is not from this
	// cloak's peer.
	Unwrap(b []byte) ([]byte, bool)
}

const (
	srtpFirstByte byte = 0x80 // first header byte
	srtpPayload   byte = 100  // type byte, low 7 bits
	srtpHeader         = 12
	srtpLenPrefix      = 2 // big-endian length of the packet inside
	srtpTrailer        = 10
	// srtpOverhead is what one framed packet adds, without padding.
	srtpOverhead = srtpHeader + srtpLenPrefix + srtpTrailer
	// The sealed form has a longer tag.
	sealedTag      = 16
	sealedOverhead = srtpHeader + srtpLenPrefix + sealedTag
	// The last packet of a group gets 1..srtpPadMax padding bytes, and no
	// framed packet grows past srtpMaxFramed.
	srtpPadMax    = 48
	srtpMaxFramed = 1228
	srtpTick      = 3000 // clock step per group

	// A group is srtpGroupMin..srtpGroupMax packets.
	srtpGroupMin = 2
	srtpGroupMax = 6
	srtpGroupEnd = 0x80 // set in the type byte of the last packet of a group
)

// srtpCloak frames a packet: a 12-byte header with a sequence number and a
// clock value, a 2-byte length of the packet, the packet, optional padding,
// and a 10-byte keyed authentication trailer. The packet inside is already
// sealed, so nothing here encrypts; the trailer lets the receiver drop
// strangers cheaply.
//
// Packets are numbered in groups of varying length: those of one group share
// a clock value, the last one has the flag set and is padded, and the
// clock steps once per group.
type srtpCloak struct {
	key  []byte
	ssrc [4]byte
	ts0  uint32
	// intn returns a random number in [0, n); crypto/rand unless a test sets it.
	intn func(n int) int
	// fill writes random padding; crypto/rand unless a test sets it.
	fill func(b []byte)

	mu     sync.Mutex
	groups uint32 // groups finished
	left   int    // packets left in the current group; 0 means start a new one
}

func randFill(b []byte) { rand.Read(b) }

func randIntn(n int) int {
	var b [4]byte
	rand.Read(b[:])
	return int(binary.BigEndian.Uint32(b[:]) % uint32(n))
}

func newSRTPCloak(key []byte) *srtpCloak {
	c := &srtpCloak{key: key, intn: randIntn, fill: randFill}
	rand.Read(c.ssrc[:])
	var b [4]byte
	rand.Read(b[:])
	c.ts0 = binary.BigEndian.Uint32(b[:])
	return c
}

func srtpTag(key, framed []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(framed)
	return m.Sum(nil)[:srtpTrailer]
}

func (c *srtpCloak) Wrap(seq uint32, b []byte) []byte {
	out := c.frame(uint16(seq), b, srtpTrailer)
	return append(out, srtpTag(c.key, out)...)
}

// frame returns the header, the length, the packet and the padding of one
// packet, with room for a tag of tagLen bytes.
func (c *srtpCloak) frame(seq uint16, b []byte, tagLen int) []byte {
	c.mu.Lock()
	if c.left == 0 {
		c.left = srtpGroupMin + c.intn(srtpGroupMax-srtpGroupMin+1)
	}
	ts := c.ts0 + c.groups*srtpTick
	pt := srtpPayload
	if c.left--; c.left == 0 {
		c.groups++
		pt |= srtpGroupEnd
	}
	closing := pt&srtpGroupEnd != 0
	pad := 0
	if closing {
		pad = 1 + c.intn(srtpPadMax)
	}
	c.mu.Unlock()
	if room := srtpMaxFramed - srtpHeader - srtpLenPrefix - tagLen - len(b); pad > room {
		pad = max(room, 0)
	}
	out := make([]byte, srtpHeader, srtpHeader+srtpLenPrefix+len(b)+pad+tagLen)
	out[0], out[1] = srtpFirstByte, pt
	binary.BigEndian.PutUint16(out[2:], seq)
	binary.BigEndian.PutUint32(out[4:], ts)
	copy(out[8:], c.ssrc[:])
	out = binary.BigEndian.AppendUint16(out, uint16(len(b)))
	out = append(out, b...)
	if pad > 0 {
		out = append(out, make([]byte, pad)...)
		c.fill(out[len(out)-pad:])
	}
	return out
}
func (c *srtpCloak) Unwrap(b []byte) ([]byte, bool) { return srtpUnwrap(c.key, b) }

// srtpUnwrap needs no state: the exit uses it before it knows the sender.
func srtpUnwrap(key, b []byte) ([]byte, bool) {
	if len(b) <= srtpOverhead || b[0] != srtpFirstByte || b[1]&0x7f != srtpPayload {
		return nil, false
	}
	n := len(b) - srtpTrailer
	if !hmac.Equal(srtpTag(key, b[:n]), b[n:]) {
		return nil, false
	}
	return framedPacket(b[srtpHeader:n])
}

// framedPacket returns the packet of a body: its length, the packet, padding.
func framedPacket(body []byte) ([]byte, bool) {
	l := int(binary.BigEndian.Uint16(body))
	if body = body[srtpLenPrefix:]; l == 0 || l > len(body) {
		return nil, false
	}
	return body[:l], true
}

// sealedCloak numbers and groups packets like srtpCloak, but only the header
// stays readable:
//
//	header(12) || AES-256-CTR(length(2) || packet || padding) || tag(16)
//	tag = HMAC-SHA256(mac key, header || length || packet || padding)[:16]
//
// The tag is also the counter block, so a packet opens without any state and a
// counter block repeats only with the same packet.
type sealedCloak struct {
	head  *srtpCloak
	keys  sealedKeys
	first uint16 // where the sequence numbers start
}

// sealedKeys come from the route key; they are the same in both directions.
type sealedKeys struct {
	mac   []byte
	block cipher.Block
}

func newSealedKeys(routeKey []byte) sealedKeys {
	block, err := aes.NewCipher(wssKey(routeKey, nil, "turn-v2 sealed enc"))
	if err != nil {
		panic(err)
	}
	return sealedKeys{mac: wssKey(routeKey, nil, "turn-v2 sealed mac"), block: block}
}

func newSealedCloak(keys sealedKeys) *sealedCloak {
	var b [2]byte
	rand.Read(b[:])
	return &sealedCloak{head: newSRTPCloak(nil), keys: keys, first: binary.BigEndian.Uint16(b[:])}
}

func (k sealedKeys) tag(plain []byte) []byte {
	m := hmac.New(sha256.New, k.mac)
	m.Write(plain)
	return m.Sum(nil)[:sealedTag]
}

func (c *sealedCloak) Wrap(seq uint32, b []byte) []byte {
	out := c.head.frame(c.first+uint16(seq), b, sealedTag)
	tag := c.keys.tag(out)
	cipher.NewCTR(c.keys.block, tag).XORKeyStream(out[srtpHeader:], out[srtpHeader:])
	return append(out, tag...)
}

func (c *sealedCloak) Unwrap(b []byte) ([]byte, bool) { return c.keys.unwrap(b) }

// unwrap leaves b as it is and needs no state, like srtpUnwrap.
func (k sealedKeys) unwrap(b []byte) ([]byte, bool) {
	if len(b) <= sealedOverhead || b[0] != srtpFirstByte || b[1]&0x7f != srtpPayload {
		return nil, false
	}
	n := len(b) - sealedTag
	plain := make([]byte, n)
	copy(plain, b[:srtpHeader])
	cipher.NewCTR(k.block, b[n:]).XORKeyStream(plain[srtpHeader:], b[srtpHeader:n])
	if !hmac.Equal(k.tag(plain), b[n:]) {
		return nil, false
	}
	return framedPacket(plain[srtpHeader:])
}

// noCloak sends packets as they are.
type noCloak struct{}

func (noCloak) Wrap(_ uint32, b []byte) []byte { return b }
func (noCloak) Unwrap(b []byte) ([]byte, bool) { return b, len(b) > 0 }

// newCloak returns the cloak a route asks for; "" means the default. A route
// with an exit key takes its sealed form.
func newCloak(name string, routeKey []byte, sealed bool) (Cloak, error) {
	switch name {
	case "", "srtp":
		if sealed {
			return newSealedCloak(newSealedKeys(routeKey)), nil
		}
		return newSRTPCloak(wssKey(routeKey, nil, "turn-v2 cloak")), nil
	case "none":
		return noCloak{}, nil
	}
	return nil, errors.New("unknown cloak")
}
