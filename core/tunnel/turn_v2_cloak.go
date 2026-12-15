package tunnel

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sync"
)

// Cloak frames the turn-v2 packets of one relay path: it wraps each packet in
// a fixed header and authenticates it. Implementations must be safe for
// concurrent use.
type Cloak interface {
	// Wrap frames b; seq counts the packets of the sending path.
	Wrap(seq uint32, b []byte) []byte
	// Unwrap returns the packet inside b, or false when b is not from this
	// cloak's peer.
	Unwrap(b []byte) ([]byte, bool)
}

const (
	srtpFirstByte byte = 0x80 // version 2, no padding, no extension, no CSRC
	srtpPayload   byte = 100  // dynamic payload type
	srtpHeader         = 12
	srtpTrailer        = 10
	// srtpOverhead is what one framed packet adds.
	srtpOverhead = srtpHeader + srtpTrailer
	srtpTick     = 3000 // timestamp step per frame

	// A synthetic frame is srtpFrameMin..srtpFrameMax packets.
	srtpFrameMin = 2
	srtpFrameMax = 6
	srtpMarker   = 0x80 // marker bit of the payload type byte: last packet of a frame
)

// srtpCloak frames a packet in the RTP/SRTP layout: a 12-byte header with a
// sequence number and a timestamp, the packet, and a 10-byte keyed
// authentication trailer in the place of the SRTP tag. The packet inside is
// already sealed, so nothing here encrypts; the trailer lets the receiver
// drop strangers cheaply.
//
// Packets are grouped into synthetic video frames: those of one frame share a
// timestamp, the last one carries the marker bit, and the clock steps once per
// frame. The frame length varies.
type srtpCloak struct {
	key  []byte
	ssrc [4]byte
	ts0  uint32
	// intn returns a random number in [0, n); crypto/rand unless a test sets it.
	intn func(n int) int

	mu     sync.Mutex
	frames uint32 // frames finished
	left   int    // packets left in the current frame; 0 means start a new one
}

func randIntn(n int) int {
	var b [4]byte
	rand.Read(b[:])
	return int(binary.BigEndian.Uint32(b[:]) % uint32(n))
}

func newSRTPCloak(key []byte) *srtpCloak {
	c := &srtpCloak{key: key, intn: randIntn}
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
	c.mu.Lock()
	if c.left == 0 {
		c.left = srtpFrameMin + c.intn(srtpFrameMax-srtpFrameMin+1)
	}
	ts := c.ts0 + c.frames*srtpTick
	pt := srtpPayload
	if c.left--; c.left == 0 {
		c.frames++
		pt |= srtpMarker
	}
	c.mu.Unlock()
	out := make([]byte, srtpHeader, srtpHeader+len(b)+srtpTrailer)
	out[0], out[1] = srtpFirstByte, pt
	binary.BigEndian.PutUint16(out[2:], uint16(seq))
	binary.BigEndian.PutUint32(out[4:], ts)
	copy(out[8:], c.ssrc[:])
	out = append(out, b...)
	return append(out, srtpTag(c.key, out)...)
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
	return b[srtpHeader:n], true
}

// noCloak sends packets as they are.
type noCloak struct{}

func (noCloak) Wrap(_ uint32, b []byte) []byte { return b }
func (noCloak) Unwrap(b []byte) ([]byte, bool) { return b, len(b) > 0 }

// newCloak returns the cloak a route asks for; "" means the default.
func newCloak(name string, key []byte) (Cloak, error) {
	switch name {
	case "", "srtp":
		return newSRTPCloak(key), nil
	case "none":
		return noCloak{}, nil
	}
	return nil, errors.New("unknown cloak")
}
