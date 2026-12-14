package tunnel

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"time"
)

// Cloak frames the turn-v2 packets of one relay path. The relay this route
// is built for drops UDP that does not look like a real-time media stream, so
// a cloak gives each packet the shape of one and the sender paces them like
// one. Implementations must be safe for concurrent use.
type Cloak interface {
	// Wrap frames b; seq counts the packets of the sending path.
	Wrap(seq uint32, b []byte) []byte
	// Unwrap returns the packet inside b, or false when b is not from this
	// cloak's peer.
	Unwrap(b []byte) ([]byte, bool)
}

const (
	srtpFirstByte byte = 0x80 // version 2, no padding, no extension, no CSRC
	srtpPayload   byte = 100  // dynamic payload type, as a video stream uses
	srtpHeader         = 12
	srtpTrailer        = 10
	// srtpOverhead is what one framed packet adds.
	srtpOverhead = srtpHeader + srtpTrailer
	srtpTick     = 3000 // 90 kHz clock at 30 frames a second
)

// srtpCloak is an RTP/SRTP-shaped frame: a 12-byte header with a real
// sequence number and a media clock, the packet, and a 10-byte keyed
// authentication trailer where SRTP carries its tag. The packet inside is
// already sealed, so nothing here encrypts; the trailer lets the receiver
// drop strangers cheaply.
type srtpCloak struct {
	key  []byte
	ssrc [4]byte
	ts0  uint32
}

func newSRTPCloak(key []byte) *srtpCloak {
	c := &srtpCloak{key: key}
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
	out := make([]byte, srtpHeader, srtpHeader+len(b)+srtpTrailer)
	out[0], out[1] = srtpFirstByte, srtpPayload
	binary.BigEndian.PutUint16(out[2:], uint16(seq))
	binary.BigEndian.PutUint32(out[4:], c.ts0+seq*srtpTick)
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

// noCloak sends packets as they are, for relays that do not shape.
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

// paceSender writes queued packets at a steady rate. The relay shapes a
// path above about 260 KB/s, so a sender never bursts or exceeds its rate:
// full packets, even spacing. A full queue drops the packet; the ARQ resends.
type paceSender struct {
	rate  float64 // bytes a second
	write func([]byte, net.Addr) error
	queue chan paced
	done  chan struct{}
	once  sync.Once
	now   func() time.Time
	sleep func(time.Duration)
}
type paced struct {
	b  []byte
	to net.Addr
}

const paceQueue = 128

func newPaceSender(rateKB int, write func([]byte, net.Addr) error) *paceSender {
	p := &paceSender{rate: float64(rateKB) * 1024, write: write, queue: make(chan paced, paceQueue), done: make(chan struct{}), now: time.Now, sleep: time.Sleep}
	go p.run()
	return p
}

var errPaceFull = errors.New("send queue full")

func (p *paceSender) enqueue(b []byte, to net.Addr) error {
	select {
	case <-p.done:
		return net.ErrClosed
	default:
	}
	select {
	case p.queue <- paced{b, to}:
		return nil
	default:
		return errPaceFull
	}
}
func (p *paceSender) pending() int { return len(p.queue) }
func (p *paceSender) close()       { p.once.Do(func() { close(p.done) }) }
func (p *paceSender) run() {
	next := p.now()
	for {
		select {
		case it := <-p.queue:
			now := p.now()
			if next.Before(now.Add(-50 * time.Millisecond)) {
				next = now // do not catch up with a burst after an idle gap
			}
			if d := next.Sub(now); d > 0 {
				p.sleep(d)
			}
			_ = p.write(it.b, it.to) // a failed write is a lost packet; the wire's own errors end the path
			next = next.Add(time.Duration(float64(len(it.b)) / p.rate * float64(time.Second)))
		case <-p.done:
			return
		}
	}
}
