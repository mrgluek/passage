package mpath

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"hash"
)

const (
	typeHello byte = 3
	typeData  byte = 4

	flagFin    byte = 1
	flagPing   byte = 2
	flagReset  byte = 4
	flagRejoin byte = 8 // hello of a client that has already heard from the exit
	// flagClosing marks a packet on a path its sender is about to close on
	// purpose: the receiver stops sending into it. Older peers ignore it.
	flagClosing byte = 16
	// flagBacklog marks a packet of a sender whose own queue is backed up:
	// the receiver may open more paths. Older peers ignore it.
	flagBacklog byte = 32
	// flagKeyed marks the hellos of a client whose stream starts with a
	// handshake request (Config.Keyed). Older peers ignore it.
	flagKeyed byte = 64

	noSeq     uint32 = 0xffffffff
	fixedLen         = 39
	tagLen           = 16
	helloLen         = 20
	maxRanges        = 8
)

type rng struct{ start, end uint32 } // [start, end)

type packet struct {
	typ, flags byte
	session    [16]byte
	pseq, seq  uint32
	cum, wnd   uint32
	echo       uint32
	sack       []rng
	pathID     [8]byte
	unix       int64
	rate       uint32 // announced pacing rate of this path (hello)
	payload    []byte
}

func deriveKey(master []byte, label string, session [16]byte) []byte {
	m := hmac.New(sha256.New, master)
	m.Write([]byte("mpath/v1/" + label))
	m.Write(session[:])
	return m.Sum(nil)
}

// marshal appends the packet and its tag to dst.
func (p *packet) marshal(dst []byte, mac hash.Hash) []byte {
	start := len(dst)
	dst = append(dst, p.typ, p.flags)
	dst = append(dst, p.session[:]...)
	dst = binary.BigEndian.AppendUint32(dst, p.pseq)
	dst = binary.BigEndian.AppendUint32(dst, p.seq)
	dst = binary.BigEndian.AppendUint32(dst, p.cum)
	dst = binary.BigEndian.AppendUint32(dst, p.wnd)
	dst = binary.BigEndian.AppendUint32(dst, p.echo)
	dst = append(dst, byte(len(p.sack)))
	for _, r := range p.sack {
		dst = binary.BigEndian.AppendUint32(dst, r.start)
		dst = binary.BigEndian.AppendUint32(dst, r.end)
	}
	if p.typ == typeHello {
		dst = append(dst, p.pathID[:]...)
		dst = binary.BigEndian.AppendUint64(dst, uint64(p.unix))
		dst = binary.BigEndian.AppendUint32(dst, p.rate)
	}
	dst = append(dst, p.payload...)
	mac.Reset()
	mac.Write(dst[start:])
	return mac.Sum(dst)[:len(dst)+tagLen]
}

// peek returns the session id and type of a plausible packet without checking the tag.
func peek(b []byte) (typ byte, session [16]byte, ok bool) {
	if len(b) < fixedLen+tagLen || len(b) > maxPacketBytes || (b[0] != typeHello && b[0] != typeData) {
		return 0, session, false
	}
	copy(session[:], b[2:18])
	return b[0], session, true
}

// parse verifies the tag and decodes the packet. The payload aliases b.
func parse(b []byte, mac hash.Hash) (packet, bool) {
	var p packet
	if len(b) < fixedLen+tagLen || len(b) > maxPacketBytes || (b[0] != typeHello && b[0] != typeData) {
		return p, false
	}
	mac.Reset()
	mac.Write(b[:len(b)-tagLen])
	if !hmac.Equal(mac.Sum(nil)[:tagLen], b[len(b)-tagLen:]) {
		return p, false
	}
	body := b[:len(b)-tagLen]
	p.typ, p.flags = body[0], body[1]
	copy(p.session[:], body[2:18])
	p.pseq = binary.BigEndian.Uint32(body[18:])
	p.seq = binary.BigEndian.Uint32(body[22:])
	p.cum = binary.BigEndian.Uint32(body[26:])
	p.wnd = binary.BigEndian.Uint32(body[30:])
	p.echo = binary.BigEndian.Uint32(body[34:])
	n := int(body[38])
	rest := body[fixedLen:]
	if n > maxRanges || len(rest) < n*8 {
		return p, false
	}
	for i := 0; i < n; i++ {
		r := rng{binary.BigEndian.Uint32(rest[i*8:]), binary.BigEndian.Uint32(rest[i*8+4:])}
		if r.end <= r.start {
			return p, false
		}
		p.sack = append(p.sack, r)
	}
	rest = rest[n*8:]
	if p.typ == typeHello {
		if len(rest) < helloLen {
			return p, false
		}
		copy(p.pathID[:], rest[:8])
		p.unix = int64(binary.BigEndian.Uint64(rest[8:]))
		p.rate = binary.BigEndian.Uint32(rest[16:])
		rest = rest[helloLen:]
	}
	if len(rest) > maxPayload || p.pseq == 0 {
		return p, false
	}
	p.payload = rest
	return p, true
}

func newMac(master []byte, label string, session [16]byte) hash.Hash {
	return hmac.New(sha256.New, deriveKey(master, label, session))
}
