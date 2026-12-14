// Package mpath carries one reliable, ordered byte stream over several
// unreliable packet pipes ("paths") at once.
//
// A path is anything that moves whole packets: a relay allocation, a UDP
// socket, a test double. The package knows nothing about how a path is
// opened, authenticated or disguised; that is the job of whoever implements
// Path (and Config.Dial). The stream on top is meant to carry the existing
// AEAD record layer unchanged: Conn is a net.Conn.
//
// Layout of the pieces:
//
//   - wire.go: packet format, keyed tag (types 3 and 4, see below).
//   - reorder.go: bounded reorder buffer and selective-ack ranges.
//   - pacer.go: per-path, per-session and global pacing.
//   - conn.go: the session: scheduler, loss detection, flow control.
//   - client.go: Dial and the path manager (add, replace, rejoin).
//   - server.go: the exit side: sessions, source-address path sets, caps.
//
// Wire format. Every packet is
//
//	type(1) flags(1) session(16) pseq(4) seq(4) cum(4) wnd(4) echo(4)
//	nsack(1) sack(nsack*8) [hello: pathid(8) unix(8)] payload tag(16)
//
// type 3 is a hello (the first packets of a path, until the peer answers),
// type 4 is everything else; type bytes 1 and 2 belong to turn-v1, so both
// wires can share one exit port and one key. seq is the session-global data
// sequence number (0xffffffff: no data), pseq counts packets per path and
// drives per-path loss detection and replay rejection, cum/sack acknowledge
// the peer's data, wnd is the peer-visible receive window in packets, echo is
// the highest pseq received on this path (round-trip samples). The tag is a
// truncated HMAC-SHA256 under a per-direction key derived from the shared key
// and the session id. The payload is opaque, normally already sealed by the
// record layer, so no further encryption happens here.
package mpath

import (
	"errors"
	"time"
)

// Path is one packet pipe, for example one relay allocation. It is io-like:
// Read returns exactly one packet per call and Write sends exactly one. A
// connected UDP net.Conn satisfies it. Phase 1 (cloak, credentials, relay
// allocation) wraps its allocation in a Path, doing any cloak wrapping inside
// Read and Write, and returns it from Config.Dial.
//
// Rules for implementations:
//   - Write must not block for long; a path that cannot send returns an error
//     or silently drops, it never queues without bound.
//   - Read must return an error once the path is unusable or closed.
//   - Close must unblock a pending Read.
//   - Packets are at most Config.MaxPacket bytes.
//
// The package paces each path itself (Config.Rate), so a Path needs no pacer.
type Path interface {
	Read(b []byte) (int, error)
	Write(b []byte) (int, error)
	Close() error
}

var (
	// ErrNoPaths ends a session whose paths were all gone for longer than the grace window.
	ErrNoPaths = errors.New("mpath: no usable path")
	// ErrHandshake ends a client session that never heard from the peer.
	ErrHandshake = errors.New("mpath: no answer from peer")
	// ErrReset is returned when the peer aborted the session.
	ErrReset = errors.New("mpath: session reset by peer")
	// ErrClosed is returned after Close.
	ErrClosed = errors.New("mpath: closed")
)

// Config holds the tunables of both ends. Zero values mean the default.
type Config struct {
	// Key is the 32-byte shared key.
	Key []byte
	// Session is the session id; random when zero. A rejoin reuses it.
	Session [16]byte

	// Dial opens one more path (client only). It is called one at a time.
	Dial func() (Path, error)
	// Paths is the number of paths to keep: default 8, at most 20.
	Paths int

	// Rate is the pacing rate of one path in bytes per second (default 200000).
	Rate int
	// Chunk is the payload bytes per packet (default 1024).
	Chunk int
	// SendWindow caps unacknowledged packets (default 512).
	SendWindow int
	// RecvWindow caps the reorder buffer in packets (default 512).
	RecvWindow int
	// SendBuf caps bytes queued by Write that are not yet sent (default 256 KiB).
	SendBuf int
	// ReadBuf caps in-order bytes waiting for Read (default 256 KiB).
	ReadBuf int

	// DeadAfter is how long a path may stay unanswered before it is dropped (default 3 s).
	DeadAfter time.Duration
	// KeepAlive is the idle ping interval per path (default 5 s).
	KeepAlive time.Duration
	// Grace is how long a session survives without any path (default 60 s).
	Grace time.Duration
	// AckDelay is the delayed-ack timer (default 15 ms).
	AckDelay time.Duration
	// Handshake bounds the wait for the first packet from the exit (default 15 s).
	Handshake time.Duration
}

const (
	maxPaths       = 20
	defaultPaths   = 8
	defaultRate    = 200000
	maxPayload     = 1280
	maxPacketBytes = 1500
)

func (c Config) withDefaults() Config {
	if c.Paths <= 0 {
		c.Paths = defaultPaths
	}
	c.Paths = min(c.Paths, maxPaths)
	if c.Rate <= 0 {
		c.Rate = defaultRate
	}
	if c.Chunk <= 0 || c.Chunk > maxPayload {
		c.Chunk = 1024
	}
	if c.SendWindow <= 0 {
		c.SendWindow = 512
	}
	if c.RecvWindow <= 0 {
		c.RecvWindow = 512
	}
	if c.SendBuf <= 0 {
		c.SendBuf = 256 << 10
	}
	if c.ReadBuf <= 0 {
		c.ReadBuf = 256 << 10
	}
	if c.DeadAfter <= 0 {
		c.DeadAfter = 3 * time.Second
	}
	if c.KeepAlive <= 0 {
		c.KeepAlive = 5 * time.Second
	}
	if c.Grace <= 0 {
		c.Grace = 60 * time.Second
	}
	if c.AckDelay <= 0 {
		c.AckDelay = 15 * time.Millisecond
	}
	if c.Handshake <= 0 {
		c.Handshake = 15 * time.Second
	}
	return c
}
