// Package mpath carries one reliable, ordered byte stream over several
// unreliable packet pipes ("paths") at once.
//
// A path is anything that moves whole packets: a relay allocation, a UDP
// socket, a test double. The package knows nothing about how a path is
// opened or authenticated; that is the job of whoever implements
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
//	nsack(1) sack(nsack*8) [hello: pathid(8) unix(8) rate(4)] payload tag(16)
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
	"context"
	"errors"
	"time"
)

// Path is one packet pipe, for example one relay allocation. It is io-like:
// Read returns exactly one packet per call and Write sends exactly one. A
// connected UDP net.Conn satisfies it. The caller wraps its allocation in a Path, doing any packet framing inside
// Read and Write, and returns it from Config.Dial.
//
// Rules for implementations:
//   - Write must not block for long; a path that cannot send returns an error
//     or silently drops, it never queues without bound.
//   - Read must return an error once the path is unusable or closed.
//   - Close must unblock a pending Read.
//   - Packets are at most maxPacketBytes.
//
// The package paces each path itself (Config.Rate), so a Path needs no pacer.
type Path interface {
	Read(b []byte) (int, error)
	Write(b []byte) (int, error)
	Close() error
}

// Rater is an optional interface of a Path: the pacing rate, in bytes per
// second, that the provider of this path allows.
type Rater interface{ Rate() int }

// Retirer is an optional interface of a Path: Retire is called just before
// the session closes the path because it is no longer needed (not because it
// failed), so the owner can keep it for reuse.
type Retirer interface{ Retire() }

var (
	// ErrNoPaths ends a session that heard nothing from the peer for longer than the grace window.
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
	// Keyed (client only) tells the exit, in every hello, that the stream
	// starts with a handshake request. The exit reads it with Conn.Keyed.
	Keyed bool

	// Dial opens one more path (client only). It is called one at a time.
	// A returned Path may also implement Rater to announce its own pacing rate.
	Dial func() (Path, error)
	// DialContext is used instead of Dial when set; its context ends when
	// the session ends, so a dial in progress can be abandoned.
	DialContext func(ctx context.Context) (Path, error)
	// Paths is the number of paths to keep: default 8, at most 20.
	Paths int

	// Rate is the pacing rate of one path in bytes per second (default
	// 200000), used for paths that do not announce their own (see Rater).
	// It is a per-provider value: every path is paced at its own rate, and the
	// exit paces its downstream on that path at the rate the path announced
	// in its hello, within the exit's caps.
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
	// ShrinkAfter is how long the stream must be free of backlog, and of
	// incoming data at more than a quarter of one path's rate, before the
	// path target drops by one (default 45 s). It never drops below one path.
	ShrinkAfter time.Duration
	// ShrinkStep is the hold between further steps down (default 45 s).
	ShrinkStep time.Duration
	// Handshake bounds the wait for the first packet from the exit (default 15 s).
	Handshake time.Duration
}

const (
	maxPaths     = 20
	defaultPaths = 8
	defaultRate  = 200000
	// maxPayload bounds the data bytes of one packet. Worst case on a relay
	// over IPv6, in bytes: payload 1040 + fixed header 39 + 8 sack ranges 64
	// + hello fields 20 + tag 16 = 1179 per mpath packet. The packet frame
	// adds up to 30, ChannelData framing 4, IPv6 and UDP headers 48: 1261 on
	// the wire, under the 1280 IPv6 minimum MTU. A Send indication (about 36
	// bytes instead of 4) does not fit a full packet: 1228 + 36 + 48 is 1312,
	// so only ChannelData framing is used. Keep any frame overhead at 30
	// bytes or less; the cloak's padding on the last packet is capped so a
	// framed packet stays within 1228.
	maxPayload = 1040
	// maxPacketBytes is the largest mpath packet a Path may carry (1300).
	maxPacketBytes = 1300
)

func (c Config) withDefaults() Config {
	if c.Paths <= 0 {
		c.Paths = defaultPaths
	}
	c.Paths = min(c.Paths, maxPaths)
	if c.Rate <= 0 {
		c.Rate = defaultRate
	}
	if c.Chunk <= 0 {
		c.Chunk = 1024
	}
	c.Chunk = min(c.Chunk, maxPayload)
	// Windows follow the aggregate rate times about 500 ms of round trip,
	// within 512..4096 packets; set them explicitly for faster paths.
	win := min(max(c.Paths*c.Rate/2/c.Chunk, 512), 4096)
	if c.SendWindow <= 0 {
		c.SendWindow = win
	}
	if c.RecvWindow <= 0 {
		c.RecvWindow = win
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
	if c.ShrinkAfter <= 0 {
		c.ShrinkAfter = 45 * time.Second
	}
	if c.ShrinkStep <= 0 {
		c.ShrinkStep = 45 * time.Second
	}
	if c.AckDelay <= 0 {
		c.AckDelay = 15 * time.Millisecond
	}
	if c.Handshake <= 0 {
		c.Handshake = 15 * time.Second
	}
	return c
}
