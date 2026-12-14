package tunnel

import (
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mrgluek/passage/core/internal/mpath"
)

// TURNExitV2Options are the limits of the turn-v2 side of a TURNExit. Zero
// values mean the defaults. They are separate from turn-v1's own session
// cap. Call SetV2Options before Serve.
//
// A turn-v2 client reaches the exit from several relay source addresses at
// once, all of them shared with other users of the same relay, so nothing here
// is limited per source address: every cap is per session or global.
type TURNExitV2Options struct {
	MaxSessions        int // sessions at once, default 128
	MaxPathsPerSession int // source addresses of one session, default 24
	MaxPaths           int // source addresses over all sessions, default 512
	MaxPathRateKB      int // largest per-path pace a client may ask for, KB/s, default 2048
	SessionRateKB      int // egress and ingress of one session, KB/s, default 4096
	EgressRateKB       int // all sessions together, KB/s, default no cap
}

// TURNExitV2Stats is a snapshot of the turn-v2 side. It holds counts only.
type TURNExitV2Stats struct {
	Sessions, Paths int
}

// turnExitV2 serves multipath sessions: packets of one session arrive from
// several source addresses (relay allocations), possibly cloaked, and go
// back down to those addresses.
type turnExitV2 struct {
	key, cloakKey []byte // mpath packet key, cloak key
	recKey        []byte // record-layer key of turn-v2 sessions
	opt           TURNExitV2Options

	mu     sync.Mutex
	srv    *mpath.Server
	closed bool
	cloaks map[string]*exitCloak // reply framing per source address, bounded
}

// exitCloak frames the replies to one source address.
type exitCloak struct {
	c    *srtpCloak
	seq  atomic.Uint32
	used atomic.Int64 // unix seconds
}

const exitCloakCap = 4096

func newTURNExitV2(key []byte) *turnExitV2 {
	return &turnExitV2{recKey: wssKey(key, nil, "turn-v2"), key: wssKey(key, nil, "turn-v2 mpath"), cloakKey: wssKey(key, nil, "turn-v2 cloak"), cloaks: map[string]*exitCloak{}}
}

// SetV2Options sets the turn-v2 limits. Call it before Serve.
func (e *TURNExit) SetV2Options(o TURNExitV2Options) { e.v2.opt = o }

// V2Stats reports how many turn-v2 sessions and source addresses are live.
func (e *TURNExit) V2Stats() TURNExitV2Stats {
	e.v2.mu.Lock()
	srv := e.v2.srv
	e.v2.mu.Unlock()
	if srv == nil {
		return TURNExitV2Stats{}
	}
	return TURNExitV2Stats{Sessions: srv.Sessions(), Paths: srv.Paths()}
}

// start creates the session table and the accept loop, once.
func (x *turnExitV2) start(e *TURNExit) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.srv != nil || x.closed {
		return
	}
	kb := func(n int) int { return n * 1000 }
	srv, err := mpath.NewServer(mpath.ServerConfig{
		Config:             mpath.Config{Key: x.key},
		MaxSessions:        x.opt.MaxSessions,
		MaxPathsPerSession: x.opt.MaxPathsPerSession,
		MaxPaths:           x.opt.MaxPaths,
		MaxPathRate:        kb(x.opt.MaxPathRateKB),
		SessionRate:        kb(x.opt.SessionRateKB),
		EgressRate:         kb(x.opt.EgressRateKB),
	})
	if err != nil {
		return
	}
	x.srv = srv
	go func() {
		for {
			c, err := srv.Accept()
			if err != nil {
				return
			}
			id := c.Session()
			go e.records(c, func() { c.Close() }, x.recKey, id[:])
		}
	}()
}

func (x *turnExitV2) close() {
	x.mu.Lock()
	x.closed = true
	srv := x.srv
	x.mu.Unlock()
	if srv != nil {
		srv.Close()
	}
}

// handles reports whether b is a turn-v2 packet, cloaked or not.
func (x *turnExitV2) handles(b []byte) bool {
	return len(b) > 0 && (b[0] == srtpFirstByte || b[0] == 3 || b[0] == 4)
}

// packet hands one packet from addr to the session table; the reply goes back
// to addr through conn, framed the way the packet arrived.
func (x *turnExitV2) packet(b []byte, addr net.Addr, conn net.PacketConn) {
	x.mu.Lock()
	srv := x.srv
	x.mu.Unlock()
	if srv == nil {
		return
	}
	if b[0] != srtpFirstByte {
		srv.Input(b, addr, func(p []byte) error { _, err := conn.WriteTo(p, addr); return err })
		return
	}
	inner, ok := srtpUnwrap(x.cloakKey, b)
	if !ok || len(inner) == 0 || inner[0] != 3 && inner[0] != 4 {
		return
	}
	cl := x.cloakFor(addr)
	srv.Input(inner, addr, func(p []byte) error {
		_, err := conn.WriteTo(cl.c.Wrap(cl.seq.Add(1)-1, p), addr)
		return err
	})
}

// cloakFor returns the reply framing of one source address. The table is
// bounded: stale entries go first, then an arbitrary one.
func (x *turnExitV2) cloakFor(addr net.Addr) *exitCloak {
	key := addr.String()
	now := time.Now().Unix()
	x.mu.Lock()
	defer x.mu.Unlock()
	cl := x.cloaks[key]
	if cl == nil {
		if len(x.cloaks) >= exitCloakCap {
			for k, c := range x.cloaks {
				if now-c.used.Load() > 300 {
					delete(x.cloaks, k)
				}
			}
			for k := range x.cloaks {
				if len(x.cloaks) < exitCloakCap {
					break
				}
				delete(x.cloaks, k)
			}
		}
		cl = &exitCloak{c: newSRTPCloak(x.cloakKey)}
		x.cloaks[key] = cl
	}
	cl.used.Store(now)
	return cl
}
