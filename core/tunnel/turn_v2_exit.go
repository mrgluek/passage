package tunnel

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mrgluek/passage/core/internal/handshake"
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
	MaxPathsPerSession int // source addresses of one session, default 48
	MaxPaths           int // source addresses over all sessions, default 1024
	MaxPathRateKB      int // largest per-path pace a client may ask for, KB/s, default 2048
	SessionRateKB      int // egress and ingress of one session, KB/s, default 4096
	EgressRateKB       int // all sessions together, KB/s, default no cap
}

// TURNExitV2Stats is a snapshot of the turn-v2 side. It holds counts only.
type TURNExitV2Stats struct {
	Sessions, Paths int
	Dist            TURNExitV2PathDist
}

// TURNExitV2PathDist is the time sessions spent with 1-2, 3-4, 5-8 and 9+
// paths (see TURNExitV2PathBuckets), the most paths one session held, and the
// sessions started. It is counted at the exit alone.
type TURNExitV2PathDist = mpath.PathDist

// TURNExitV2PathBuckets names the buckets of TURNExitV2PathDist.Secs.
var TURNExitV2PathBuckets = mpath.PathBuckets

// turnExitV2 serves multipath sessions: packets of one session arrive from
// several source addresses (relay allocations), possibly cloaked, and go
// back down to those addresses.
type turnExitV2 struct {
	key, cloakKey []byte // mpath packet key, cloak key
	recKey        []byte // record-layer key of turn-v2 sessions
	sealed        sealedKeys
	keyed         bool // the exit has a key, so clients may use the sealed cloak
	opt           TURNExitV2Options

	srv    atomic.Pointer[mpath.Server]
	mu     sync.Mutex // guards closed and cloaks
	closed bool
	cloaks map[exitPeer]*exitCloak // reply framing per source address, bounded
}

// exitPeer is a source address and the form of the cloak it uses.
type exitPeer struct {
	addr   string
	sealed bool
}

// exitCloak frames the replies to one source address.
type exitCloak struct {
	c    Cloak
	seq  atomic.Uint32
	used atomic.Int64 // unix seconds
}

const exitCloakCap = 4096

func newTURNExitV2(key []byte) *turnExitV2 {
	return &turnExitV2{recKey: wssKey(key, nil, "turn-v2"), key: wssKey(key, nil, "turn-v2 mpath"), cloakKey: wssKey(key, nil, "turn-v2 cloak"), sealed: newSealedKeys(key), cloaks: map[exitPeer]*exitCloak{}}
}

// SetV2Options sets the turn-v2 limits. Call it before Serve.
func (e *TURNExit) SetV2Options(o TURNExitV2Options) { e.v2.opt = o }

// V2Stats reports how many turn-v2 sessions and source addresses are live.
func (e *TURNExit) V2Stats() TURNExitV2Stats {
	srv := e.v2.srv.Load()
	if srv == nil {
		return TURNExitV2Stats{}
	}
	return TURNExitV2Stats{Sessions: srv.Sessions(), Paths: srv.Paths(), Dist: srv.PathDist()}
}

// start creates the session table and the accept loop, once.
func (x *turnExitV2) start(e *TURNExit) error {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.srv.Load() != nil || x.closed {
		return nil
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
		return err
	}
	x.srv.Store(srv)
	go func() {
		for {
			c, err := srv.Accept()
			if err != nil {
				return
			}
			go e.multipathSession(c, x.recKey)
		}
	}()
	return nil
}

// multipathSession serves one turn-v2 session with the protocol its hello
// named. The other one is never tried.
func (e *TURNExit) multipathSession(c *mpath.Conn, recKey []byte) {
	closer := func() { c.Close() }
	id := c.Session()
	if !c.Keyed() {
		if e.required {
			closer()
			return
		}
		e.sessionsV2.Add(1)
		e.records(c, closer, recKey, id[:], turnV2Streams)
		return
	}
	c.SetReadDeadline(time.Now().Add(e.requestWait))
	rec, response, err := e.answer(c, id[:])
	if err != nil {
		closer()
		return
	}
	e.sessionsKeyed.Add(1)
	e.serveRecords(rec, closer, response, turnV2Streams, func() { c.SetReadDeadline(time.Time{}) })
}

// answer reads the handshake request at the start of the stream of session id
// and returns the keyed records and the response to send ahead of them.
func (e *TURNExit) answer(conn net.Conn, id []byte) (*wssRecords, []byte, error) {
	if e.keyed == nil {
		return nil, nil, errors.New("no exit key")
	}
	raw, err := handshake.ReadRequest(conn)
	if err != nil {
		return nil, nil, err
	}
	requestID, err := handshake.RequestID(raw)
	if err != nil {
		return nil, nil, err
	}
	if e.wasAnswered(requestID) { // before it costs a key agreement
		return nil, nil, errRepeatedRequest
	}
	request, err := e.keyed.Accept(raw, id, time.Now())
	if err != nil {
		return nil, nil, err
	}
	if !e.remember(request) {
		return nil, nil, errRepeatedRequest
	}
	response, keys, err := request.Reply()
	if err != nil {
		return nil, nil, err
	}
	return &wssRecords{conn: conn, open: wssAEAD(keys.ClientToExit[:]), seal: wssAEAD(keys.ExitToClient[:])}, response, nil
}

var errRepeatedRequest = errors.New("repeated request")

func (e *TURNExit) wasAnswered(id [16]byte) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	_, ok := e.answered[id]
	return ok
}

// remember adds a request to the table, or reports false when it is there
// already or the table is full.
func (e *TURNExit) remember(request *handshake.Request) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	for id, expires := range e.answered {
		if now.After(expires) {
			delete(e.answered, id)
		}
	}
	if _, ok := e.answered[request.ID]; ok || len(e.answered) >= 4096 {
		return false
	}
	e.answered[request.ID] = request.Expires
	return true
}

func (x *turnExitV2) close() {
	x.mu.Lock()
	x.closed = true
	srv := x.srv.Load()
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
	srv := x.srv.Load()
	if srv == nil {
		return
	}
	if b[0] != srtpFirstByte {
		srv.Input(b, addr, func(p []byte) error { _, err := conn.WriteTo(p, addr); return err })
		return
	}
	inner, sealed, ok := x.unwrap(b, addr)
	if !ok || len(inner) == 0 || inner[0] != 3 && inner[0] != 4 {
		return
	}
	// The reply framing is made when there is a reply, which only happens for
	// a source address the session table accepted: a replayed cloaked packet
	// from a spoofed address costs no state here.
	var cl *exitCloak
	var once sync.Once
	srv.Input(inner, addr, func(p []byte) error {
		once.Do(func() { cl = x.cloakFor(addr, sealed) })
		_, err := conn.WriteTo(cl.c.Wrap(cl.seq.Add(1)-1, p), addr)
		return err
	})
}

// unwrap takes the cloak off a packet from addr and reports which form it had.
func (x *turnExitV2) unwrap(b []byte, addr net.Addr) (inner []byte, sealed, ok bool) {
	sealed = x.sealedFirst(addr)
	for range 2 {
		if sealed {
			inner, ok = x.sealed.unwrap(b)
		} else {
			inner, ok = srtpUnwrap(x.cloakKey, b)
		}
		if ok {
			return inner, sealed, true
		}
		sealed = !sealed
	}
	return nil, false, false
}

// sealedFirst picks the form to try first, the other one costing a wasted
// check. Only clients of an exit with a key use the sealed form, and not those
// at an address that has been answered in the plain one only. An exit without
// a key still opens it, so that such a client is refused at once.
func (x *turnExitV2) sealedFirst(addr net.Addr) bool {
	if !x.keyed {
		return false
	}
	name := addr.String()
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.cloaks[exitPeer{name, false}] == nil || x.cloaks[exitPeer{name, true}] != nil
}

// cloakFor returns the reply framing of one source address. The table is
// bounded: stale entries go first, then an arbitrary one.
func (x *turnExitV2) cloakFor(addr net.Addr, sealed bool) *exitCloak {
	key := exitPeer{addr.String(), sealed}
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
		if sealed {
			cl.c = newSealedCloak(x.sealed)
		}
		x.cloaks[key] = cl
	}
	cl.used.Store(now)
	return cl
}
