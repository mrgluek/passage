package mpath

import (
	"context"
	"crypto/hmac"
	crand "crypto/rand"
	"crypto/sha256"
	"errors"
	"hash"
	"io"
	"math"
	"net"
	"os"
	"sync"
	"time"
)

type path struct {
	id      int
	io      Path               // client paths
	sendFn  func([]byte) error // server paths
	closeFn func()
	addr    net.Addr
	pathID  [8]byte

	baseRate float64
	pacer    pacer

	nextPseq uint32
	ring     [2048]struct {
		pseq uint32
		t    time.Time
	}
	highAcked  uint32
	echo       uint32
	lastEchoed uint32
	win        replayWindow

	confirmed bool
	dead      bool
	attached  bool // set under Conn.mu once the path is registered; packets before that are dropped
	draining  bool // takes no new packets; closed once idle
	drainAt   time.Time
	noteAt    time.Time // client: the close notice went out, the path closes soon
	noteB     []byte
	closeReq  bool // exit: the client is closing this path
	closeAt   time.Time
	lastSend  time.Time
	lastRecv  time.Time
	waitSince time.Time

	srtt, rttvar time.Duration
	hasRTT       bool
	loss         float64
	inflight     int

	sent, acked, lost, rtx int64
}

// replayWindow rejects duplicate and very old pseq values.
type replayWindow struct {
	max  uint32
	bits uint64
}

func (w *replayWindow) accept(n uint32) bool {
	switch {
	case n > w.max:
		if d := n - w.max; d >= 64 {
			w.bits = 0
		} else {
			w.bits <<= d
		}
		w.bits |= 1
		w.max = n
		return true
	case w.max-n >= 64:
		return false
	}
	bit := uint64(1) << (w.max - n)
	if w.bits&bit != 0 {
		return false
	}
	w.bits |= bit
	return true
}

func (p *path) rto(ackDelay time.Duration) time.Duration {
	if !p.hasRTT {
		return 600 * time.Millisecond
	}
	d := p.srtt + max(4*p.rttvar, 20*time.Millisecond) + ackDelay
	return min(max(d, 150*time.Millisecond), 4*time.Second)
}

func (p *path) sample(rtt time.Duration) {
	if !p.hasRTT {
		p.srtt, p.rttvar, p.hasRTT = rtt, rtt/2, true
		return
	}
	diff := p.srtt - rtt
	if diff < 0 {
		diff = -diff
	}
	p.rttvar = (3*p.rttvar + diff) / 4
	p.srtt = (7*p.srtt + rtt) / 8
}

// effRate lowers the pacing rate of a lossy path a little: on a lossy path
// a higher rate adds more loss than throughput.
func (p *path) effRate() float64 { return p.baseRate * (1 - min(0.5, 2*p.loss)) }

// applyRate paces the path at its loss-adjusted rate.
func (p *path) applyRate() { p.pacer.rate = p.effRate() }

type txPkt struct {
	seq     uint32
	payload []byte
	fin     bool
	acked   bool
	lost    bool
	p       *path
	pseq    uint32
	sentAt  time.Time
	retx    int
}

type chunk struct {
	payload []byte
	fin     bool
}

type outPkt struct {
	p *path
	b []byte
}

// Stats is a snapshot of one session.
type Stats struct {
	Paths []PathStats
	// Sent counts data packets sent including resends; Resent only the resends.
	Sent, Resent int64
	// Peak buffer sizes in bytes: queued by Write, unacknowledged, reorder plus read queue.
	PeakSend, PeakInflight, PeakRecv int
	Delivered                        int64 // in-order bytes handed to Read
	Target                           int   // paths the client session currently keeps (0 on the exit)
}

// PathStats describes one path.
type PathStats struct {
	ID                        int
	RTT                       time.Duration
	Loss                      float64
	Rate                      float64
	Inflight                  int
	Sent, Acked, Lost, Resent int64
	Confirmed                 bool
}

// Conn is one session: a reliable ordered byte stream over many paths.
// It implements net.Conn.
type Conn struct {
	cfg    Config
	id     [16]byte
	client bool
	keyed  bool // set before the Conn is handed out, fixed after

	mu     sync.Mutex
	txMac  hash.Hash
	rxMac  hash.Hash
	paths  []*path
	nextID int

	unsent      []chunk
	unsentBytes int
	infl        []*txPkt
	inflBase    uint32
	nextSeq     uint32
	peerWnd     uint32
	closing     bool
	finQueued   bool
	finAcked    bool
	closeAt     time.Time

	rcv       *reorder
	readQ     [][]byte
	readOff   int
	readBytes int
	peerFin   bool

	rxAcc      float64 // received data bytes, decayed with a time constant of one second
	rxAt       time.Time
	peerBusyAt time.Time // client: last packet that carried the exit's backlog mark
	peerBusyFr time.Time // start of the current run of such packets

	ackPending bool
	ackAt      time.Time
	lastAck    time.Time
	unackedRcv int
	ackPath    *path

	created      time.Time
	heard        bool
	lastHeard    time.Time
	unconfDeaths int
	target       int // client: paths worth keeping now
	backlogSince time.Time
	err          error
	rdl, wdl     time.Time

	stats Stats
	rtxN  int64

	capPacer *pacer
	ingress  *dropper
	global   *sharedPacer

	wake     chan struct{}
	readSig  chan struct{}
	writeSig chan struct{}
	done     chan struct{}
	mgr      chan struct{}
	onClose  func()
	dialFn   func(ctx context.Context) (Path, error)
	ctx      context.Context
	cancel   context.CancelFunc
}

func newConn(cfg Config, id [16]byte, client bool) *Conn {
	cfg = cfg.withDefaults()
	tx, rx := "s2c", "c2s"
	if client {
		tx, rx = rx, tx
	}
	c := &Conn{
		cfg: cfg, id: id, client: client, keyed: client && cfg.Keyed,
		txMac:   hmac.New(sha256.New, deriveKey(cfg.Key, tx, id)),
		rxMac:   hmac.New(sha256.New, deriveKey(cfg.Key, rx, id)),
		rcv:     newReorder(cfg.RecvWindow),
		peerWnd: uint32(cfg.RecvWindow),
		created: time.Now(), lastHeard: time.Now(),
		wake: make(chan struct{}, 1), readSig: make(chan struct{}, 1), writeSig: make(chan struct{}, 1),
		done: make(chan struct{}), mgr: make(chan struct{}, 1),
	}
	c.ctx, c.cancel = context.WithCancel(context.Background())
	return c
}

func signal(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (c *Conn) kick() { signal(c.wake) }

// Session returns the session id.
func (c *Conn) Session() [16]byte { return c.id }

// Keyed reports whether the session started with Config.Keyed set.
func (c *Conn) Keyed() bool { return c.keyed }

// Done is closed when the session has ended.
func (c *Conn) Done() <-chan struct{} { return c.done }

// Err returns the reason the session ended, or nil while it runs.
func (c *Conn) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

func (c *Conn) failLocked(err error) {
	if c.err != nil {
		return
	}
	c.err = err
	close(c.done)
	c.cancel()
	for _, p := range append([]*path(nil), c.paths...) {
		c.closePathLocked(p)
	}
	signal(c.readSig)
	signal(c.writeSig)
	if c.onClose != nil {
		go c.onClose()
	}
}

func (c *Conn) fail(err error) {
	c.mu.Lock()
	c.failLocked(err)
	c.mu.Unlock()
}

// closePathLocked drops a path, queues its packets for resend elsewhere.
func (c *Conn) closePathLocked(p *path) {
	if p.dead {
		return
	}
	p.dead = true
	if c.client && !p.confirmed {
		c.unconfDeaths++
	}
	for _, t := range c.infl {
		if t.p == p && !t.acked && !t.lost {
			t.lost = true
			p.inflight--
		}
	}
	for i, q := range c.paths {
		if q == p {
			c.paths = append(c.paths[:i:i], c.paths[i+1:]...)
			break
		}
	}
	if c.ackPath == p {
		c.ackPath = nil
	}
	cl, fn, note := p.io, p.closeFn, p.noteB
	if cl != nil || fn != nil {
		go func() {
			if cl != nil {
				if note != nil {
					cl.Write(note) // the notice again, in case the first was lost
				}
				cl.Close()
			}
			if fn != nil {
				fn()
			}
		}()
	}
	signal(c.mgr)
	c.kick()
}

// attach registers a path. Client paths start sending hello packets.
func (c *Conn) attach(p *path, rate int) *path {
	if rate <= 0 {
		rate = c.cfg.Rate
	}
	p.baseRate = float64(rate)
	p.pacer.rate = p.baseRate
	p.attached = true
	return p
}

// AddPath adds a path at runtime (client side). rate is bytes per second,
// zero for the configured default. The session never errors for this.
func (c *Conn) AddPath(pio Path, rate int) (int, error) {
	now := time.Now()
	c.mu.Lock()
	if c.err != nil {
		err := c.err
		c.mu.Unlock()
		pio.Close()
		return 0, err
	}
	if r, ok := pio.(Rater); ok && rate <= 0 {
		rate = r.Rate()
	}
	p := c.attach(&path{io: pio, lastRecv: now}, rate)
	c.nextID++
	p.id = c.nextID
	rand8(p.pathID[:])
	c.paths = append(c.paths, p)
	c.mu.Unlock()
	go c.readLoop(p)
	c.kick()
	return p.id, nil
}

// DropPath closes one path by id; its packets move to other paths.
func (c *Conn) DropPath(id int) {
	c.mu.Lock()
	for _, p := range c.paths {
		if p.id == id {
			c.closePathLocked(p)
			break
		}
	}
	c.mu.Unlock()
}

func (c *Conn) readLoop(p *path) {
	buf := make([]byte, maxPacketBytes+1)
	for {
		n, err := p.io.Read(buf)
		if err != nil {
			c.mu.Lock()
			c.closePathLocked(p)
			c.mu.Unlock()
			return
		}
		c.receive(p, buf[:n])
	}
}

func (c *Conn) pathAlive() int {
	n := 0
	for _, p := range c.paths {
		if !p.dead && !p.draining {
			n++
		}
	}
	return n
}

// Stats returns a snapshot.
func (c *Conn) Stats() Stats {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.stats
	s.Resent = c.rtxN
	s.Target = c.target
	s.Paths = nil
	for _, p := range c.paths {
		s.Paths = append(s.Paths, PathStats{ID: p.id, RTT: p.srtt, Loss: p.loss, Rate: p.effRate(), Inflight: p.inflight, Sent: p.sent, Acked: p.acked, Lost: p.lost, Resent: p.rtx, Confirmed: p.confirmed})
	}
	return s
}

// ---- net.Conn ----

type addr struct{}

func (addr) Network() string { return "mpath" }
func (addr) String() string  { return "mpath" }

func (c *Conn) LocalAddr() net.Addr  { return addr{} }
func (c *Conn) RemoteAddr() net.Addr { return addr{} }

func (c *Conn) SetDeadline(t time.Time) error {
	c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}
func (c *Conn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.rdl = t
	c.mu.Unlock()
	signal(c.readSig)
	return nil
}
func (c *Conn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.wdl = t
	c.mu.Unlock()
	signal(c.writeSig)
	return nil
}

func wait(sig chan struct{}, done chan struct{}, dl time.Time) error {
	var tc <-chan time.Time
	if !dl.IsZero() {
		d := time.Until(dl)
		if d <= 0 {
			return os.ErrDeadlineExceeded
		}
		t := time.NewTimer(d)
		defer t.Stop()
		tc = t.C
	}
	select {
	case <-sig:
		return nil
	case <-done:
		return nil
	case <-tc:
		return os.ErrDeadlineExceeded
	}
}

func (c *Conn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	for {
		c.mu.Lock()
		if c.closing {
			c.mu.Unlock()
			return 0, ErrClosed
		}
		if c.readBytes > 0 {
			n := 0
			for n < len(b) && len(c.readQ) > 0 {
				k := copy(b[n:], c.readQ[0][c.readOff:])
				n += k
				c.readOff += k
				c.readBytes -= k
				if c.readOff == len(c.readQ[0]) {
					c.readQ[0] = nil
					c.readQ = c.readQ[1:]
					c.readOff = 0
				}
			}
			c.stats.Delivered += int64(n)
			before := c.rcv.next
			c.deliverLocked()
			if c.rcv.next != before { // the reader made room: tell the sender now, not at the next keep-alive
				now := time.Now()
				c.scheduleAck(now, now)
			}
			c.mu.Unlock()
			c.kick()
			return n, nil
		}
		if c.peerFin {
			c.mu.Unlock()
			return 0, io.EOF
		}
		if c.err != nil {
			err := c.err
			c.mu.Unlock()
			return 0, err
		}
		dl := c.rdl
		c.mu.Unlock()
		if err := wait(c.readSig, c.done, dl); err != nil {
			return 0, err
		}
	}
}

func (c *Conn) Write(b []byte) (int, error) {
	total := len(b)
	for len(b) > 0 {
		c.mu.Lock()
		if c.err != nil || c.closing {
			err := c.err
			if err == nil {
				err = ErrClosed
			}
			c.mu.Unlock()
			return total - len(b), err
		}
		if c.unsentBytes < c.cfg.SendBuf {
			for len(b) > 0 && c.unsentBytes < c.cfg.SendBuf {
				n := min(len(b), c.cfg.Chunk)
				c.unsent = append(c.unsent, chunk{payload: append([]byte(nil), b[:n]...)})
				c.unsentBytes += n
				b = b[n:]
			}
			c.stats.PeakSend = max(c.stats.PeakSend, c.unsentBytes)
			c.mu.Unlock()
			c.kick()
			continue
		}
		dl := c.wdl
		c.mu.Unlock()
		if err := wait(c.writeSig, c.done, dl); err != nil {
			return total - len(b), err
		}
	}
	return total, nil
}

// Close flushes queued data, sends a FIN and ends the session once the peer
// acknowledged it (or after a short linger).
func (c *Conn) Close() error {
	c.mu.Lock()
	if c.err == nil && !c.closing {
		c.closing = true
		c.closeAt = time.Now().Add(10 * time.Second)
	}
	c.mu.Unlock()
	signal(c.readSig)
	signal(c.writeSig)
	c.kick()
	return nil
}

// Abort ends the session at once, without a FIN or a linger.
func (c *Conn) Abort() { c.fail(ErrClosed) }

// ---- receive ----

func (c *Conn) deliverLocked() {
	for c.readBytes < c.cfg.ReadBuf && !c.peerFin {
		p, ok := c.rcv.pop()
		if !ok {
			break
		}
		if len(p.payload) > 0 {
			c.readQ = append(c.readQ, p.payload)
			c.readBytes += len(p.payload)
		}
		if p.fin {
			c.peerFin = true
		}
	}
	c.stats.PeakRecv = max(c.stats.PeakRecv, c.readBytes+c.rcv.len()*c.cfg.Chunk)
	if c.readBytes > 0 || c.peerFin {
		signal(c.readSig)
	}
}

func (c *Conn) receive(p *path, b []byte) {
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil || p.dead || !p.attached {
		return
	}
	pk, ok := parse(b, c.rxMac)
	if !ok || pk.session != c.id {
		return
	}
	if pk.flags&flagReset != 0 && !c.closing {
		// Authenticated under this session's key, so no replay window: the
		// exit always sends its reset with the same packet number.
		c.failLocked(ErrReset)
		return
	}
	if !p.win.accept(pk.pseq) {
		return
	}
	if c.ingress != nil && !c.ingress.allow(len(b), now) {
		return
	}
	c.heard = true
	c.lastHeard = now
	p.lastRecv = now
	p.waitSince = time.Time{}
	if !p.confirmed {
		p.confirmed = true
	}
	c.unconfDeaths = 0
	if pk.flags&flagReset != 0 {
		c.failLocked(ErrReset)
		return
	}
	p.echo = max(p.echo, pk.pseq)
	if pk.echo > p.lastEchoed {
		p.lastEchoed = pk.echo
		if e := p.ring[pk.echo%uint32(len(p.ring))]; e.pseq == pk.echo && !e.t.IsZero() {
			p.sample(now.Sub(e.t))
		}
	}
	c.peerWnd = min(pk.wnd, 1<<24)
	if n := len(pk.payload); n > 0 {
		c.rxAcc = c.rxAcc*decay(now.Sub(c.rxAt)) + float64(n)
		c.rxAt = now
	}
	if c.client && pk.flags&flagBacklog != 0 {
		if now.Sub(c.peerBusyAt) > peerBusyHold {
			c.peerBusyFr = now
		}
		c.peerBusyAt = now
	}
	if !c.client && pk.flags&flagClosing != 0 && !p.closeReq {
		p.closeReq, p.draining, p.closeAt = true, true, now
	}
	c.onAck(pk, now)
	if pk.seq != noSeq && !c.peerFin {
		res := c.rcv.insert(pk.seq, rpkt{payload: append([]byte(nil), pk.payload...), fin: pk.flags&flagFin != 0})
		c.unackedRcv++
		c.ackPath = p
		switch {
		case res != insertOK, c.unackedRcv >= 2, c.rcv.len() > 0 && pk.seq != c.rcv.next:
			c.scheduleAck(now, now)
		default:
			c.scheduleAck(now, now.Add(c.cfg.AckDelay))
		}
		c.deliverLocked()
	}
	if pk.flags&flagPing != 0 {
		c.ackPath = p
		c.scheduleAck(now, now)
	}
	if c.closing && c.finAcked && c.peerFin {
		c.failLocked(ErrClosed)
		return
	}
	c.kick()
}

func (c *Conn) scheduleAck(now, at time.Time) {
	if min := c.lastAck.Add(5 * time.Millisecond); at.Before(min) {
		at = min
	}
	if !c.ackPending || at.Before(c.ackAt) {
		c.ackAt = at
	}
	c.ackPending = true
}

// onAck applies cumulative and selective acknowledgements.
func (c *Conn) onAck(pk packet, now time.Time) {
	if pk.cum > c.nextSeq {
		return
	}
	mark := func(t *txPkt) {
		if t.acked {
			return
		}
		t.acked = true
		p := t.p
		if !t.lost {
			p.inflight--
		}
		t.lost = false
		if t.retx == 0 {
			p.acked++
			p.loss *= 0.98
			p.applyRate()
			p.highAcked = max(p.highAcked, t.pseq)
		}
		t.payload = nil
		if t.fin {
			c.finAcked = true
		}
	}
	for len(c.infl) > 0 && c.infl[0].seq < pk.cum {
		mark(c.infl[0])
		c.infl = c.infl[1:]
		c.inflBase++
	}
	for _, r := range pk.sack {
		for s := max(r.start, c.inflBase); s < r.end && s < c.nextSeq; s++ {
			mark(c.infl[s-c.inflBase])
		}
	}
	signal(c.writeSig)
}

// ---- send ----

func (c *Conn) windowTarget() int {
	var rate float64
	var rtt time.Duration = 100 * time.Millisecond
	for _, p := range c.paths {
		rate += p.effRate()
		if p.hasRTT {
			rtt = max(rtt, p.srtt)
		} else {
			rtt = max(rtt, 300*time.Millisecond)
		}
	}
	n := int(rate / float64(c.cfg.Chunk) * (rtt + 100*time.Millisecond).Seconds() * 1.5)
	return min(max(n, 16), c.cfg.SendWindow)
}

func (c *Conn) pathCap(p *path) int {
	rtt := 300 * time.Millisecond
	if p.hasRTT {
		rtt = p.srtt + 4*p.rttvar + 100*time.Millisecond
	}
	return int(p.effRate()*rtt.Seconds()/float64(c.cfg.Chunk)) + 4
}

// pick chooses a path that may send now. ready is false and wakeAt is set
// when every candidate is paced; nil, zero when no path can take data.
func (c *Conn) pick(now time.Time, avoid *path, capped bool) (best *path, wakeAt time.Time) {
	best, wakeAt = c.pickFrom(now, avoid, capped, false)
	if best == nil && wakeAt.IsZero() {
		// A draining path or the path that lost the packet is better than none.
		best, wakeAt = c.pickFrom(now, avoid, capped, true)
	}
	return
}

func (c *Conn) pickFrom(now time.Time, avoid *path, capped, relaxed bool) (best *path, wakeAt time.Time) {
	limit := c.global.readyAt()
	if c.capPacer != nil {
		if t := c.capPacer.readyAt(); t.After(limit) {
			limit = t
		}
	}
	var bestScore float64
	cands := 0
	for _, p := range c.paths {
		if p.dead || p.closing() || !relaxed && (p == avoid || p.draining) && len(c.paths) > 1 {
			continue
		}
		if capped && p.inflight >= c.pathCap(p) {
			continue
		}
		cands++
		at := p.pacer.readyAt()
		if limit.After(at) {
			at = limit
		}
		if at.After(now) {
			if wakeAt.IsZero() || at.Before(wakeAt) {
				wakeAt = at
			}
			continue
		}
		score := float64(p.inflight)/max(p.effRate(), 1) + p.loss
		if best == nil || score < bestScore {
			best, bestScore = p, score
		}
	}
	return
}

func (c *Conn) build(p *path, t *txPkt, flags byte, now time.Time) []byte {
	if !c.client && !c.backlogSince.IsZero() {
		flags |= flagBacklog
	}
	pk := packet{typ: typeData, flags: flags, session: c.id, seq: noSeq, cum: c.rcv.next, wnd: uint32(c.cfg.RecvWindow), echo: p.echo}
	p.nextPseq++
	pk.pseq = p.nextPseq
	if t != nil {
		pk.seq, pk.payload = t.seq, t.payload
		if t.fin {
			pk.flags |= flagFin
		}
		t.pseq, t.p, t.sentAt = pk.pseq, p, now
	}
	pk.sack = c.rcv.ranges(maxRanges)
	if c.client && (!p.confirmed || flags&flagClosing != 0) { // a close notice names its path, like a hello
		pk.typ = typeHello
		pk.pathID = p.pathID
		pk.unix = now.Unix()
		pk.rate = uint32(p.baseRate)
		if c.heard {
			pk.flags |= flagRejoin
		}
		if c.keyed {
			pk.flags |= flagKeyed
		}
	}
	p.ring[pk.pseq%uint32(len(p.ring))] = struct {
		pseq uint32
		t    time.Time
	}{pk.pseq, now}
	p.lastSend = now
	if t != nil || flags&flagPing != 0 {
		if p.waitSince.IsZero() {
			p.waitSince = now
		}
	}
	c.ackPending, c.unackedRcv = false, 0
	c.lastAck = now
	b := pk.marshal(make([]byte, 0, fixedLen+len(pk.sack)*8+helloLen+len(pk.payload)+tagLen), c.txMac)
	// Every packet, acks and pings included, counts against the pacers.
	p.pacer.take(len(b), now)
	if c.capPacer != nil {
		c.capPacer.take(len(b), now)
	}
	c.global.take(len(b), now)
	return b
}

func (c *Conn) transmit(p *path, t *txPkt, now time.Time, out *[]outPkt) {
	b := c.build(p, t, 0, now)
	p.sent++
	p.inflight++
	c.stats.Sent++
	if t.retx > 0 {
		p.rtx++
		c.rtxN++
	}
	*out = append(*out, outPkt{p, b})
}

func (c *Conn) detectLoss(now time.Time) (next time.Time) {
	for _, t := range c.infl {
		if t.acked || t.lost {
			continue
		}
		p := t.p
		rto := p.rto(c.cfg.AckDelay) << min(t.retx, 4)
		if t.pseq+3 <= p.highAcked || now.Sub(t.sentAt) >= rto {
			t.lost = true
			p.inflight--
			p.lost++
			p.loss = p.loss*0.98 + 0.02
			p.applyRate()
			continue
		}
		if at := t.sentAt.Add(rto); next.IsZero() || at.Before(next) {
			next = at
		}
	}
	return
}

// step does all due work and returns the packets to write and the next time it needs to run.
func (c *Conn) step(now time.Time) (out []outPkt, next time.Time) {
	next = now.Add(time.Hour)
	upd := func(t time.Time) {
		if !t.IsZero() && t.Before(next) {
			next = t
		}
	}
	// Dead paths and keepalives.
	for _, p := range append([]*path(nil), c.paths...) {
		if !p.waitSince.IsZero() && now.Sub(p.waitSince) > c.cfg.DeadAfter {
			c.closePathLocked(p)
			continue
		}
		if p.closeReq {
			if p.inflight <= 0 || now.Sub(p.closeAt) >= c.cfg.DeadAfter {
				c.closePathLocked(p)
				continue
			}
			upd(p.closeAt.Add(c.cfg.DeadAfter))
		}
		ka := c.cfg.KeepAlive
		if !p.confirmed {
			ka = 500 * time.Millisecond
		}
		if now.Sub(p.lastSend) >= ka {
			out = append(out, outPkt{p, c.build(p, nil, flagPing, now)})
		}
		upd(p.lastSend.Add(ka))
		if !p.waitSince.IsZero() {
			upd(p.waitSince.Add(c.cfg.DeadAfter + time.Millisecond))
		}
	}
	// Grace counts silence from the peer, not the number of paths: a client
	// whose exit lost the session keeps getting fresh, unanswered paths.
	if now.Sub(c.lastHeard) > c.cfg.Grace {
		if c.client && !c.heard {
			c.failLocked(ErrHandshake)
		} else {
			c.failLocked(ErrNoPaths)
		}
		return
	}
	upd(c.lastHeard.Add(c.cfg.Grace + time.Millisecond))
	if c.client && !c.heard {
		if now.Sub(c.created) > c.cfg.Handshake {
			c.failLocked(ErrHandshake)
			return
		}
		upd(c.created.Add(c.cfg.Handshake + time.Millisecond))
	}
	if c.closing {
		if now.After(c.closeAt) {
			c.failLocked(ErrClosed)
			return
		}
		upd(c.closeAt)
		if !c.finQueued && len(c.unsent) == 0 {
			c.unsent = append(c.unsent, chunk{fin: true})
			c.finQueued = true
		}
		if c.finAcked && (c.peerFin || now.After(c.closeAt.Add(-9*time.Second))) {
			c.failLocked(ErrClosed)
			return
		}
	}

	upd(c.detectLoss(now))

	// Resends first, then new data, within window and pacing.
	for sent := 0; sent < 128; sent++ {
		var rt *txPkt
		for _, t := range c.infl {
			if t.lost && !t.acked {
				rt = t
				break
			}
		}
		if rt != nil {
			p, at := c.pick(now, rt.p, false)
			if p == nil {
				upd(at)
				break
			}
			rt.lost = false
			rt.retx++
			c.transmit(p, rt, now, &out)
			continue
		}
		if len(c.unsent) == 0 {
			break
		}
		if len(c.infl) >= min(c.windowTarget(), int(c.peerWnd)) || c.nextSeq == noSeq-1 {
			if c.nextSeq == noSeq-1 {
				c.failLocked(errSeqSpace)
				return
			}
			break
		}
		p, at := c.pick(now, nil, true)
		if p == nil {
			upd(at)
			break
		}
		ch := c.unsent[0]
		c.unsent[0] = chunk{}
		c.unsent = c.unsent[1:]
		c.unsentBytes -= len(ch.payload)
		t := &txPkt{seq: c.nextSeq, payload: ch.payload, fin: ch.fin}
		c.nextSeq++
		c.infl = append(c.infl, t)
		c.stats.PeakInflight = max(c.stats.PeakInflight, len(c.infl)*c.cfg.Chunk)
		c.transmit(p, t, now, &out)
		signal(c.writeSig)
	}
	if len(c.unsent) >= 8 {
		if c.backlogSince.IsZero() {
			c.backlogSince = now
		}
	} else {
		c.backlogSince = time.Time{}
	}
	if c.unsentBytes < c.cfg.SendBuf {
		signal(c.writeSig)
	}

	if c.ackPending {
		if !c.ackAt.After(now) {
			p := c.ackPath
			if p == nil || p.dead {
				for _, q := range c.paths {
					p = q
					break
				}
			}
			if p != nil {
				out = append(out, outPkt{p, c.build(p, nil, 0, now)})
			} else {
				c.ackPending = false
			}
		}
		if c.ackPending {
			upd(c.ackAt)
		}
	}
	return
}

func (c *Conn) pump() {
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		now := time.Now()
		c.mu.Lock()
		out, next := c.step(now)
		c.mu.Unlock()
		for _, o := range out {
			var err error
			if o.p.io != nil {
				_, err = o.p.io.Write(o.b)
			} else if o.p.sendFn != nil {
				err = o.p.sendFn(o.b)
			}
			if err != nil {
				c.mu.Lock()
				c.closePathLocked(o.p)
				c.mu.Unlock()
			}
		}
		select {
		case <-c.done:
			return
		default:
		}
		if len(out) > 0 {
			continue
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(max(time.Until(next), 0))
		select {
		case <-c.wake:
		case <-timer.C:
		case <-c.done:
			return
		}
	}
}

// peerBusyHold is how long the exit's backlog mark counts after the last packet that carried it.
const peerBusyHold = 500 * time.Millisecond

// busyLocked reports whether a backlog, ours or the exit's, has been waiting
// long enough to justify more paths.
func (c *Conn) busyLocked(now time.Time) bool {
	if !c.backlogSince.IsZero() && now.Sub(c.backlogSince) >= 100*time.Millisecond {
		return true
	}
	return now.Sub(c.peerBusyAt) < peerBusyHold && now.Sub(c.peerBusyFr) >= 100*time.Millisecond
}

func decay(d time.Duration) float64 {
	if d <= 0 {
		return 1
	}
	return math.Exp(-d.Seconds())
}

// receivingLocked reports whether data arrives at a pace that keeps the
// paths worth having (a quarter of one path's rate, over about a second).
func (c *Conn) receivingLocked(now time.Time) bool {
	return c.rxAcc*decay(now.Sub(c.rxAt)) >= float64(c.cfg.Rate)/4
}

// closing reports whether a notice that the path is being closed was sent or received.
func (p *path) closing() bool { return p.closeReq || !p.noteAt.IsZero() }

func rand8(b []byte) { crand.Read(b) }

var errSeqSpace = errors.New("mpath: sequence space exhausted")

// drainOneLocked stops sending new packets on the path used least recently.
// finishDrainLocked closes it once its packets are acknowledged.
func (c *Conn) drainOneLocked(now time.Time) bool {
	var victim *path
	for _, p := range c.paths {
		if p.dead || p.draining {
			continue
		}
		if !p.confirmed {
			return false
		}
		if victim == nil || p.lastSend.Before(victim.lastSend) {
			victim = p
		}
	}
	if victim == nil {
		return false
	}
	victim.draining, victim.drainAt = true, now
	c.kick()
	return true
}

// undrainLocked puts draining paths back into use, all of them or at most n
// (n < 0 means all). A path that has already sent its close notice stays out.
func (c *Conn) undrainLocked(n int) {
	for _, p := range c.paths {
		if p.draining && !p.closing() {
			p.draining = false
			if n--; n == 0 {
				return
			}
		}
	}
}

// finishDrainLocked closes draining paths that have no packets in flight, or
// that have been draining longer than DeadAfter; the rest are resent elsewhere.
// The exit gets a notice first and the path closes a round trip later. The
// last working path is never closed: it goes back into use.
func (c *Conn) finishDrainLocked(now time.Time) {
	for _, p := range append([]*path(nil), c.paths...) {
		if !p.draining {
			continue
		}
		if !p.noteAt.IsZero() {
			if now.Sub(p.noteAt) >= min(max(p.srtt+50*time.Millisecond, 100*time.Millisecond), c.cfg.DeadAfter) {
				c.closePathLocked(p)
			}
			continue
		}
		if p.inflight > 0 && now.Sub(p.drainAt) < c.cfg.DeadAfter {
			continue
		}
		if c.pathAlive() == 0 {
			p.draining = false
			continue
		}
		if r, ok := p.io.(Retirer); ok {
			r.Retire()
		}
		if p.io == nil {
			c.closePathLocked(p)
			continue
		}
		ack, unacked, last := c.ackPending, c.unackedRcv, c.lastAck
		p.noteB = c.build(p, nil, flagPing|flagClosing, now)
		c.ackPending, c.unackedRcv, c.lastAck = ack, unacked, last
		p.noteAt = now
		go p.io.Write(p.noteB)
	}
}
