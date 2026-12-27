package tunnel

import (
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultFirstResponseTimeout = 8 * time.Second
	defaultResponseStallTimeout = 20 * time.Second
)

// A quiet period after a late write closes the connection only while it looks
// like the early freeze the rule was made for: a young connection that has
// received some data, but not much. Anything older, bigger or smaller stays
// open: after a short exchange an idle client is the likelier cause.
const (
	earlyFreezeAge      = time.Minute
	earlyFreezeMinBytes = 4 << 10
	earlyFreezeBytes    = 32 << 10
	// A connection that sent more than this is an upload: a small reply
	// after a big request is normal and slow to come.
	earlyFreezeUpload = 128 << 10
)

func earlyFreeze(age time.Duration, received, sent int64) bool {
	return age <= earlyFreezeAge && received >= earlyFreezeMinBytes &&
		received <= earlyFreezeBytes && sent <= earlyFreezeUpload
}

// tlsHandshakeByte starts a TLS handshake record.
const tlsHandshakeByte = 0x16

// Variables allow short deadlines in tests.
var firstResponseTimeout = defaultFirstResponseTimeout

// unsentOf reads the send queue; tests replace it.
var unsentOf = unsentBytes

// tcpOf reads the TCP state; tests replace it.
var tcpOf = tcpStateOf

var responseStallTimeout = defaultResponseStallTimeout

// responseWatch waits for a reply after all writes have completed, and watches
// a write that does not complete.
type responseWatch struct {
	net.Conn
	mu                     sync.Mutex
	timer                  *time.Timer
	first, pending, closed bool
	generation             uint64
	writing                int
	// reads counts server reads. A reply that arrives while a write is still
	// running is not waited for again when that write ends.
	reads                  uint64
	firstLimit, laterLimit time.Duration
	success                func()
	stalled                func(bool)
	// keepLate, when set, is asked at a later-reply expiry whether the
	// connection should stay open: true keeps it and waits for the next write.
	keepLate func() bool
	// Unix nanoseconds of the last bytes read from and written to the server.
	lastRead, lastWrite atomic.Int64
	// Size of the last write to the server.
	lastWriteN atomic.Int64
	written    atomic.Int64
	freeze     *freezeWatch
	// unsent returns the bytes the system still holds in the send queue of
	// the connection; nil or ok false when unknown.
	unsent func() (int, bool)
	// A quiet period ends while the queue shrinks: the app is still
	// delivering, the wait is not for a reply yet.
	queueSeen  bool
	lastQueued int
	lastTCP    tcpState
	// stallQueued is the queue at the "stalled" decision (-1 unknown), set
	// before stalled runs.
	stallQueued int
	// While a write runs, writeTimer looks at it once a period: the queue,
	// the acknowledged bytes and the server reads of the last look.
	writeTimer *time.Timer
	writeGen   uint64
	writeSeen  bool
	writeQueue int
	writeTCP   tcpState
	writeReads uint64
	// tcp returns the TCP state; while its progress is unknown a running
	// write is never judged.
	tcp func() tcpState
	// decide, when set, gets each expiry decision: "waiting", "kept" or
	// "stalled", the bytes written, the bytes still queued (-1 unknown) and
	// the time since the last server byte (zero when none). stuck is set only
	// for "stalled" with bytes still queued.
	decide func(verdict string, written int64, queued int, quiet time.Duration, stuck *stuckQueue)
	// deferSuccess: the first server byte is not a success; success runs when
	// a read starts with a TLS record (plain-start ports, greeting first).
	deferSuccess bool
	tlsSeen      bool
}

// plainPending: a plain-start connection that has not shown a TLS record.
func (c *responseWatch) plainPending() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.deferSuccess && !c.tlsSeen
}

// awaiting reports whether a write still waits for a server reply.
func (c *responseWatch) awaiting() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pending || c.writing > 0
}

// watchFreeze closes the connection when the server stops inside a TLS
// record, early in the connection; onFreeze gets the KB received so far.
func (c *responseWatch) watchFreeze(onFreeze func(kb int64)) {
	c.freeze = newFreezeWatch(func(kb int64) {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return
		}
		c.closed = true
		c.stopTimerLocked()
		c.stopWriteTimerLocked()
		c.mu.Unlock()
		onFreeze(kb)
		c.Conn.Close()
	})
}

// quiet reports how long ago the server last sent bytes and the app last
// wrote to it; zero when it never happened.
func (c *responseWatch) quiet() (read, write time.Duration) {
	now := time.Now().UnixNano()
	if t := c.lastRead.Load(); t != 0 {
		read = time.Duration(now - t)
	}
	if t := c.lastWrite.Load(); t != 0 {
		write = time.Duration(now - t)
	}
	return read, write
}

// lastWriteInfo gives the size of the last write to the server and the gap
// from the last server read to that write; ok is false before any write and
// gap is 0 unless the write came after a read.
func (c *responseWatch) lastWriteInfo() (size int64, gap time.Duration, ok bool) {
	c.mu.Lock()
	w, n := c.lastWrite.Load(), c.lastWriteN.Load()
	c.mu.Unlock()
	if w == 0 {
		return 0, 0, false
	}
	if r := c.lastRead.Load(); r != 0 && w > r {
		gap = time.Duration(w - r)
	}
	return n, gap, true
}

func watchResponses(c net.Conn, success func(), stalled func(bool)) net.Conn {
	return watchResponsesKeep(c, success, stalled, nil)
}

// watchResponsesKeep is watchResponses where a quiet period after earlier
// replies may leave the connection open: many protocols send acknowledgements
// that get no answer, so silence after a write is not proof of a dead path.
func watchResponsesKeep(c net.Conn, success func(), stalled func(bool), keepLate func() bool) net.Conn {
	w := &responseWatch{Conn: c, first: true, firstLimit: firstResponseTimeout, laterLimit: responseStallTimeout, success: success, stalled: stalled, keepLate: keepLate}
	w.unsent = func() (int, bool) { return unsentOf(c) }
	w.tcp = func() tcpState { return tcpOf(c) }
	return w
}

// stallVerdictFilter says for one connection whether a stall decision is worth
// a log line: every "stalled", and the other verdicts only when they differ
// from the one before, so a kept or draining connection does not fill the log.
func stallVerdictFilter() func(verdict string) bool {
	var mu sync.Mutex
	last := ""
	return func(verdict string) bool {
		mu.Lock()
		defer mu.Unlock()
		repeat := verdict == last
		last = verdict
		return verdict == "stalled" || !repeat
	}
}

// stallCheckLine words a stall decision; unknown parts are left out.
func stallCheckLine(route, verdict string, written int64, queued int, quiet time.Duration) string {
	line := fmt.Sprintf("%s: stall check: %s, written %d B", route, verdict, written)
	if queued >= 0 {
		line += fmt.Sprintf(", queued %d B", queued)
	}
	if quiet > 0 {
		return line + fmt.Sprintf(", last server byte %d s ago", int(quiet.Seconds()))
	}
	return line + ", no server byte yet"
}

// stuckQueue describes a send queue that was not empty at a stall: its length
// at the previous look and the TCP state at both looks.
type stuckQueue struct {
	queuedBefore int
	before, now  tcpState
}

// String words the rest of the stall check line; what the system does not
// tell is "unknown".
func (s *stuckQueue) String() string {
	acked, retrans, lastAck := "unknown", "unknown", "unknown"
	if s.before.acked && s.now.acked && s.now.progress >= s.before.progress {
		acked = fmt.Sprintf("%d B", s.now.progress-s.before.progress)
	}
	if s.now.retransOK {
		retrans = fmt.Sprint(s.now.retrans)
	}
	if s.now.lastAckOK {
		lastAck = fmt.Sprintf("%d s ago", int(s.now.lastAck.Seconds()))
	}
	return fmt.Sprintf(", queued at the previous look %d B, acked since then %s, retransmits %s, last ACK %s", s.queuedBefore, acked, retrans, lastAck)
}

// report passes a decision to w.decide.
func (c *responseWatch) report(verdict string, queued int, stuck *stuckQueue) {
	if c.decide == nil {
		return
	}
	read, _ := c.quiet()
	c.decide(verdict, c.written.Load(), queued, read, stuck)
}
func (c *responseWatch) stopTimerLocked() {
	c.generation++
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
}
func (c *responseWatch) armLocked() {
	c.stopTimerLocked()
	if c.closed || !c.pending || c.writing > 0 {
		return
	}
	generation := c.generation
	limit := c.laterLimit
	if c.first {
		limit = c.firstLimit
	}
	c.timer = time.AfterFunc(limit, func() { c.expire(generation) })
}

func (c *responseWatch) stopWriteTimerLocked() {
	c.writeGen++
	if c.writeTimer != nil {
		c.writeTimer.Stop()
		c.writeTimer = nil
	}
}

func (c *responseWatch) armWriteLocked() {
	c.stopWriteTimerLocked()
	if c.closed || c.writing == 0 || c.unsent == nil || c.tcp == nil {
		return
	}
	generation := c.writeGen
	c.writeTimer = time.AfterFunc(c.laterLimit, func() { c.expireWrite(generation) })
}

// expireWrite handles a write that has run for a whole period. It is a stall
// when bytes are queued and, since the last look, the queue has not changed,
// the server has acknowledged nothing and has sent nothing. A slow upload
// moves the queue or the acknowledged count.
func (c *responseWatch) expireWrite(generation uint64) {
	live := func() bool { return !c.closed && c.writing > 0 && c.writeGen == generation }
	c.mu.Lock()
	if !live() {
		c.mu.Unlock()
		return
	}
	c.mu.Unlock()
	queued, queueOK := c.unsent()
	tcp := c.tcp()
	c.mu.Lock()
	if !live() || !queueOK || !tcp.progressOK {
		c.mu.Unlock()
		return
	}
	if queued <= 0 || !c.writeSeen || queued != c.writeQueue || tcp.progress != c.writeTCP.progress || c.reads != c.writeReads {
		c.writeSeen, c.writeQueue, c.writeTCP, c.writeReads = queued > 0, queued, tcp, c.reads
		c.armWriteLocked()
		c.mu.Unlock()
		c.report("waiting", queued, nil)
		return
	}
	stuck := &stuckQueue{queuedBefore: c.writeQueue, before: c.writeTCP, now: tcp}
	c.stallQueued = queued
	c.closed = true
	c.stopTimerLocked()
	c.stopWriteTimerLocked()
	first := c.first
	c.mu.Unlock()
	c.report("stalled", queued, stuck)
	c.stalled(first)
	c.Conn.Close()
}

// waitAgain reports a "waiting" decision, then starts the next period unless
// something else has touched the watch meanwhile.
func (c *responseWatch) waitAgain(generation uint64, queued int) {
	c.report("waiting", queued, nil)
	c.mu.Lock()
	if c.generation == generation {
		c.armLocked()
	}
	c.mu.Unlock()
}

// expire handles the end of a quiet period. It runs once per period per
// connection that waited for a reply: at most one send-queue read and, when
// bytes are queued, one TCP state read.
func (c *responseWatch) expire(generation uint64) {
	live := func() bool { return c.pending && !c.closed && c.writing == 0 && c.generation == generation }
	c.mu.Lock()
	if !live() {
		c.mu.Unlock()
		return
	}
	queued := -1
	var tcp tcpState
	if c.unsent != nil {
		c.mu.Unlock()
		q, ok := c.unsent()
		if ok && q > 0 && c.tcp != nil {
			tcp = c.tcp()
		}
		c.mu.Lock()
		if !live() {
			c.mu.Unlock()
			return
		}
		if ok {
			queued = q
		}
		if queued > 0 && (!c.queueSeen || queued < c.lastQueued) {
			c.queueSeen, c.lastQueued, c.lastTCP = true, queued, tcp
			c.mu.Unlock()
			c.waitAgain(generation, queued)
			return
		}
		// The queue emptied since the last period: the server gets one
		// full period to answer.
		if queued == 0 && c.queueSeen {
			c.queueSeen = false
			c.mu.Unlock()
			c.waitAgain(generation, queued)
			return
		}
	}
	c.queueSeen = false
	// A queue that is still full and no longer shrinking is a stall, never "kept".
	if queued <= 0 && !c.first && c.keepLate != nil {
		c.mu.Unlock()
		keep := c.keepLate()
		c.mu.Lock()
		if !live() {
			c.mu.Unlock()
			return
		}
		if keep {
			c.pending = false // wait for the next write
			c.mu.Unlock()
			c.report("kept", queued, nil)
			return
		}
	}
	c.closed = true
	first := c.first
	// A queue that reaches here was seen before: it was not empty then either.
	var stuck *stuckQueue
	if queued > 0 {
		stuck = &stuckQueue{queuedBefore: c.lastQueued, before: c.lastTCP, now: tcp}
	}
	c.stallQueued = queued
	c.mu.Unlock()
	c.report("stalled", queued, stuck)
	c.stalled(first)
	c.Conn.Close()
}
func (c *responseWatch) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return c.Conn.Write(b)
	}
	c.mu.Lock()
	c.writing++
	c.stopTimerLocked()
	readsBefore := c.reads
	if c.writing == 1 {
		c.writeSeen = false
		c.armWriteLocked()
	}
	c.mu.Unlock()
	n, err := c.Conn.Write(b)
	if n > 0 {
		c.written.Add(int64(n))
	}
	c.mu.Lock()
	c.writing--
	if n > 0 {
		// Under mu, so lastWriteInfo sees the time and size of one write.
		c.lastWrite.Store(time.Now().UnixNano())
		c.lastWriteN.Store(int64(n))
		c.queueSeen = false
	}
	if n > 0 && err == nil && c.reads == readsBefore {
		c.pending = true
	}
	if c.writing == 0 {
		c.stopWriteTimerLocked()
		c.armLocked()
	}
	c.mu.Unlock()
	return n, err
}
func (c *responseWatch) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.lastRead.Store(time.Now().UnixNano())
		if c.freeze != nil {
			c.freeze.feed(b[:n])
		}
		c.mu.Lock()
		c.reads++
		if !c.closed {
			first := c.first
			c.first, c.pending = false, false
			c.stopTimerLocked()
			// Serialize the first byte with expiry and subsequent writes.
			if c.deferSuccess {
				if !c.tlsSeen && b[0] == tlsHandshakeByte {
					c.tlsSeen = true
					if c.success != nil {
						c.success()
					}
				}
			} else if first && c.success != nil {
				c.success()
			}
		}
		c.mu.Unlock()
	}
	return n, err
}
func (c *responseWatch) Close() error {
	c.mu.Lock()
	c.closed = true
	c.stopTimerLocked()
	c.stopWriteTimerLocked()
	c.mu.Unlock()
	if c.freeze != nil {
		c.freeze.stop()
	}
	return c.Conn.Close()
}
func (c *responseWatch) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Close()
}
