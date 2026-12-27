package tunnel

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func knownTCP(progress, retrans uint64, lastAck time.Duration) tcpState {
	return tcpState{progress: progress, progressOK: true, acked: true, retrans: retrans, retransOK: true, lastAck: lastAck, lastAckOK: true}
}

func TestStuckQueueLineSaysWhatIsUnknown(t *testing.T) {
	// A system with a stand-in progress count and no last ACK time.
	standIn := tcpState{progress: 900, progressOK: true, retrans: 3, retransOK: true}
	for name, c := range map[string]struct {
		s    stuckQueue
		want string
	}{
		"all known": {stuckQueue{447, knownTCP(1000, 1, time.Second), knownTCP(1000, 5, 40*time.Second)},
			", queued at the previous look 447 B, acked since then 0 B, retransmits 5, last ACK 40 s ago"},
		"some acked": {stuckQueue{900, knownTCP(1000, 0, time.Second), knownTCP(1200, 0, time.Second)},
			", queued at the previous look 900 B, acked since then 200 B, retransmits 0, last ACK 1 s ago"},
		"nothing known": {stuckQueue{queuedBefore: 447},
			", queued at the previous look 447 B, acked since then unknown, retransmits unknown, last ACK unknown"},
		"no acked count": {stuckQueue{447, standIn, standIn},
			", queued at the previous look 447 B, acked since then unknown, retransmits 3, last ACK unknown"},
		"first look unreadable": {stuckQueue{queuedBefore: 447, now: knownTCP(1000, 2, 0)},
			", queued at the previous look 447 B, acked since then unknown, retransmits 2, last ACK 0 s ago"},
	} {
		if got := c.s.String(); got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", name, got, c.want)
		}
	}
}

// The stall carries the queue of the look before it and the TCP state of both,
// with one state read for each look that found bytes queued.
func TestStuckQueueCarriesBothLooks(t *testing.T) {
	c, _, stalled, q, _ := uploadWatch(t, []int{900, 447, 447})
	var reads atomic.Int32
	c.tcp = func() tcpState {
		n := uint64(reads.Add(1))
		return knownTCP(1000*n, n, time.Duration(n)*time.Second)
	}
	got := make(chan stuckQueue, 1)
	c.decide = func(v string, _ int64, _ int, _ time.Duration, s *stuckQueue) {
		if (s != nil) != (v == "stalled") {
			t.Errorf("%s: stuck %+v", v, s)
		}
		if s != nil {
			got <- *s
		}
	}
	if _, err := c.Write(make([]byte, 900)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-stalled:
	case <-time.After(2 * time.Second):
		t.Fatal("not stalled")
	}
	s := <-got
	if s.queuedBefore != 447 || s.before.progress != 2000 || s.now.progress != 3000 || s.now.retrans != 3 {
		t.Fatalf("%+v", s)
	}
	if q.count() != 3 || reads.Load() != 3 {
		t.Fatalf("%d queue reads, %d state reads", q.count(), reads.Load())
	}
}

func TestEmptyQueueReadsNoTCPState(t *testing.T) {
	c, _, stalled, _, _ := uploadWatch(t, []int{0})
	var reads atomic.Int32
	c.tcp = func() tcpState { reads.Add(1); return tcpState{} }
	c.decide = func(_ string, _ int64, _ int, _ time.Duration, s *stuckQueue) {
		if s != nil {
			t.Errorf("stuck %+v with an empty queue", s)
		}
	}
	if _, err := c.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-stalled:
	case <-time.After(2 * time.Second):
		t.Fatal("not stalled")
	}
	if reads.Load() != 0 {
		t.Fatalf("%d state reads", reads.Load())
	}
}

// fakeSocket replaces what the system reports about the sockets.
func fakeSocket(t *testing.T, queued int, queueOK bool, state tcpState) {
	t.Helper()
	unsent, tcp := unsentOf, tcpOf
	unsentOf = func(net.Conn) (int, bool) { return queued, queueOK }
	tcpOf = func(net.Conn) tcpState { return state }
	t.Cleanup(func() { unsentOf, tcpOf = unsent, tcp })
}

// stallLine returns the "stalled" decision in the event log.
func stallLine(tt *Tunnel) string {
	for _, e := range tt.log.last(100) {
		if strings.Contains(e.Msg, "stall check: stalled") {
			return e.Msg
		}
	}
	return ""
}

func TestLaterCloseCountsWhatTheQueueHeld(t *testing.T) {
	for name, c := range map[string]struct {
		queued           int
		queueOK          bool
		state            tcpState
		unacked, unknown int64
		line             string
	}{
		"queued": {447, true, knownTCP(1000, 5, 40*time.Second), 1, 0,
			"queued 447 B, last server byte 0 s ago, queued at the previous look 447 B, acked since then 0 B, retransmits 5, last ACK 40 s ago"},
		"queued, no TCP state": {447, true, tcpState{}, 1, 0,
			"queued at the previous look 447 B, acked since then unknown, retransmits unknown, last ACK unknown"},
		"empty":      {0, true, tcpState{}, 0, 0, "queued 0 B"},
		"unreadable": {0, false, tcpState{}, 0, 1, "stalled, written 3 B"},
	} {
		t.Run(name, func(t *testing.T) {
			fakeSocket(t, c.queued, c.queueOK, c.state)
			tt := plainStartTunnel(t, "direct", true, func(b net.Conn) {
				b.Write(make([]byte, 4<<10))
				io.Copy(io.Discard, b)
			})
			conn, code := socksConnect(t, tt.Addr(), "u", "p", "site.example.org:443")
			if code != repSucceeded {
				t.Fatal(code)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := io.ReadFull(conn, make([]byte, 4<<10)); err != nil {
				t.Fatal(err)
			}
			if _, err := conn.Write([]byte("ack")); err != nil {
				t.Fatal(err)
			}
			if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
				t.Fatalf("not closed: %v", err)
			}
			// The counters follow the close by a moment at most.
			var s routeStats
			for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(5 * time.Millisecond) {
				s = tt.Status(0).Stats["direct"]
				if s.Later == 1 && s.LaterUnacked == c.unacked && s.LaterQueueUnknown == c.unknown {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("later %d, unacked %d, queue unknown %d", s.Later, s.LaterUnacked, s.LaterQueueUnknown)
				}
			}
			raw, err := json.Marshal(s)
			if err != nil {
				t.Fatal(err)
			}
			for key, n := range map[string]int64{`"later_unacked":1`: c.unacked, `"later_queue_unknown":1`: c.unknown} {
				if strings.Contains(string(raw), key) != (n == 1) {
					t.Errorf("%s in %s", key, raw)
				}
			}
			line := stallLine(tt)
			if !strings.Contains(line, c.line) {
				t.Errorf("line %q, want %q", line, c.line)
			}
			if c.queued == 0 && strings.Contains(line, "previous look") {
				t.Errorf("details without a queue: %q", line)
			}
		})
	}
}

func TestTrialLaterCloseCountsTheQueue(t *testing.T) {
	shortStalls(t)
	fakeSocket(t, 447, true, tcpState{})
	tt, g, _, _ := trialFixture(t)
	var wg sync.WaitGroup
	defer wg.Wait()
	tt.ways[RouteDirect] = way{timeout: time.Second, dial: func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer b.Close()
			b.Write([]byte("hello"))
			io.Copy(io.Discard, b)
		}()
		return a, nil
	}}
	tc := trialDial(t, tt, g)
	defer tc.Close()
	if _, err := io.ReadFull(tc, make([]byte, 5)); err != nil {
		t.Fatal(err)
	}
	if _, err := tc.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		tt.mu.Lock()
		s := tt.stats[RouteDirect]
		tt.mu.Unlock()
		if s.Later == 1 && s.LaterUnacked == 1 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("later %d, unacked %d", s.Later, s.LaterUnacked)
		}
	}
}

func TestStuckWriteCarriesBothLooks(t *testing.T) {
	c, _, stalled := blockedWatch(t, func() int { return 64 << 10 }, nil)
	var reads atomic.Int32
	c.tcp = func() tcpState { return knownTCP(1000, uint64(reads.Add(1)), time.Second) }
	got := make(chan stuckQueue, 1)
	c.decide = func(_ string, _ int64, _ int, _ time.Duration, s *stuckQueue) {
		if s != nil {
			got <- *s
		}
	}
	go c.Write(make([]byte, 32<<10))
	select {
	case <-stalled:
	case <-time.After(2 * time.Second):
		t.Fatal("not stalled")
	}
	// One state read per look, as before.
	if s := <-got; s.queuedBefore != 64<<10 || s.before.retrans != 1 || s.now.retrans != 2 || reads.Load() != 2 {
		t.Fatalf("%+v after %d reads", s, reads.Load())
	}
	if c.stallQueued != 64<<10 {
		t.Fatal(c.stallQueued)
	}
}

func TestTCPStateOfASocket(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer l.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := l.Accept()
		if err == nil {
			defer c.Close()
			io.Copy(c, c)
		}
	}()
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { c.Close(); <-done }()
	c.Write([]byte("ping"))
	if _, err := io.ReadFull(c, make([]byte, 4)); err != nil {
		t.Fatal(err)
	}
	s := tcpStateOf(viaConn{Conn: c})
	switch runtime.GOOS {
	case "linux", "android":
		if !s.progressOK || !s.acked || !s.retransOK || !s.lastAckOK || s.progress < 4 || s.lastAck > time.Minute {
			t.Fatalf("%+v", s)
		}
	case "darwin":
		if !s.progressOK || s.acked || !s.retransOK || s.lastAckOK {
			t.Fatalf("%+v", s)
		}
	default:
		if s != (tcpState{}) {
			t.Fatalf("%+v", s)
		}
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if s := tcpStateOf(a); s != (tcpState{}) {
		t.Fatalf("not a socket: %+v", s)
	}
}
