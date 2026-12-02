package tunnel

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// queueScript is a send queue that reads the given lengths in turn, then the last.
type queueScript struct {
	mu    sync.Mutex
	steps []int
	calls int
}

func (q *queueScript) read() (int, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	i := min(q.calls, len(q.steps)-1)
	q.calls++
	return q.steps[i], true
}

func (q *queueScript) count() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.calls
}

func uploadWatch(t *testing.T, steps []int) (c *responseWatch, peer net.Conn, stalled chan struct{}, q *queueScript, verdicts *[]string) {
	t.Helper()
	setStalls(t, 60*time.Millisecond, 60*time.Millisecond)
	a, b := net.Pipe()
	go io.Copy(io.Discard, b)
	stalled = make(chan struct{})
	var once sync.Once
	c = watchResponses(a, nil, func(bool) { once.Do(func() { close(stalled) }) }).(*responseWatch)
	q = &queueScript{steps: steps}
	c.unsent = q.read
	var mu sync.Mutex
	verdicts = new([]string)
	c.decide = func(v string, written int64, queued int, quiet time.Duration) {
		mu.Lock()
		*verdicts = append(*verdicts, v)
		mu.Unlock()
	}
	t.Cleanup(func() { c.Close(); b.Close() })
	return c, b, stalled, q, verdicts
}

func TestBigUploadWithTinyReplyIsNotAStall(t *testing.T) {
	for _, first := range []bool{true, false} {
		// The queue drains over several periods, longer than the stall limit.
		c, _, stalled, q, _ := uploadWatch(t, []int{900 << 10, 800 << 10, 700 << 10, 600 << 10, 500 << 10, 400 << 10, 300 << 10, 200 << 10})
		c.first = first
		if _, err := c.Write(make([]byte, 1<<20)); err != nil {
			t.Fatal(err)
		}
		select {
		case <-stalled:
			t.Fatalf("first=%v: draining upload marked stalled after %d queue reads", first, q.count())
		case <-time.After(5 * responseStallTimeout):
		}
		if q.count() < 3 {
			t.Fatalf("first=%v: queue read %d times, want at least 3", first, q.count())
		}
	}
}

func TestStuckQueueIsStillAStall(t *testing.T) {
	c, _, stalled, q, verdicts := uploadWatch(t, []int{500 << 10})
	if _, err := c.Write(make([]byte, 1<<20)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-stalled:
	case <-time.After(2 * time.Second):
		t.Fatal("stuck queue was not detected")
	}
	if q.count() != 2 {
		t.Fatalf("queue read %d times, want 2 (one wait, one stall)", q.count())
	}
	if got := *verdicts; len(got) != 2 || got[0] != "waiting" || got[1] != "stalled" {
		t.Fatalf("decisions %v, want [waiting stalled]", got)
	}
}

func TestEmptyQueueSilenceIsAStall(t *testing.T) {
	c, _, stalled, q, _ := uploadWatch(t, []int{0})
	c.Write([]byte("x"))
	select {
	case <-stalled:
	case <-time.After(2 * time.Second):
		t.Fatal("silence with an empty queue was not detected")
	}
	if q.count() != 1 {
		t.Fatalf("queue read %d times, want 1", q.count())
	}
}

func TestQueueIsReadOncePerPeriod(t *testing.T) {
	c, _, _, q, _ := uploadWatch(t, []int{900, 800, 700, 600, 500, 400, 300, 200, 100})
	c.Write([]byte("x"))
	time.Sleep(10 * responseStallTimeout)
	// Periods are 60 ms: far fewer reads than a polling loop would make.
	if q.count() > 12 {
		t.Fatalf("queue read %d times in 10 periods", q.count())
	}
}

func TestSlowProgressingUploadIsNotClosedEarly(t *testing.T) {
	for _, c := range []struct {
		age            time.Duration
		received, sent int64
		want           bool
	}{
		{20 * time.Second, 500, 188 << 10, false},
		{20 * time.Second, 500, 1180 << 10, false},
		{20 * time.Second, 500, 100 << 10, true},
		{20 * time.Second, 500, 0, true},
	} {
		if got := earlyFreeze(c.age, c.received, c.sent); got != c.want {
			t.Errorf("age %v received %d sent %d: %v, want %v", c.age, c.received, c.sent, got, c.want)
		}
	}
}

func TestUnsentBytesOnLoopback(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer l.Close()
	acc := make(chan net.Conn, 1)
	go func() { c, _ := l.Accept(); acc <- c }()
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	peer := <-acc
	defer peer.Close()
	if _, ok := unsentBytes(c); !ok {
		t.Skip("send queue not readable on this system")
	}
	var wrote atomic.Int64
	c.(*net.TCPConn).SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
	buf := make([]byte, 64<<10)
	for {
		n, err := c.Write(buf)
		wrote.Add(int64(n))
		if err != nil {
			break
		}
	}
	if n, ok := unsentBytes(viaConn{Conn: c}); !ok || n <= 0 {
		t.Fatalf("unsent %d ok %v after filling the socket (wrote %d)", n, ok, wrote.Load())
	}
}
