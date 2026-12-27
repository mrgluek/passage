package tunnel

import (
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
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

func uploadWatch(t *testing.T, steps []int) (c *responseWatch, peer net.Conn, stalled chan struct{}, q *queueScript, verdicts func() []string) {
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
	var got []string
	verdicts = func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(got)
	}
	c.decide = func(v string, written int64, queued int, quiet time.Duration, stuck *stuckQueue) {
		mu.Lock()
		got = append(got, v)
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
	if got := verdicts(); len(got) != 2 || got[0] != "waiting" || got[1] != "stalled" {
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
	if n := q.count(); n < 5 || n > 12 {
		t.Fatalf("queue read %d times in 10 periods, want 5 to 12", n)
	}
}

func TestSlowProgressingUploadIsNotClosedEarly(t *testing.T) {
	for _, c := range []struct {
		age            time.Duration
		received, sent int64
		want           bool
	}{
		{20 * time.Second, 8 << 10, 188 << 10, false},
		{20 * time.Second, 8 << 10, 1180 << 10, false},
		{20 * time.Second, 8 << 10, 100 << 10, true},
		{20 * time.Second, 8 << 10, 0, true},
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

// A queue that is still full and no longer shrinking after the server's first
// reply is a stall, even when the connection would otherwise be kept open.
func TestStuckQueueAfterReplyIsAStall(t *testing.T) {
	c, _, stalled, _, verdicts := uploadWatch(t, []int{500 << 10})
	kept := false
	c.keepLate = func() bool { kept = true; return true }
	c.first = false
	if _, err := c.Write(make([]byte, 1<<20)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-stalled:
	case <-time.After(2 * time.Second):
		t.Fatalf("stuck queue was kept open: %v", verdicts())
	}
	if kept {
		t.Fatal("keepLate asked while the queue was stuck")
	}
	if got := verdicts(); len(got) != 2 || got[1] != "stalled" {
		t.Fatalf("decisions %v, want [waiting stalled]", got)
	}
}

// A queue that empties during a period gives the server one more full period.
func TestEmptiedQueueGetsAReplyWindow(t *testing.T) {
	c, _, stalled, q, verdicts := uploadWatch(t, []int{50 << 10, 0})
	start := time.Now()
	if _, err := c.Write(make([]byte, 1<<20)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-stalled:
	case <-time.After(2 * time.Second):
		t.Fatal("not stalled")
	}
	if got := verdicts(); len(got) != 3 || got[0] != "waiting" || got[1] != "waiting" || got[2] != "stalled" {
		t.Fatalf("decisions %v, want [waiting waiting stalled]", got)
	}
	if q.count() != 3 || time.Since(start) < 3*responseStallTimeout-10*time.Millisecond {
		t.Fatalf("queue reads %d after %v: no reply window after the queue emptied", q.count(), time.Since(start))
	}
}

func TestUnsentBytesUnwrapsConnections(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer l.Close()
	go func() {
		c, _ := l.Accept()
		if c != nil {
			defer c.Close()
			io.Copy(io.Discard, c)
		}
	}()
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, ok := unsentBytes(c); !ok {
		t.Skip("send queue not readable on this system")
	}
	for name, w := range map[string]net.Conn{
		"partConn":   &partConn{TCPConn: c.(*net.TCPConn)},
		"irohStream": &irohStream{Conn: c},
		"counting":   &countingConn{Conn: c},
	} {
		if _, ok := unsentBytes(w); !ok {
			t.Errorf("%s: queue not readable", name)
		}
	}
}

// A Unix socket with a full send queue reads as non-empty where the system
// can tell, and as unknown where it cannot; never as a readable empty queue.
func TestUnsentBytesOnUnixSocket(t *testing.T) {
	dir, err := os.MkdirTemp("", "unsent")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	ul, err := net.Listen("unix", filepath.Join(dir, "s"))
	if err != nil {
		t.Skip(err)
	}
	defer ul.Close()
	peers := make(chan net.Conn, 1)
	go func() { c, _ := ul.Accept(); peers <- c }()
	uc, err := net.Dial("unix", ul.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	peer := <-peers
	defer peer.Close()
	uc.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
	buf := make([]byte, 64<<10)
	for {
		if _, err := uc.Write(buf); err != nil {
			break
		}
	}
	n, ok := unsentBytes(&irohStream{Conn: uc})
	if ok && n <= 0 {
		t.Fatalf("a full Unix socket reads as an empty queue (%d)", n)
	}
	if runtime.GOOS == "linux" && !ok {
		t.Fatal("Linux can read the queue of a Unix socket")
	}
}

func TestStallLogOmitsWhatIsUnknown(t *testing.T) {
	got := stallCheckLine("tunnel", "stalled", 10, -1, 0)
	if strings.Contains(got, "queued") || !strings.Contains(got, "no server byte yet") || strings.Contains(got, "0 s ago") {
		t.Fatal(got)
	}
	got = stallCheckLine("tunnel", "waiting", 10, 5, 3*time.Second)
	if !strings.Contains(got, "queued 5 B") || !strings.Contains(got, "3 s ago") {
		t.Fatal(got)
	}
}

// A reply that arrives while a write is still running answers it: the end of
// that write must not start waiting for a reply again.
func TestReplyDuringWriteIsNotAStall(t *testing.T) {
	setStalls(t, 60*time.Millisecond, 60*time.Millisecond)
	a, b := net.Pipe()
	stalled := make(chan struct{})
	var once sync.Once
	c := watchResponses(a, nil, func(bool) { once.Do(func() { close(stalled) }) }).(*responseWatch)
	t.Cleanup(func() { c.Close(); b.Close() })
	written := make(chan error, 1)
	go func() { _, err := c.Write([]byte("request")); written <- err }()
	for { // the write is running once it holds the connection
		c.mu.Lock()
		w := c.writing
		c.mu.Unlock()
		if w > 0 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	go b.Write([]byte("r"))
	if n, err := c.Read(make([]byte, 1)); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	if _, err := io.ReadFull(b, make([]byte, 7)); err != nil { // lets the write finish
		t.Fatal(err)
	}
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	select {
	case <-stalled:
		t.Fatal("healthy connection closed as a stall after a reply during a write")
	case <-time.After(5 * responseStallTimeout):
	}
}

func TestStallVerdictFilterLogsChangesAndStalls(t *testing.T) {
	logged := stallVerdictFilter()
	var got []string
	for _, v := range []string{"waiting", "waiting", "waiting", "kept", "kept", "waiting", "stalled", "stalled"} {
		if logged(v) {
			got = append(got, v)
		}
	}
	if want := "waiting kept waiting stalled stalled"; strings.Join(got, " ") != want {
		t.Fatalf("logged %q, want %q", got, want)
	}
}
