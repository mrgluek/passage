package tunnel

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// blockedWatch is a watch over a connection whose writes block until the peer
// reads; queue and acked script what the system reports meanwhile.
func blockedWatch(t *testing.T, queue func() int, acked func() uint64) (c *responseWatch, peer net.Conn, stalled chan struct{}) {
	t.Helper()
	setStalls(t, 40*time.Millisecond, 40*time.Millisecond)
	a, b := net.Pipe()
	stalled = make(chan struct{})
	var once sync.Once
	c = watchResponses(a, nil, func(bool) { once.Do(func() { close(stalled) }) }).(*responseWatch)
	c.unsent = func() (int, bool) { return queue(), true }
	c.tcp = func() tcpState { return tcpState{progress: acked(), progressOK: true, acked: true} }
	t.Cleanup(func() { c.Close(); b.Close() })
	return c, b, stalled
}

func TestBlockedWriteIsAStall(t *testing.T) {
	c, _, stalled := blockedWatch(t, func() int { return 64 << 10 }, func() uint64 { return 1000 })
	written := make(chan error, 1)
	go func() { _, err := c.Write(make([]byte, 32<<10)); written <- err }()
	select {
	case <-stalled:
	case <-time.After(2 * time.Second):
		t.Fatal("a write that stays blocked was not noticed")
	}
	select {
	case err := <-written:
		if err == nil {
			t.Fatal("the blocked write succeeded")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the blocked write was not ended")
	}
}

func TestBlockedWriteThatProgressesIsKept(t *testing.T) {
	var n atomic.Int64
	for name, c := range map[string]struct {
		queue func() int
		acked func() uint64
	}{
		"queue drains":         {func() int { return 1<<20 - int(n.Add(1)) }, func() uint64 { return 1000 }},
		"full queue, but acks": {func() int { return 64 << 10 }, func() uint64 { return uint64(n.Add(1)) }},
	} {
		t.Run(name, func(t *testing.T) {
			w, peer, stalled := blockedWatch(t, c.queue, c.acked)
			written := make(chan error, 1)
			go func() { _, err := w.Write([]byte("upload")); written <- err }()
			select {
			case <-stalled:
				t.Fatal("a slow upload was closed")
			case <-time.After(8 * responseStallTimeout):
			}
			go io.Copy(io.Discard, peer)
			if err := <-written; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestBlockedWriteWithServerDataIsKept(t *testing.T) {
	c, peer, stalled := blockedWatch(t, func() int { return 64 << 10 }, func() uint64 { return 1000 })
	go c.Write([]byte("upload"))
	go func() {
		for {
			if _, err := peer.Write([]byte("d")); err != nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	go io.Copy(io.Discard, readerOnly{c})
	select {
	case <-stalled:
		t.Fatal("closed while the server was sending")
	case <-time.After(8 * responseStallTimeout):
	}
}

type readerOnly struct{ c net.Conn }

func (r readerOnly) Read(b []byte) (int, error) { return r.c.Read(b) }

// loopbackWatch watches a real socket whose peer the test reads or does not.
func loopbackWatch(t *testing.T) (c *responseWatch, peer *net.TCPConn, stalled chan struct{}) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer l.Close()
	accepted := make(chan net.Conn, 1)
	go func() { c, _ := l.Accept(); accepted <- c }()
	raw, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	peer = (<-accepted).(*net.TCPConn)
	t.Cleanup(func() { raw.Close(); peer.Close() })
	if !tcpStateOf(raw).progressOK {
		t.Skip("acknowledged bytes not readable on this system")
	}
	stalled = make(chan struct{})
	var once sync.Once
	c = watchResponses(raw, nil, func(bool) { once.Do(func() { close(stalled) }) }).(*responseWatch)
	return c, peer, stalled
}

func TestBlockedWriteOnASocketIsAStall(t *testing.T) {
	setStalls(t, 200*time.Millisecond, 200*time.Millisecond)
	c, _, stalled := loopbackWatch(t)
	go c.Write(make([]byte, 16<<20))
	select {
	case <-stalled:
	case <-time.After(10 * time.Second):
		t.Fatal("a write the peer never takes was not noticed")
	}
}

func TestSlowUploadOnASocketIsKept(t *testing.T) {
	setStalls(t, 200*time.Millisecond, 200*time.Millisecond)
	c, peer, stalled := loopbackWatch(t)
	const size = 16 << 20
	written := make(chan error, 1)
	go func() { _, err := c.Write(make([]byte, size)); written <- err }()
	buf := make([]byte, 64<<10)
	start := time.Now()
	for got := 0; got < size; {
		n, err := peer.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		got += n
		time.Sleep(5 * time.Millisecond)
		select {
		case <-stalled:
			t.Fatalf("closed after %v with %d bytes delivered", time.Since(start), got)
		default:
		}
	}
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d < 3*responseStallTimeout {
		t.Fatalf("the write took %v, too short to prove anything", d)
	}
}
