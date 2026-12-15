package mpath

import (
	"bytes"
	"crypto/sha256"
	"io"
	"math/rand"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func pattern(n int, seed int64) []byte {
	b := make([]byte, n)
	rand.New(rand.NewSource(seed)).Read(b)
	return b
}

// pump copies data from c to s in the background and returns a channel of the result.
func sendAll(c *Conn, data []byte) chan error {
	ch := make(chan error, 1)
	go func() { _, err := c.Write(data); ch <- err }()
	return ch
}

func readN(t *testing.T, s *Conn, n int, timeout time.Duration) []byte {
	t.Helper()
	buf := make([]byte, 0, n)
	tmp := make([]byte, 64<<10)
	s.SetReadDeadline(time.Now().Add(timeout))
	for len(buf) < n {
		k, err := s.Read(tmp)
		buf = append(buf, tmp[:k]...)
		if err != nil {
			t.Fatalf("read after %d of %d bytes: %v", len(buf), n, err)
		}
	}
	return buf
}

// steadyRun sends size bytes over a clean link with the given number of paths
// and reports the rate after the first warm seconds, the resend share and the
// packets the shaper dropped.
func steadyRun(t *testing.T, paths, size int, warm time.Duration) (rate, resendShare float64, drops int64, st Stats) {
	t.Helper()
	n := newTestNet(t, ServerConfig{})
	c, s := n.client(n.cfg(paths))
	readN(t, s, 2, 20*time.Second)
	data := pattern(size, 1)
	done := sendAll(c, data)
	start := time.Now()
	var mark time.Time
	var markBytes int
	got := make([]byte, 0, len(data))
	tmp := make([]byte, 64<<10)
	s.SetReadDeadline(time.Now().Add(120 * time.Second))
	for len(got) < len(data) {
		k, err := s.Read(tmp)
		got = append(got, tmp[:k]...)
		if err != nil {
			t.Fatal(err, len(got))
		}
		if mark.IsZero() && time.Since(start) > warm {
			mark, markBytes = time.Now(), len(got)
		}
	}
	end := time.Now()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatal("data mismatch")
	}
	st = c.Stats()
	for _, p := range n.live() {
		drops += p.sh.drops.Load()
	}
	return float64(len(got)-markBytes) / end.Sub(mark).Seconds(), float64(st.Resent) / float64(st.Sent), drops, st
}

// Four paths carry at least twice what one path of the same link carries (the
// ideal is four times), measured one after the other under the same load.
func TestThroughputFourPaths(t *testing.T) {
	one, _, _, _ := steadyRun(t, 1, 1<<20, time.Second)
	rate, share, drops, st := steadyRun(t, 4, 6<<20, 2*time.Second)
	t.Logf("steady %.0f KB/s (one path %.0f KB/s), %d paths, sent %d resent %d (%.3f%%), limiter drops %d", rate/1000, one/1000, len(st.Paths), st.Sent, st.Resent, share*100, drops)
	if rate < 2*one {
		t.Errorf("steady rate %.0f KB/s with four paths, %.0f KB/s with one: want at least twice", rate/1000, one/1000)
	}
	if share > 0.005 {
		t.Errorf("resend share %.2f%% on a clean link", share*100)
	}
	if drops != 0 {
		t.Errorf("pacing let %d packets into the shaper", drops)
	}
}

func TestLossResendOverhead(t *testing.T) {
	n := newTestNet(t, ServerConfig{})
	n.loss = 0.03
	c, s := n.client(n.cfg(4))
	readN(t, s, 2, 5*time.Second)
	data := pattern(3<<20, 2)
	done := sendAll(c, data)
	got := readN(t, s, len(data), 40*time.Second)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatal("data mismatch")
	}
	st := c.Stats()
	ratio := float64(st.Resent) / float64(st.Sent)
	t.Logf("loss 3%% each way: sent %d resent %d (%.2f%%)", st.Sent, st.Resent, ratio*100)
	// Lost data packets plus a margin for lost acks and duplicate resends.
	if ratio > 0.07 {
		t.Errorf("resend share %.2f%% with 3%% loss", ratio*100)
	}
}

func TestDifferentDelaysKeepOrder(t *testing.T) {
	n := newTestNet(t, ServerConfig{})
	c, s := n.client(n.cfg(3))
	data := pattern(1<<20, 3)
	done := sendAll(c, data)
	n.mu.Lock()
	for i, p := range n.pairs {
		d := int64(time.Duration(10+40*i) * time.Millisecond)
		p.sh.dly.Store(d)
		p.peer.sh.dly.Store(d)
	}
	n.mu.Unlock()
	got := readN(t, s, len(data)+2, 40*time.Second)
	<-done
	if !bytes.Equal(got[2:], data) {
		t.Fatal("data mismatch")
	}
}

func TestKilledPathRecovers(t *testing.T) {
	for _, mode := range []string{"silent", "error"} {
		t.Run(mode, func(t *testing.T) {
			n := newTestNet(t, ServerConfig{})
			c, s := n.client(n.cfg(4))
			data := pattern(8<<20, 4)
			done := sendAll(c, data)
			// Wait until 4 paths carry the stream.
			deadline := time.Now().Add(10 * time.Second)
			for len(c.Stats().Paths) < 4 && time.Now().Before(deadline) {
				time.Sleep(20 * time.Millisecond)
			}
			if len(c.Stats().Paths) < 4 {
				t.Fatal("paths never reached 4")
			}
			var got []byte
			tmp := make([]byte, 64<<10)
			s.SetReadDeadline(time.Now().Add(60 * time.Second))
			readFor := func(d time.Duration) {
				end := time.Now().Add(d)
				for time.Now().Before(end) {
					k, err := s.Read(tmp)
					got = append(got, tmp[:k]...)
					if err != nil {
						t.Fatal(err)
					}
				}
			}
			readFor(1500 * time.Millisecond)
			victim := n.live()[1]
			killed := time.Now()
			if mode == "silent" {
				victim.holed.Store(true)
			} else {
				victim.broken.Store(true)
			}
			var recovered time.Duration
			var maxGap time.Duration
			last := time.Now()
			for len(got) < len(data)+2 {
				k, err := s.Read(tmp)
				got = append(got, tmp[:k]...)
				if err != nil {
					t.Fatal(err, len(got))
				}
				if g := time.Since(last); g > maxGap {
					maxGap = g
				}
				last = time.Now()
				if recovered == 0 {
					st := c.Stats()
					up := 0
					for _, p := range st.Paths {
						if p.Confirmed && p.ID > 4 && p.Acked > 20 {
							up++
						}
					}
					if up > 0 && len(st.Paths) >= 4 {
						recovered = time.Since(killed)
					}
				}
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got[2:], data) {
				t.Fatal("data mismatch")
			}
			t.Logf("%s: replacement carrying data after %v, longest read gap %v", mode, recovered, maxGap)
			if recovered == 0 || recovered > 5*time.Second {
				t.Errorf("recovery took %v, want under 5 s", recovered)
			}
		})
	}
}

func TestAllPathsKilledRejoin(t *testing.T) {
	n := newTestNet(t, ServerConfig{})
	cfg := n.cfg(4)
	cfg.Grace = 20 * time.Second
	c, s := n.client(cfg)
	data := pattern(6<<20, 5)
	done := sendAll(c, data)
	deadline := time.Now().Add(10 * time.Second)
	for len(c.Stats().Paths) < 4 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	got := readN(t, s, 1<<20, 30*time.Second)
	// Everything dies and no new path can be opened for a while.
	n.outage.Store(true)
	for _, p := range n.live() {
		p.holed.Store(true)
	}
	time.Sleep(5 * time.Second)
	if c.Err() != nil || s.Err() != nil {
		t.Fatalf("session ended during the outage: %v %v", c.Err(), s.Err())
	}
	n.outage.Store(false)
	got = append(got, readN(t, s, len(data)+2-len(got), 40*time.Second)...)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got[2:], data) {
		t.Fatal("stream changed across the rejoin")
	}
	if s.Session() != c.Session() {
		t.Fatal("session id changed")
	}
	if n.srv.Sessions() != 1 {
		t.Fatalf("exit holds %d sessions, want 1", n.srv.Sessions())
	}
}

func TestGraceExpires(t *testing.T) {
	n := newTestNet(t, ServerConfig{Config: Config{Grace: 1500 * time.Millisecond, DeadAfter: 500 * time.Millisecond}})
	cfg := n.cfg(2)
	cfg.Grace = 1500 * time.Millisecond
	cfg.DeadAfter = 500 * time.Millisecond
	n.outage.Store(false)
	c, s := n.client(cfg)
	s.Write([]byte("x"))
	readN(t, c, 1, 5*time.Second) // the client has heard from the exit
	n.outage.Store(true)
	for _, p := range n.live() {
		p.holed.Store(true)
	}
	c.Write(pattern(10000, 6))
	select {
	case <-c.Done():
	case <-time.After(8 * time.Second):
		t.Fatal("client session outlived its grace window")
	}
	if c.Err() != ErrNoPaths {
		t.Fatalf("client error %v", c.Err())
	}
	select {
	case <-s.Done():
	case <-time.After(8 * time.Second):
		t.Fatal("exit session outlived its grace window")
	}
	deadline := time.Now().Add(2 * time.Second)
	for n.srv.Sessions() != 0 || n.srv.Paths() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("exit keeps %d sessions %d paths", n.srv.Sessions(), n.srv.Paths())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestMemoryBounded(t *testing.T) {
	n := newTestNet(t, ServerConfig{SessionRate: 100 << 20})
	n.rate = 0
	cfg := n.cfg(4)
	cfg.Chunk = 1024
	cfg.Rate = 2 << 20
	cfg.SendWindow, cfg.RecvWindow = 256, 256
	cfg.SendBuf, cfg.ReadBuf = 128<<10, 128<<10
	n.delay = 10 * time.Millisecond
	c, s := n.client(cfg)
	readN(t, s, 2, 5*time.Second)
	const total = 20 << 20
	h := sha256.New()
	done := make(chan error, 1)
	go func() {
		chunk := pattern(1<<20, 7)
		for sent := 0; sent < total; sent += len(chunk) {
			if _, err := c.Write(chunk); err != nil {
				done <- err
				return
			}
			h.Write(chunk)
		}
		done <- nil
	}()
	var base runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&base) // what earlier tests left on the heap is not this transfer's
	var peakHeap uint64
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		var ms runtime.MemStats
		for {
			select {
			case <-stop:
				return
			case <-time.After(50 * time.Millisecond):
			}
			runtime.GC()
			runtime.ReadMemStats(&ms)
			peakHeap = max(peakHeap, ms.HeapAlloc-min(ms.HeapAlloc, base.HeapAlloc))
		}
	}()
	rh := sha256.New()
	buf := make([]byte, 32<<10)
	read := 0
	s.SetReadDeadline(time.Now().Add(60 * time.Second))
	for read < total {
		k, err := s.Read(buf)
		rh.Write(buf[:k])
		read += k
		if err != nil {
			t.Fatal(err, read)
		}
		if read%(1<<20) < 32<<10 {
			time.Sleep(20 * time.Millisecond) // a slow reader
		}
	}
	close(stop)
	wg.Wait()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(h.Sum(nil), rh.Sum(nil)) {
		t.Fatal("hash mismatch")
	}
	// Each side is held to its own limits: the exit runs with its own defaults,
	// which are larger than the client's here.
	for name, side := range map[string]struct {
		st  Stats
		cfg Config
	}{"client": {c.Stats(), c.cfg}, "exit": {s.Stats(), s.cfg}} {
		st, cfg := side.st, side.cfg
		t.Logf("%s peaks: send %d KB, inflight %d KB, recv %d KB", name, st.PeakSend>>10, st.PeakInflight>>10, st.PeakRecv>>10)
		if st.PeakSend > cfg.SendBuf+cfg.Chunk {
			t.Errorf("%s send buffer reached %d", name, st.PeakSend)
		}
		if st.PeakInflight > cfg.SendWindow*cfg.Chunk {
			t.Errorf("%s inflight reached %d", name, st.PeakInflight)
		}
		if st.PeakRecv > cfg.ReadBuf+cfg.RecvWindow*cfg.Chunk+cfg.Chunk {
			t.Errorf("%s receive side reached %d", name, st.PeakRecv)
		}
	}
	t.Logf("peak live heap %d MB for a %d MB transfer", peakHeap>>20, total>>20)
	if peakHeap > 64<<20 {
		t.Errorf("heap peaked at %d MB", peakHeap>>20)
	}
}

func TestBothDirectionsAndClose(t *testing.T) {
	n := newTestNet(t, ServerConfig{})
	c, s := n.client(n.cfg(3))
	readN(t, s, 2, 5*time.Second)
	down := pattern(1<<20, 8)
	up := pattern(1<<20, 9)
	d1, d2 := sendAll(s, down), sendAll(c, up)
	gotDown := readN(t, c, len(down), 30*time.Second)
	gotUp := readN(t, s, len(up), 30*time.Second)
	if !bytes.Equal(gotDown, down) || !bytes.Equal(gotUp, up) {
		t.Fatal("mismatch")
	}
	<-d1
	<-d2
	c.Close()
	s.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := s.Read(make([]byte, 10)); err != io.EOF {
		t.Fatalf("exit read after client close: %v", err)
	}
	s.Close()
	select {
	case <-c.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("client session did not end after both closed")
	}
	select {
	case <-s.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("exit session did not end")
	}
}

func TestClientGivesUpWhenExitLostEverything(t *testing.T) {
	n := newTestNet(t, ServerConfig{})
	cfg := n.cfg(3)
	cfg.Grace = 2 * time.Second
	cfg.DeadAfter = 500 * time.Millisecond
	c, s := n.client(cfg)
	s.Write([]byte("x"))
	readN(t, c, 1, 5*time.Second)
	n.srv.Close() // exit gone: it answers nothing, paths can still be dialled
	before := n.dials.Load()
	c.Write(pattern(50000, 20))
	select {
	case <-c.Done():
	case <-time.After(10 * time.Second):
		t.Fatalf("client keeps trying, %d dials", n.dials.Load()-before)
	}
	if c.Err() != ErrNoPaths {
		t.Fatalf("error %v", c.Err())
	}
	if d := n.dials.Load() - before; d > 8 {
		t.Fatalf("%d allocations opened against a dead exit", d)
	}
}

func TestChunkMismatchStillWorks(t *testing.T) {
	n := newTestNet(t, ServerConfig{Config: Config{Chunk: 400}})
	cfg := n.cfg(2)
	cfg.Chunk = 5000 // clamped
	c, s := n.client(cfg)
	data := pattern(300<<10, 21)
	done := sendAll(c, data)
	got := readN(t, s, len(data)+2, 30*time.Second)
	<-done
	if !bytes.Equal(got[2:], data) {
		t.Fatal("mismatch")
	}
	back := pattern(200<<10, 22)
	sendAll(s, back)
	if got := readN(t, c, len(back), 30*time.Second); !bytes.Equal(got, back) {
		t.Fatal("downstream mismatch")
	}
}

func TestConfigSizesFromPathsAndRate(t *testing.T) {
	if c := (Config{Chunk: 1280}).withDefaults(); c.Chunk != maxPayload {
		t.Fatalf("chunk %d", c.Chunk)
	}
	c8 := (Config{}).withDefaults()
	c20 := (Config{Paths: 20}).withDefaults()
	if c20.SendWindow <= c8.SendWindow || c20.SendWindow < 1900 {
		t.Fatalf("windows do not follow the path count: %d and %d", c8.SendWindow, c20.SendWindow)
	}
	fast := (Config{Paths: 20, Rate: 2 << 20}).withDefaults()
	if fast.SendWindow != 4096 {
		t.Fatalf("window %d, want the cap", fast.SendWindow)
	}
	// The largest packet stays under the 1300 limit.
	pk := packet{typ: typeHello, session: [16]byte{1}, pseq: 1, sack: make([]rng, maxRanges), payload: make([]byte, maxPayload)}
	for i := range pk.sack {
		pk.sack[i] = rng{uint32(2 * i), uint32(2*i + 1)}
	}
	if n := len(pk.marshal(nil, newMac(make([]byte, 32), "c2s", pk.session))); n > 1200 {
		t.Fatalf("largest packet is %d bytes", n)
	}
}

// steadyRate sends size bytes over paths with a long round trip and reports
// the rate after the first warm seconds.
func steadyRate(t *testing.T, paths, size int, warm time.Duration) float64 {
	t.Helper()
	n := newTestNet(t, ServerConfig{SessionRate: 16 << 20})
	n.delay = 150 * time.Millisecond
	c, s := n.client(n.cfg(paths))
	readN(t, s, 2, 20*time.Second)
	data := pattern(size, 23)
	done := sendAll(c, data)
	start := time.Now()
	var mark time.Time
	var markBytes, total int
	tmp := make([]byte, 128<<10)
	s.SetReadDeadline(time.Now().Add(120 * time.Second))
	for total < len(data) {
		k, err := s.Read(tmp)
		total += k
		if err != nil {
			t.Fatal(err, total)
		}
		if mark.IsZero() && time.Since(start) > warm {
			mark, markBytes = time.Now(), total
		}
	}
	rate := float64(total-markBytes) / time.Since(mark).Seconds()
	<-done
	return rate
}

// Twelve paths carry more than twice what four paths of the same links carry
// (the ideal is three times), measured one after the other under the same load.
func TestManyPathsNeedBiggerWindows(t *testing.T) {
	four := steadyRate(t, 4, 4<<20, 3*time.Second)
	twelve := steadyRate(t, 12, 12<<20, 3*time.Second)
	t.Logf("300 ms round trip: steady %.0f KB/s with 12 paths, %.0f KB/s with 4", twelve/1000, four/1000)
	if twelve < 2*four {
		t.Errorf("steady %.0f KB/s with 12 paths and %.0f KB/s with 4: want at least twice", twelve/1000, four/1000)
	}
}

func TestLossLowersPacerRate(t *testing.T) {
	c := newConn(Config{Key: make([]byte, 32)}, [16]byte{1}, true)
	p := c.attach(&path{}, 200000)
	c.paths = append(c.paths, p)
	now := time.Now()
	for i := 0; i < 30; i++ {
		c.infl = append(c.infl, &txPkt{seq: uint32(i), p: p, sentAt: now.Add(-10 * time.Second)})
		p.inflight++
	}
	c.nextSeq = 30
	c.detectLoss(now)
	if p.pacer.rate >= 200000 {
		t.Fatalf("pacer still at %.0f after 30 losses", p.pacer.rate)
	}
	if p.pacer.rate < 100000 {
		t.Fatalf("pacer %.0f, below the floor", p.pacer.rate)
	}
}

func TestAcksAndPingsCountAgainstPacers(t *testing.T) {
	c := newConn(Config{Key: make([]byte, 32)}, [16]byte{1}, false)
	c.global = newSharedPacer(1 << 20)
	c.capPacer = &pacer{rate: 1 << 20}
	p := c.attach(&path{}, 200000)
	c.paths = append(c.paths, p)
	c.mu.Lock()
	c.build(p, nil, 0, time.Now())
	c.build(p, nil, flagPing, time.Now())
	c.mu.Unlock()
	if p.pacer.next.IsZero() || c.capPacer.next.IsZero() || c.global.readyAt().IsZero() {
		t.Fatal("ack-only packets bypass the pacers")
	}
}

func TestCloseUnblocksRead(t *testing.T) {
	n := newTestNet(t, ServerConfig{})
	c, s := n.client(n.cfg(2))
	readN(t, s, 2, 5*time.Second)
	res := make(chan error, 1)
	go func() { _, err := c.Read(make([]byte, 10)); res <- err }()
	time.Sleep(100 * time.Millisecond)
	c.Close()
	select {
	case err := <-res:
		if err != ErrClosed {
			t.Fatalf("read after close: %v", err)
		}
	case <-time.After(300 * time.Millisecond):
		t.Fatal("Close left Read blocked")
	}
}

func TestSequenceSpaceEndsWithError(t *testing.T) {
	n := newTestNet(t, ServerConfig{})
	c, _ := n.client(n.cfg(1))
	c.mu.Lock()
	c.infl, c.inflBase, c.nextSeq = nil, noSeq-1, noSeq-1
	c.mu.Unlock()
	c.Write([]byte("x"))
	select {
	case <-c.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("stalled silently at the end of the sequence space")
	}
	if c.Err() != errSeqSpace {
		t.Fatalf("error %v", c.Err())
	}
}

func TestPathAddDropAtRuntime(t *testing.T) {
	n := newTestNet(t, ServerConfig{})
	c, s := n.client(n.cfg(2))
	data := pattern(2<<20, 10)
	done := sendAll(c, data)
	time.Sleep(300 * time.Millisecond)
	// Manual add and drop must not disturb the stream.
	p, _ := n.dial()
	id, err := c.AddPath(p, 100000)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	c.DropPath(id)
	for _, st := range c.Stats().Paths[:1] {
		c.DropPath(st.ID)
	}
	got := readN(t, s, len(data)+2, 40*time.Second)
	<-done
	if !bytes.Equal(got[2:], data) {
		t.Fatal("mismatch")
	}
}

// A reader that stops until the read buffer is full and then drains it must
// not leave the sender waiting for the next keep-alive.
func TestReaderMakingRoomAcksAtOnce(t *testing.T) {
	n := newTestNet(t, ServerConfig{SessionRate: 100 << 20})
	n.rate = 0
	cfg := n.cfg(1)
	cfg.Rate = 20 << 20
	cfg.Chunk = 1024
	cfg.RecvWindow, cfg.SendWindow = 64, 64
	cfg.ReadBuf = 16 << 10
	cfg.KeepAlive = 4 * time.Second
	c, s := n.client(cfg)
	readN(t, s, 2, 5*time.Second)
	const total = 512 << 10
	sent := sendAll(c, pattern(total, 3))
	time.Sleep(500 * time.Millisecond) // the receiver's buffer and window fill up
	start := time.Now()
	readN(t, s, total, 10*time.Second)
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("draining took %v: the sender waited for a keep-alive", took)
	}
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
}

// A closing session stops dialing new paths, even while its linger runs.
func TestClosingSessionDialsNoMorePaths(t *testing.T) {
	n := newTestNet(t, ServerConfig{})
	var dials atomic.Int64
	cfg := n.cfg(2)
	cfg.Dial = func() (Path, error) { dials.Add(1); return n.dial() }
	c, s := n.client(cfg)
	readN(t, s, 2, 5*time.Second)
	n.outage.Store(true) // the peer never answers the FIN: the linger runs its 10 s
	c.Close()
	time.Sleep(300 * time.Millisecond)
	for _, e := range n.live() {
		e.Close() // every path is lost: an open session would dial again
	}
	time.Sleep(300 * time.Millisecond)
	before := dials.Load()
	time.Sleep(2 * time.Second)
	if after := dials.Load(); after != before {
		t.Fatalf("%d paths dialed while closing", after-before)
	}
}

func readQuiet(s *Conn, n int, timeout time.Duration) []byte {
	buf := make([]byte, 0, n)
	tmp := make([]byte, 64<<10)
	s.SetReadDeadline(time.Now().Add(timeout))
	for len(buf) < n {
		k, err := s.Read(tmp)
		buf = append(buf, tmp[:k]...)
		if err != nil {
			break
		}
	}
	return buf
}

func waitPaths(c *Conn, ok func(int) bool, d time.Duration) (int, bool) {
	end := time.Now().Add(d)
	for {
		n := len(c.Stats().Paths)
		if ok(n) {
			return n, true
		}
		if time.Now().After(end) {
			return n, false
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func shrinkCfg(n *testNet) Config {
	cfg := n.cfg(4)
	cfg.ShrinkAfter = 500 * time.Millisecond
	cfg.ShrinkStep = 400 * time.Millisecond
	return cfg
}

func TestIdlePathsClosedStepByStepAndRegrow(t *testing.T) {
	n := newTestNet(t, ServerConfig{})
	c, s := n.client(shrinkCfg(n))
	readN(t, s, 2, 5*time.Second)
	for round := 0; round < 2; round++ {
		data := pattern(3<<20, int64(round+10))
		done := sendAll(c, data)
		got := make(chan []byte, 1)
		go func() { got <- readQuiet(s, len(data), 40*time.Second) }()
		if k, ok := waitPaths(c, func(k int) bool { return k >= 4 }, 20*time.Second); !ok {
			t.Fatalf("round %d: paths grew to %d, want 4", round, k)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(<-got, data) {
			t.Fatalf("round %d: data differs", round)
		}
		// Quiet: the count must go 4, 3, 2, 1 one step at a time.
		prev := 4
		for prev > 1 {
			k, ok := waitPaths(c, func(k int) bool { return k < prev }, 10*time.Second)
			if !ok {
				t.Fatalf("round %d: stuck at %d paths", round, k)
			}
			if k != prev-1 {
				t.Fatalf("round %d: went from %d to %d paths", round, prev, k)
			}
			prev = k
		}
		time.Sleep(1500 * time.Millisecond)
		if k := len(c.Stats().Paths); k != 1 {
			t.Fatalf("round %d: %d paths after shrink, want 1", round, k)
		}
		if err := c.Err(); err != nil {
			t.Fatal(err)
		}
		c.mu.Lock()
		deaths := c.unconfDeaths
		c.mu.Unlock()
		if deaths != 0 {
			t.Fatalf("shrink counted %d dead paths", deaths)
		}
	}
}

func TestNoDataLostWhileShrinking(t *testing.T) {
	n := newTestNet(t, ServerConfig{})
	c, s := n.client(shrinkCfg(n))
	readN(t, s, 2, 5*time.Second)
	big := pattern(3<<20, 20)
	done := sendAll(c, big)
	got := make(chan []byte, 1)
	go func() { got <- readQuiet(s, len(big), 40*time.Second) }()
	if _, ok := waitPaths(c, func(k int) bool { return k >= 3 }, 20*time.Second); !ok {
		t.Fatal("paths did not grow")
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(<-got, big) {
		t.Fatal("burst differs")
	}
	// A slow trickle keeps packets in flight on the paths that get closed.
	var want []byte
	rd := make(chan []byte, 1)
	total := 0
	go func() {
		var out []byte
		tmp := make([]byte, 4096)
		s.SetReadDeadline(time.Now().Add(30 * time.Second))
		for {
			k, err := s.Read(tmp)
			out = append(out, tmp[:k]...)
			if err != nil || len(out) >= 120*1024 {
				break
			}
		}
		rd <- out
	}()
	for i := 0; i < 120; i++ {
		chunk := pattern(1024, int64(100+i))
		want = append(want, chunk...)
		total += len(chunk)
		if _, err := c.Write(chunk); err != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if out := <-rd; !bytes.Equal(out, want) {
		t.Fatalf("trickle differs: got %d bytes, want %d", len(out), total)
	}
	if k := len(c.Stats().Paths); k >= 3 {
		t.Fatalf("%d paths still open after the quiet period", k)
	}
}

type retirePath struct {
	Path
	n *atomic.Int64
}

func (r retirePath) Retire() { r.n.Add(1) }

func TestIdleShrinkRetiresPaths(t *testing.T) {
	n := newTestNet(t, ServerConfig{})
	var retired atomic.Int64
	cfg := shrinkCfg(n)
	cfg.Dial = func() (Path, error) {
		p, err := n.dial()
		return retirePath{p, &retired}, err
	}
	c, s := n.client(cfg)
	readN(t, s, 2, 5*time.Second)
	data := pattern(2<<20, 30)
	done := sendAll(c, data)
	go func() { io.Copy(io.Discard, io.LimitReader(s, int64(len(data)))) }()
	if _, ok := waitPaths(c, func(k int) bool { return k >= 3 }, 20*time.Second); !ok {
		t.Fatal("paths did not grow")
	}
	<-done
	if _, ok := waitPaths(c, func(k int) bool { return k == 1 }, 15*time.Second); !ok {
		t.Fatal("paths did not shrink")
	}
	if retired.Load() < 2 {
		t.Fatalf("retired %d paths, want at least 2", retired.Load())
	}
}
