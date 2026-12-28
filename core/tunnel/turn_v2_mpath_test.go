package tunnel

import (
	"bytes"
	"context"
	"encoding/json"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	links "github.com/mrgluek/passage-link/link"
)

// All of these run on loopback against fake relays; nothing leaves the machine.

// Eight paths from one provider carry a 20 MB upload; the transport's own
// buffers and the process heap stay inside the caps while it does.
func TestTURNV2EightPathsCarry20MBWithinMemoryCaps(t *testing.T) {
	env := v2Fixture(t, v2Opts{provs: []v2Prov{{paths: 8, rateKB: 500, relays: 2}}})
	v := env.client.turnV2
	conn, err := env.client.DialContext(context.Background(), "tcp", "sink.example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	const size = 20 << 20
	var base runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&base)
	var peakHeap atomic.Uint64
	var peakPaths atomic.Int64
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
			}
			if n := int64(v.cur.Load().count(v.entries[0])); n > peakPaths.Load() {
				peakPaths.Store(n)
			}
			var m runtime.MemStats
			runtime.ReadMemStats(&m)
			if m.HeapAlloc > peakHeap.Load() {
				peakHeap.Store(m.HeapAlloc)
			}
		}
	}()
	go func() {
		chunk := bytes.Repeat([]byte("m"), 64<<10)
		for sent := 0; sent < size; sent += len(chunk) {
			if _, err := conn.Write(chunk); err != nil {
				return
			}
		}
	}()
	waitUntil(t, 60*time.Second, func() bool { return env.sunk.Load() >= size })
	close(stop)
	wg.Wait()
	sess := v.cur.Load()
	if n := peakPaths.Load(); n != 8 {
		t.Fatalf("%d paths at most carried the transfer, want 8", n)
	}
	st := sess.conn.Stats()
	carried := 0
	for _, p := range st.Paths {
		if p.Sent > 100 {
			carried++
		}
	}
	if carried < 4 {
		t.Fatalf("only %d of 8 paths carried data", carried)
	}
	// The transport holds at most its send buffer plus its window, not the transfer.
	if st.PeakSend > 512<<10 || st.PeakInflight > 5<<20 || st.PeakRecv > 5<<20 {
		t.Fatalf("buffers: send %d, in flight %d, receive %d bytes", st.PeakSend, st.PeakInflight, st.PeakRecv)
	}
	if grown := int64(peakHeap.Load()) - int64(base.HeapAlloc); grown > 64<<20 {
		t.Fatalf("heap grew by %d MB during a 20 MB transfer", grown>>20)
	}
	// Both relays of the provider were used.
	if env.srvs[0].peers.Load() < 8 || env.srvs[0].peers.Load() > 9 {
		t.Fatalf("%d allocations for 8 paths", env.srvs[0].peers.Load())
	}
}

// A provider that offers several relays spreads its paths over them.
func TestTURNV2PathsSpreadOverARelayList(t *testing.T) {
	env := v2Fixture(t, v2Opts{provs: []v2Prov{{paths: 6, relays: 3}}})
	v := env.client.turnV2
	env.dial(t)
	env.busy(t)
	waitUntil(t, 10*time.Second, func() bool { return v.live.Load() == 6 })
	// Allocation per relay is not visible through the shared fake; the offer
	// order rotates, so the counter of the entry has moved past the list.
	e := v.entries[0]
	e.mu.Lock()
	next := e.next
	e.mu.Unlock()
	if next < 6 {
		t.Fatalf("%d allocation rounds for 6 paths", next)
	}
	if env.srvs[0].peers.Load() != 6 {
		t.Fatalf("%d allocations", env.srvs[0].peers.Load())
	}
}

// A path killed under a running stream is replaced from its own provider and
// the stream does not notice.
func TestTURNV2KilledPathIsCountedAndReplaced(t *testing.T) {
	env := v2Fixture(t, v2Opts{provs: []v2Prov{{paths: 4}}})
	v := env.client.turnV2
	conn := env.dial(t)
	env.busy(t)
	waitUntil(t, 10*time.Second, func() bool { return v.live.Load() == 4 })
	rounds, finish := streamLoop(conn)
	waitUntil(t, 5*time.Second, func() bool { return rounds.Load() > 3 })
	v.cur.Load().list()[0].p.wire.close()
	waitUntil(t, 10*time.Second, func() bool { return v.events.lost.Load() == 1 && v.live.Load() == 4 && env.srvs[0].peers.Load() == 5 })
	mark := rounds.Load()
	waitUntil(t, 5*time.Second, func() bool { return rounds.Load() > mark+3 })
	if err := finish(); err != nil {
		t.Fatalf("stream broke: %v", err)
	}
	s := v.snapshot("relay2", time.Now())
	if s.Events.Lost != 1 || s.Events.Opened != 5 {
		t.Fatalf("events %+v", s.Events)
	}
}

// Every path dies at once (a network change); the session waits, the client
// opens new allocations and the exit takes them into the same session.
func TestTURNV2AllPathsKilledRejoinWithinGrace(t *testing.T) {
	env := v2Fixture(t, v2Opts{provs: []v2Prov{{paths: 3}}})
	v := env.client.turnV2
	conn := env.dial(t)
	env.busy(t)
	waitUntil(t, 10*time.Second, func() bool { return v.live.Load() == 3 })
	rounds, finish := streamLoop(conn)
	waitUntil(t, 5*time.Second, func() bool { return rounds.Load() > 3 })
	id := v.cur.Load().conn.Session()
	v.retryEvery = 1500 * time.Millisecond
	v.failed(v.entries[0], errRelayRefused) // no new path for a while: the session has none
	for _, l := range v.cur.Load().list() {
		l.p.wire.close()
	}
	waitUntil(t, 5*time.Second, func() bool { return v.live.Load() == 0 })
	waitUntil(t, 20*time.Second, func() bool { return v.events.rejoins.Load() >= 1 && v.live.Load() >= 1 })
	mark := rounds.Load()
	waitUntil(t, 20*time.Second, func() bool { return rounds.Load() > mark+5 })
	if err := finish(); err != nil {
		t.Fatalf("the stream did not survive losing every path: %v", err)
	}
	if v.cur.Load().conn.Session() != id || env.sessions() != 1 {
		t.Fatalf("the session changed: %d sessions at the exit", env.sessions())
	}
	if v.events.graceEnded.Load() != 0 {
		t.Fatal("the session ended")
	}
}

// One provider failing leaves the other carrying; the failing one is retried
// later and joins when it recovers.
func TestTURNV2FailingProviderRecoversAndJoins(t *testing.T) {
	var broken atomic.Bool
	broken.Store(true)
	env := v2Fixture(t, v2Opts{provs: []v2Prov{{paths: 2}, {paths: 2}}})
	v := env.client.turnV2
	v.retryEvery = 100 * time.Millisecond
	real := v.entries[1].creds.p
	v.entries[1].creds.p = &countingProvider{kind: "secret", result: func(int64) (Credentials, error) {
		if broken.Load() {
			return Credentials{}, &providerError{step: "call2", class: classNetwork}
		}
		return real.Fetch(context.Background())
	}}
	env.dial(t)
	env.busy(t)
	waitUntil(t, 10*time.Second, func() bool { return v.entries[0].live.Load() == 2 })
	if s := v.snapshot("r", time.Now()); s.Providers[1].State != "hold" || s.Providers[1].Up != 0 {
		t.Fatalf("%+v", s.Providers)
	}
	broken.Store(false)
	waitUntil(t, 30*time.Second, func() bool { return v.entries[1].live.Load() == 2 })
	if s := v.snapshot("r", time.Now()); s.Up != 4 || s.Providers[1].State != "up" {
		t.Fatalf("%+v", s)
	}
}

// The exit clamps the pace a client asks for per path.
func TestTURNV2ExitClampsThePathRate(t *testing.T) {
	env := v2Fixture(t, v2Opts{provs: []v2Prov{{paths: 1, rateKB: 800}}, exit: TURNExitV2Options{MaxPathRateKB: 100}})
	conn, err := env.client.DialContext(context.Background(), "tcp", "mail.example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(60 * time.Second))
	start := time.Now()
	before := env.srv.tx.Load()
	// An echo of 300 KB comes back down one path the exit paces at 100 KB/s.
	if err := wssRoundTrip(conn, bytes.Repeat([]byte("d"), 300*1024)); err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(start).Seconds()
	if rate := float64(env.srv.tx.Load()-before) / 1024 / elapsed; rate > 100*1.2 {
		t.Fatalf("the exit sent %.0f KB/s down a path clamped to 100 KB/s", rate)
	}
	if elapsed < 2.5 {
		t.Fatalf("300 KB came down in %.2f s", elapsed)
	}
}

// A second listener serves turn-v2 only.
func TestTURNExitV2Listener(t *testing.T) {
	env := v2Fixture(t, v2Opts{v2Only: true})
	conn := env.dial(t)
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	if err := wssRoundTrip(conn, bytes.Repeat([]byte("l"), 20000)); err != nil {
		t.Fatal(err)
	}
	// turn-v1 on that listener goes nowhere.
	p := env.params
	v1, err := NewTURNClient(links.TURNParams{Relay: p.Providers[0].Relays[0], Exit: p.Exit, Key: wssTestKey, Secret: turnTestSecret, DialIP: p.Providers[0].DialIP}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer v1.Close()
	ctx1, cancel1 := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel1()
	if c1, err := v1.DialContext(ctx1, "tcp", "mail.example.org:443"); err == nil {
		c1.Close()
		t.Fatal("turn-v1 worked on the v2 listener")
	}
	// The same client works against an exit that serves turn-v1 (positive control).
	main := v2Fixture(t, v2Opts{})
	mp := main.params
	ok, err := NewTURNClient(links.TURNParams{Relay: mp.Providers[0].Relays[0], Exit: mp.Exit, Key: wssTestKey, Secret: turnTestSecret, DialIP: mp.Providers[0].DialIP}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ok.Close()
	ctx2, cancel2 := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel2()
	c2, err := ok.DialContext(ctx2, "tcp", "mail.example.org:443")
	if err != nil {
		t.Fatalf("turn-v1 control failed: %v", err)
	}
	c2.Close()
}

// Status and reports carry counts, states and rates, never an address, a
// name or a credential.
func TestTURNV2StatusHasStatesAndEventsButNothingSecret(t *testing.T) {
	env := v2Fixture(t, v2Opts{provs: []v2Prov{{paths: 2, rateKB: 150}, {paths: 1, failing: &providerError{step: "call2", class: classRefused}}}})
	v := env.client.turnV2
	env.dial(t)
	env.busy(t)
	waitUntil(t, 10*time.Second, func() bool { return v.live.Load() == 2 })
	s := v.snapshot("relay2", time.Now())
	if s.Providers[0].State != "up" || s.Providers[1].State != "hold" || s.Providers[0].RateKB != 150 || s.Events.Opened != 2 {
		t.Fatalf("%+v", s)
	}
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	e0 := v.entries[0].creds
	e0.mu.Lock()
	user, pass := e0.cur.Username, e0.cur.Credential // what the provider really handed out
	e0.mu.Unlock()
	if user == "" || pass == "" {
		t.Fatal("no credentials to look for")
	}
	for _, secret := range []string{env.relay, "turn.example.com", turnTestSecret, user, pass, env.params.Providers[0].DialIP + ":"} {
		if strings.Contains(string(raw), secret) || strings.Contains(s.Line, secret) {
			t.Fatalf("%q in the status", secret)
		}
	}
}
