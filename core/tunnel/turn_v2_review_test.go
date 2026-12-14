package tunnel

import (
	"bytes"
	"context"
	"io"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func channelData(n int) []byte {
	b := []byte{0x40, 0, byte(n >> 8), byte(n)}
	b = append(b, bytes.Repeat([]byte{7}, n)...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

// A pooled allocation nobody reads must not stop the read loop: it keeps
// taking packets off the wire (dropping the surplus) so control replies still arrive.
func TestWireReadLoopNeverBlocksOnAFullQueue(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	w := &turnWire{conn: a, stream: true, pending: map[string]chan []byte{}, data: make(chan []byte, 4), done: make(chan struct{})}
	go w.readLoop()
	defer w.close()
	done := make(chan struct{})
	go func() {
		for i := 0; i < 50; i++ { // net.Pipe writes return only when the loop has read them
			b.Write(channelData(100))
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the read loop stopped reading with a full queue")
	}
	if len(w.data) != 4 {
		t.Fatalf("queue holds %d packets", len(w.data))
	}
}

// Two requests at once (a refresh and a release) share the nonce.
func TestWireNonceIsGuarded(t *testing.T) {
	w := &turnWire{}
	var n atomic.Int64
	done := make(chan struct{})
	go func() {
		for i := 0; i < 1000; i++ {
			w.nonceMu.Lock()
			w.nonce = "a"
			w.nonceMu.Unlock()
			n.Add(1)
		}
		close(done)
	}()
	for i := 0; i < 1000; i++ {
		w.nonceMu.Lock()
		_ = w.nonce
		w.nonceMu.Unlock()
	}
	<-done
}

func TestCredentialsAnsweredFromACacheDoNotRotatePaths(t *testing.T) {
	var logs []string
	p := &countingProvider{kind: "x", result: func(int64) (Credentials, error) {
		return Credentials{Relays: []string{"turn:relay.example.net:3478"}, Username: "u", Credential: "p"}, nil
	}}
	m := newCredManager(p, func(s string) { logs = append(logs, s) })
	now := time.Now()
	m.now = func() time.Time { return now }
	if _, gen, err := m.Get(context.Background()); err != nil || gen != 1 {
		t.Fatalf("%d %v", gen, err)
	}
	now = now.Add(credRefetchAge + time.Minute)
	_, gen, err := m.Get(context.Background())
	if err != nil || gen != 1 || p.calls.Load() != 2 {
		t.Fatalf("gen %d, %d fetches, %v: unchanged credentials started a new generation", gen, p.calls.Load(), err)
	}
	if slices.ContainsFunc(logs, func(s string) bool { return strings.Contains(s, "refreshed") }) {
		t.Fatalf("logged a refresh: %v", logs)
	}
}

// A short lifetime is refreshed a third before its end, not at the fixed
// margin, which would be spent before the first attempt.
func TestShortLifetimeRefreshMargin(t *testing.T) {
	now := time.Now()
	m := newCredManager(&countingProvider{kind: "x", result: okCreds}, nil)
	m.now = func() time.Time { return now }
	m.cur = &Credentials{Expires: now.Add(120 * time.Second)}
	m.fetched, m.attempt = now, now.Add(-time.Hour)
	if m.due(now.Add(30 * time.Second)) {
		t.Fatal("asked for new credentials too early")
	}
	if !m.due(now.Add(81 * time.Second)) {
		t.Fatal("did not ask for new credentials a third before the end")
	}
}

func TestIdlePathsOfAnOldGenerationAreNotReused(t *testing.T) {
	env := v2Fixture(t, v2Opts{})
	v := env.client.turnV2
	e := v.entries[0]
	e.creds.mu.Lock()
	e.creds.gen = 2
	e.creds.mu.Unlock()
	a, b := net.Pipe()
	go io.Copy(io.Discard, b)
	t.Cleanup(func() { a.Close(); b.Close() })
	w := &turnWire{conn: a, pending: map[string]chan []byte{}, data: make(chan []byte, 4), done: make(chan struct{})}
	p := &turnPath{wire: w, gen: 1, e: e, v: v}
	p.refreshed.Store(time.Now().UnixNano())
	e.allocs.Add(1)
	e.mu.Lock()
	e.idle = append(e.idle, p)
	e.mu.Unlock()
	if got := v.takeIdle(context.Background(), e); got != nil {
		t.Fatal("a path from before the credential rotation was handed out")
	}
}

func TestGuestProviderDialsPublicRelaysOnly(t *testing.T) {
	f := newFakeCallService(t)
	g, _, _ := testGuest(t, f.cfg(), f, "")
	if !g.PublicRelaysOnly() || !publicOnly(g) {
		t.Fatal("relay addresses from the service are not filtered")
	}
	g.allowHTTP = true // the tests' loopback relays
	if g.PublicRelaysOnly() {
		t.Fatal("test opt-out ignored")
	}
}

// The first usable entry's credentials win, not those of an entry that was dropped.
func TestExtCredentialsComeFromTheFirstAcceptedEntry(t *testing.T) {
	p := &extProvider{now: time.Now}
	iq := &xmlIQ{Services: []xmlService{
		{Type: "turn", Host: "10.0.0.5", Port: "3478", Username: "u1", Password: "p1"},
		{Type: "turn", Host: "8.8.8.8", Port: "3478", Username: "u2", Password: "p2"},
	}}
	c, _, err := p.credentials(context.Background(), iq)
	if err != nil || c.Username != "u2" || len(c.Relays) != 1 {
		t.Fatalf("%+v %v", c, err)
	}
}

// The paced flow takes a while; a long lifetime is measured from its end, so
// the saved lifetime never exceeds the maximum a reload accepts.
func TestExtLifetimeIsMeasuredAfterThePacedFlow(t *testing.T) {
	f := newFakeConference(t)
	f.ttl = 72 * time.Hour
	p := f.provider(nil)
	var offset atomic.Int64
	p.now = func() time.Time { return time.Now().Add(time.Duration(offset.Load())) }
	f.clock = p.now
	p.floor = 3 * time.Second
	p.sleep = func(_ context.Context, d time.Duration) error { offset.Add(int64(d)); return nil }
	if _, err := p.Fetch(context.Background()); err != nil {
		t.Fatal(err)
	}
	if p.life > extMaxLife || p.life < extMaxLife-time.Minute {
		t.Fatalf("lifetime %v, want at most %v", p.life, extMaxLife)
	}
}

// A cold credential fetch has its own budget: the paced flow alone is longer
// than the time one relay allocation gets.
func TestCredentialBudgetCoversAColdPacedFlow(t *testing.T) {
	if turnV2CredWait < 7*extFloor+turnV2OpenWait/2 || turnV2CredWait <= turnV2OpenWait {
		t.Fatalf("credential wait %v too short for a paced flow of %v", turnV2CredWait, 7*extFloor)
	}
}
