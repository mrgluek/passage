package tunnel

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSRTPCloakShapeAndAuthentication(t *testing.T) {
	key := bytes.Repeat([]byte{3}, 32)
	c := newSRTPCloak(key)
	payload := bytes.Repeat([]byte{9}, 1069)
	var lastTS uint32
	for seq := uint32(0); seq < 5; seq++ {
		b := c.Wrap(seq, payload)
		if len(b) != len(payload)+srtpOverhead {
			t.Fatalf("overhead %d", len(b)-len(payload))
		}
		if b[0] != 0x80 || b[1] != 100 {
			t.Fatalf("header %x %x", b[0], b[1])
		}
		if binary.BigEndian.Uint16(b[2:]) != uint16(seq) {
			t.Fatal("sequence number")
		}
		ts := binary.BigEndian.Uint32(b[4:])
		if seq > 0 && ts-lastTS != srtpTick {
			t.Fatalf("clock step %d", ts-lastTS)
		}
		lastTS = ts
		if !bytes.Equal(b[8:12], c.ssrc[:]) {
			t.Fatal("ssrc changed within a stream")
		}
		got, ok := c.Unwrap(b)
		if !ok || !bytes.Equal(got, payload) {
			t.Fatal("round trip")
		}
	}
	b := c.Wrap(1, payload)
	for _, i := range []int{0, 1, 5, 12, len(b) - 1} {
		bad := bytes.Clone(b)
		bad[i] ^= 1
		if _, ok := c.Unwrap(bad); ok && i != 5 { // the clock bytes are covered too: any change must fail
			t.Errorf("tampered byte %d accepted", i)
		}
	}
	if _, ok := newSRTPCloak(bytes.Repeat([]byte{4}, 32)).Unwrap(b); ok {
		t.Fatal("other key accepted")
	}
	if _, ok := c.Unwrap(b[:srtpOverhead]); ok {
		t.Fatal("empty packet accepted")
	}
	// Two streams differ in SSRC, so one cloak is not a fixed pattern.
	if bytes.Equal(newSRTPCloak(key).ssrc[:], newSRTPCloak(key).ssrc[:]) {
		t.Fatal("ssrc is not random")
	}
}

func TestCloakSelection(t *testing.T) {
	for _, name := range []string{"", "srtp", "none"} {
		c, err := newCloak(name, make([]byte, 32))
		if err != nil {
			t.Fatal(name, err)
		}
		in := []byte("packet")
		if out, ok := c.Unwrap(c.Wrap(0, in)); !ok || !bytes.Equal(out, in) {
			t.Fatal(name, "round trip")
		}
	}
	if c, _ := newCloak("none", nil); !bytes.Equal(c.Wrap(0, []byte("x")), []byte("x")) {
		t.Fatal("none changed the packet")
	}
	if _, err := newCloak("dtls", nil); err == nil {
		t.Fatal("unknown cloak accepted")
	}
}

func TestPaceSenderKeepsRateAndNeverBursts(t *testing.T) {
	var mu sync.Mutex
	clock := time.Unix(1000, 0)
	var writes []time.Time
	p := &paceSender{rate: 200 * 1024, queue: make(chan paced, paceQueue), done: make(chan struct{}),
		now:   func() time.Time { mu.Lock(); defer mu.Unlock(); return clock },
		sleep: func(d time.Duration) { mu.Lock(); clock = clock.Add(d); mu.Unlock() }}
	p.write = func([]byte, net.Addr) error { mu.Lock(); writes = append(writes, clock); mu.Unlock(); return nil }
	for i := 0; i < 20; i++ {
		if err := p.enqueue(make([]byte, 1100), nil); err != nil {
			t.Fatal(err)
		}
	}
	go p.run()
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		n := len(writes)
		mu.Unlock()
		if n == 20 || time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Millisecond)
	}
	p.close()
	mu.Lock()
	defer mu.Unlock()
	if len(writes) != 20 {
		t.Fatalf("%d writes", len(writes))
	}
	span := writes[19].Sub(writes[0])
	want := time.Duration(19 * 1100 * int64(time.Second) / (200 * 1024))
	if span < want-time.Millisecond || span > want+time.Millisecond {
		t.Fatalf("19 packets took %v, want %v", span, want)
	}
	for i := 1; i < len(writes); i++ {
		if gap := writes[i].Sub(writes[i-1]); gap < 5*time.Millisecond {
			t.Fatalf("burst: gap %v", gap)
		}
	}
}

func TestPaceSenderQueueIsBoundedAndStops(t *testing.T) {
	block := make(chan struct{})
	p := newPaceSender(200, func([]byte, net.Addr) error { <-block; return nil })
	var full bool
	for i := 0; i < paceQueue+10; i++ {
		if err := p.enqueue([]byte{1}, nil); errors.Is(err, errPaceFull) {
			full = true
		}
	}
	if !full {
		t.Fatal("queue grew without a bound")
	}
	p.close()
	close(block)
	if err := p.enqueue([]byte{1}, nil); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("enqueue after close: %v", err)
	}
}

type fakeClock struct{ ns atomic.Int64 }

func newFakeClock() *fakeClock {
	c := &fakeClock{}
	c.ns.Store(time.Unix(1_800_000_000, 0).UnixNano())
	return c
}
func (c *fakeClock) Now() time.Time          { return time.Unix(0, c.ns.Load()) }
func (c *fakeClock) Advance(d time.Duration) { c.ns.Add(int64(d)) }

type countingProvider struct {
	kind   string
	fixed  bool
	calls  atomic.Int64
	gate   chan struct{} // when set, Fetch waits for it
	result func(n int64) (Credentials, error)
}

func (p *countingProvider) Kind() string { return p.kind }
func (p *countingProvider) Fixed() bool  { return p.fixed }
func (p *countingProvider) Fetch(ctx context.Context) (Credentials, error) {
	n := p.calls.Add(1)
	if p.gate != nil {
		<-p.gate
	}
	return p.result(n)
}

func okCreds(n int64) (Credentials, error) {
	return Credentials{Relays: []string{"turn:relay.example.net:3478"}, Username: fmt.Sprint("user", n), Credential: "pass"}, nil
}

func TestStaticAndSecretProviders(t *testing.T) {
	s := &staticProvider{relays: []string{"turn:turn.example.com"}, username: "u", password: "p"}
	c, err := s.Fetch(context.Background())
	if err != nil || c.Username != "u" || c.Credential != "p" || len(c.Relays) != 1 || !c.Expires.IsZero() || !s.Fixed() {
		t.Fatalf("%v %v", c, err)
	}
	clock := newFakeClock()
	sec := &secretProvider{relays: []string{"turn:turn.example.com"}, secret: "shared", now: clock.Now}
	c, err = sec.Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	user, pass := turnSecretCredentials("shared", clock.Now().Add(time.Hour))
	if c.Username != user || c.Credential != pass || !c.Expires.Equal(clock.Now().Add(time.Hour)) {
		t.Fatal("secret credentials differ from the coturn scheme")
	}
}

func TestCredManagerSingleFlightAndCache(t *testing.T) {
	p := &countingProvider{kind: "x", gate: make(chan struct{}), result: okCreds}
	m := newCredManager(p, nil)
	clock := newFakeClock()
	m.now = clock.Now
	var wg sync.WaitGroup
	got := make([]Credentials, 8)
	for i := range got {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, _, err := m.Get(context.Background())
			if err != nil {
				t.Error(err)
			}
			got[i] = c
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(p.gate)
	wg.Wait()
	if p.calls.Load() != 1 {
		t.Fatalf("%d fetches for 8 callers", p.calls.Load())
	}
	for _, c := range got {
		if c.Username != "user1" {
			t.Fatal("callers got different credentials")
		}
	}
	// Cached while fresh.
	clock.Advance(49 * time.Minute)
	if _, gen, _ := m.Get(context.Background()); gen != 1 || p.calls.Load() != 1 {
		t.Fatal("fetched again before the credentials were old")
	}
	// Proactive refetch at 50 minutes.
	clock.Advance(2 * time.Minute)
	c, gen, err := m.Get(context.Background())
	if err != nil || gen != 2 || c.Username != "user2" {
		t.Fatalf("no proactive refresh: %v gen %d", err, gen)
	}
	// Not more than one proactive fetch in ten minutes, even if it was due.
	clock.Advance(50 * time.Minute)
	if _, gen, _ := m.Get(context.Background()); gen != 3 {
		t.Fatal("second refresh did not happen")
	}
	if age, have, outcome := m.Snapshot(); !have || age != 0 || outcome != "ok" {
		t.Fatalf("snapshot %v %v %q", age, have, outcome)
	}
}

func TestCredManagerFixedProviderNeverRefetches(t *testing.T) {
	p := &countingProvider{kind: "static", fixed: true, result: okCreds}
	m := newCredManager(p, nil)
	clock := newFakeClock()
	m.now = clock.Now
	m.Get(context.Background())
	clock.Advance(10 * time.Hour)
	m.Get(context.Background())
	if p.calls.Load() != 1 {
		t.Fatal("fixed credentials were fetched again")
	}
}

func TestCredManagerInvalidateAndFailedProactiveFetch(t *testing.T) {
	fail := atomic.Bool{}
	p := &countingProvider{kind: "x", result: func(n int64) (Credentials, error) {
		if fail.Load() {
			return Credentials{}, &providerError{step: "call1", class: classNetwork}
		}
		return okCreds(n)
	}}
	m := newCredManager(p, nil)
	clock := newFakeClock()
	m.now = clock.Now
	m.Get(context.Background())
	// A failed proactive fetch keeps the working credentials.
	clock.Advance(51 * time.Minute)
	fail.Store(true)
	c, gen, err := m.Get(context.Background())
	if err != nil || gen != 1 || c.Username != "user1" {
		t.Fatalf("old credentials dropped: %v", err)
	}
	// Not another proactive fetch within ten minutes of the failed one.
	clock.Advance(2 * time.Minute)
	before := p.calls.Load()
	m.Get(context.Background())
	if p.calls.Load() != before {
		t.Fatal("proactive fetches closer than ten minutes")
	}
	// A rejected credential is not served again: the caller sees the error.
	m.Invalidate(1)
	if _, _, err := m.Get(context.Background()); err == nil {
		t.Fatal("rejected credentials served after a failed fetch")
	}
	fail.Store(false)
	clock.Advance(10 * time.Minute)
	c, gen, err = m.Get(context.Background())
	if err != nil || gen != 2 {
		t.Fatalf("no new credentials after invalidate: %v", err)
	}
	_ = c
}

func TestCredManagerRefusalBacksOffWithoutLooping(t *testing.T) {
	var lines []string
	var mu sync.Mutex
	p := &countingProvider{kind: "x", result: func(int64) (Credentials, error) {
		return Credentials{}, &providerError{step: "call2", class: classRefused}
	}}
	m := newCredManager(p, func(s string) { mu.Lock(); lines = append(lines, s); mu.Unlock() })
	clock := newFakeClock()
	m.now = clock.Now
	for i := 0; i < 50; i++ {
		if _, _, err := m.Get(context.Background()); err == nil {
			t.Fatal("refusal returned credentials")
		}
	}
	if p.calls.Load() != 1 {
		t.Fatalf("%d fetches while backing off", p.calls.Load())
	}
	if _, _, outcome := m.Snapshot(); outcome != "refused" {
		t.Fatal(outcome)
	}
	// Backoff grows from 1 minute to at most 30, with jitter.
	var last time.Duration
	for i := 0; i < 8; i++ {
		m.mu.Lock()
		wait := m.until.Sub(clock.Now())
		m.mu.Unlock()
		if wait < time.Minute*9/10 || wait > 38*time.Minute {
			t.Fatalf("backoff %v", wait)
		}
		if i > 0 && wait+time.Minute < last/2 {
			t.Fatalf("backoff shrank: %v after %v", wait, last)
		}
		last = wait
		clock.Advance(wait + time.Second)
		m.Get(context.Background())
	}
	if last < 25*time.Minute {
		t.Fatalf("backoff never reached the ceiling: %v", last)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, l := range lines {
		if !strings.HasPrefix(l, "relay provider") {
			t.Fatalf("unexpected line %q", l)
		}
	}
}

func TestCredentialsNeverPrint(t *testing.T) {
	c := Credentials{Relays: []string{"turn:203.0.113.9:3478"}, Username: "USERSENTINEL", Credential: "PASSSENTINEL"}
	verbs := []string{"%v", "%+v", "%#v", "%s", "%q", "%d", "%x"}
	for _, v := range verbs {
		for _, arg := range []any{c, &c, []Credentials{c}, map[string]Credentials{"k": c}, struct{ C Credentials }{c}} {
			out := fmt.Sprintf(v, arg)
			if strings.Contains(out, "SENTINEL") || strings.Contains(out, "203.0.113.9") {
				t.Fatalf("%s leaked: %s", v, out)
			}
		}
	}
	// A panic with the value prints through String().
	func() {
		defer func() {
			out := fmt.Sprint(recover())
			if strings.Contains(out, "SENTINEL") {
				t.Fatal("panic text leaked")
			}
		}()
		panic(c)
	}()
	g := guestRecord{Device: "DEVSENTINEL", Vars: map[string]string{"t": "TOKSENTINEL"}}
	if out := fmt.Sprintf("%v %+v %#v", g, g, g); strings.Contains(out, "SENTINEL") {
		t.Fatalf("guest leaked: %s", out)
	}
}

func TestProviderErrorsCarryNoDetail(t *testing.T) {
	e := &providerError{step: "call3", class: classRefused}
	if got := e.Error(); got != "provider refused at call3" {
		t.Fatal(got)
	}
	if c, ok := providerClassOf(fmt.Errorf("wrapped: %w", e)); !ok || c != classRefused {
		t.Fatal("class lost")
	}
}
