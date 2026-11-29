package tunnel

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/getlantern/soar"
)

// stuckSoar blocks Established and PathStats like a client whose send loop
// holds its lock inside a socket write.
type stuckSoar struct {
	release chan struct{}
	calls   atomic.Int32
}

func (s *stuckSoar) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, net.ErrClosed
}
func (s *stuckSoar) Established() bool { s.calls.Add(1); <-s.release; return true }
func (s *stuckSoar) PathStats() []soar.PathStat {
	<-s.release
	return nil
}
func (s *stuckSoar) Close() error { return nil }

func stuckLazy(t *testing.T) (*lazySoar, *stuckSoar) {
	t.Helper()
	fake := &stuckSoar{release: make(chan struct{})}
	t.Cleanup(func() { close(fake.release) })
	l := &lazySoar{newClient: func() (soarClient, error) { return fake, nil }, idle: time.Hour, wait: 5 * time.Millisecond}
	l.client = fake
	return l, fake
}

func within(t *testing.T, what string, d time.Duration, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("%s blocked on a stuck soar client", what)
	}
}

func TestStatusAndAcceptSurviveStuckSoar(t *testing.T) {
	var d net.Dialer
	tt := newTestTunnel(t, ModeAlways, d.DialContext, d.DialContext)
	l, fake := stuckLazy(t)
	tt.client = l
	within(t, "Status", 2*time.Second, func() { tt.Status(5) })
	within(t, "settleHealth", 2*time.Second, tt.settleHealth)
	// Tunnel.mu must be free: a new SOCKS connection is still served.
	c, err := net.Dial("tcp", tt.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 2)
	if _, err := c.Read(reply); err != nil {
		t.Fatalf("no SOCKS greeting reply while soar is stuck: %v", err)
	}
	if n := fake.calls.Load(); n > 1 {
		t.Fatalf("%d Established calls piled up, want 1 refresh at a time", n)
	}
}

func TestLazySoarSnapshotFollowsClient(t *testing.T) {
	fake := &stuckSoar{release: make(chan struct{})}
	close(fake.release)
	l := &lazySoar{newClient: func() (soarClient, error) { return fake, nil }, idle: time.Hour}
	if l.Established() {
		t.Fatal("established without a client")
	}
	l.client = fake
	if !l.Established() {
		t.Fatal("answer of a responsive client was not returned")
	}
}

func TestSoarGuardsSkipIPv6WithoutRoute(t *testing.T) {
	var route atomic.Bool
	now := time.Now()
	probe := newIPv6Probe(route.Load)
	probe.now = func() time.Time { return now }
	pc, err := soarListenPacket(probe)(context.Background(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	v6 := &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 53}
	v4 := pc.LocalAddr()
	if _, err := pc.WriteTo([]byte("x"), v6); err != errNoIPv6Route {
		t.Fatalf("IPv6 send without a route: %v", err)
	}
	if _, err := pc.WriteTo([]byte("x"), v4); err != nil {
		t.Fatalf("IPv4 send refused: %v", err)
	}
	// A network change brings a route back; the verdict is re-checked.
	route.Store(true)
	now = now.Add(time.Minute)
	if !probe.has() {
		t.Fatal("route appeared but verdict stayed")
	}
	if _, err := soarDialTCP(newIPv6Probe(func() bool { return false }))(context.Background(), "tcp", "[2001:db8::1]:53"); err != errNoIPv6Route {
		t.Fatalf("IPv6 TCP dial without a route: %v", err)
	}
}
