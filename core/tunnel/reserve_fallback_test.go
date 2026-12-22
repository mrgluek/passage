package tunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func failingRoute(err error) *poolFixture {
	return &poolFixture{dial: func(context.Context, string, string) (net.Conn, error) { return nil, err }}
}

func openRoute(dials *atomic.Int32) *poolFixture {
	return &poolFixture{dial: func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		a, b := net.Pipe()
		b.Close()
		return a, nil
	}}
}

func reservePool(primary, reserve soarClient) *routePool {
	return &routePool{clients: []soarClient{primary, reserve}, ipv6: []bool{false, false}, uses: []string{"", "reserve"}}
}

func TestSiteDialTriesTheReserveRoute(t *testing.T) {
	var dials atomic.Int32
	pool := reservePool(failingRoute(errors.New("unreachable")), openRoute(&dials))
	conn, err := pool.siteDialContext(context.Background(), "tcp", "example.org:443")
	if err != nil {
		t.Fatalf("site dial: %v", err)
	}
	conn.Close()
	if dials.Load() != 1 || len(pool.failedUntil) != 0 {
		t.Fatalf("reserve dials %d, marks %v", dials.Load(), pool.failedUntil)
	}
}

func TestBusyRouteTriesTheReserveRoute(t *testing.T) {
	for _, failure := range []error{errRelayBusy, errCredPending} {
		var dials atomic.Int32
		pool := reservePool(failingRoute(failure), openRoute(&dials))
		conn, err := pool.DialContext(context.Background(), "tcp", "example.org:443")
		if err != nil {
			t.Fatalf("%v: %v", failure, err)
		}
		conn.Close()
		if len(pool.failedUntil) != 0 {
			t.Fatalf("%v marked the route: %v", failure, pool.failedUntil)
		}
	}
}

func TestSiteDialRefusalStartsNoReserveRoute(t *testing.T) {
	var dials atomic.Int32
	pool := reservePool(failingRoute(errDestinationRefused), openRoute(&dials))
	for range 2 {
		if _, err := pool.siteDialContext(context.Background(), "tcp", "example.org:443"); !errors.Is(err, errDestinationRefused) {
			t.Fatalf("%v", err)
		}
	}
	if dials.Load() != 0 {
		t.Fatal("a refusal alone started the reserve route")
	}
}

func TestRefusalWithFailedBackupKeepsThePool(t *testing.T) {
	pool := &routePool{clients: []soarClient{failingRoute(errDestinationRefused), failingRoute(errors.New("backup down"))}, ipv6: []bool{false, false}}
	var refresh atomic.Int32
	pool.onFailure = func() { refresh.Add(1) }
	pool.established.Store(true)
	// The second dial finds the refusal remembered and tries only the backup.
	for i := range 2 {
		_, err := pool.DialContext(context.Background(), "tcp", "example.org:443")
		if !errors.Is(err, errDestinationRefused) {
			t.Fatalf("dial %d: %v", i+1, err)
		}
		if !pool.established.Load() || refresh.Load() != 0 {
			t.Fatalf("dial %d: pool failed (refresh requests %d)", i+1, refresh.Load())
		}
		delete(pool.failedUntil, 1)
	}
	// A refusing route that is down itself says nothing for the pool.
	pool.failedUntil = map[int]time.Time{0: time.Now().Add(time.Minute)}
	if _, err := pool.DialContext(context.Background(), "tcp", "example.org:443"); err == nil || errors.Is(err, errDestinationRefused) {
		t.Fatalf("%v", err)
	}
	if pool.established.Load() || refresh.Load() != 1 {
		t.Fatalf("established %v, refresh requests %d", pool.established.Load(), refresh.Load())
	}
}

// silentProxy takes a SOCKS5 greeting and never answers the request.
func silentProxy(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if _, err := io.ReadFull(c, make([]byte, 3)); err != nil {
					return
				}
				c.Write([]byte{5, 0})
				io.Copy(io.Discard, c)
			}()
		}
	}()
	return l.Addr().String()
}

func TestCancelledMyAttemptGetsNoCooldown(t *testing.T) {
	old := routeStagger
	routeStagger = 50 * time.Millisecond
	t.Cleanup(func() { routeStagger = old })
	addr := silentProxy(t)
	my, err := newMyClient(addr)
	if err != nil {
		t.Fatal(err)
	}
	my.ready.Store(true)
	var dials atomic.Int32
	done := make(chan error, 1)
	recorded := &recordedClient{soarClient: my, done: done}
	pool := &routePool{clients: []soarClient{recorded, openRoute(&dials)}, ipv6: []bool{false, false}, kinds: []string{"my", "wss"}}
	conn, err := pool.DialContext(context.Background(), "tcp", "example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("lost attempt: %v", err)
	}
	// The pool marks a route before the attempt's result is in; give it time.
	time.Sleep(50 * time.Millisecond)
	pool.mu.Lock()
	_, cooling := pool.failedUntil[0]
	pool.mu.Unlock()
	if cooling || !my.Established() {
		t.Fatalf("the route that only lost the race: cooldown %v, up %v", cooling, my.Established())
	}
}

func TestTimedOutMyAttemptGetsCooldown(t *testing.T) {
	addr := silentProxy(t)
	my, err := newMyClient(addr)
	if err != nil {
		t.Fatal(err)
	}
	pool := &routePool{clients: []soarClient{my}, ipv6: []bool{false}}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := pool.DialContext(ctx, "tcp", "example.org:443"); err == nil {
		t.Fatal("connected")
	}
	waitUntil(t, 5*time.Second, func() bool {
		pool.mu.Lock()
		defer pool.mu.Unlock()
		_, cooling := pool.failedUntil[0]
		return cooling
	})
}

// recordedClient reports how each dial of the wrapped client ended.
type recordedClient struct {
	soarClient
	done chan error
}

func (c *recordedClient) DialContext(ctx context.Context, n, a string) (net.Conn, error) {
	conn, err := c.soarClient.DialContext(ctx, n, a)
	c.done <- err
	return conn, err
}
