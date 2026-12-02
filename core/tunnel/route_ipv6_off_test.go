package tunnel

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

const v6Target = "[2001:db8::1]:443"

type v6Pool struct {
	pool  *routePool
	asked [2]int
	now   time.Time
	// answers per route; nil means connect
	err [2]error
}

func newV6Pool() *v6Pool {
	f := &v6Pool{now: time.Unix(1000, 0)}
	clients := make([]soarClient, 2)
	for i := range clients {
		clients[i] = &poolFixture{dial: func(_ context.Context, _, a string) (net.Conn, error) {
			f.asked[i]++
			if f.err[i] != nil {
				return nil, f.err[i]
			}
			c, d := net.Pipe()
			d.Close()
			return c, nil
		}}
	}
	f.pool = &routePool{clients: clients, ipv6: []bool{true, true}, now: func() time.Time { return f.now }}
	return f
}

func (f *v6Pool) dial(addr string) error {
	c, err := f.pool.DialContext(context.Background(), "tcp", addr)
	if c != nil {
		c.Close()
	}
	return err
}

func TestRouteWithoutIPv6IsNotAskedAgain(t *testing.T) {
	for _, c := range []struct {
		name   string
		err    error
		target string
		off    bool
	}{
		{"reply 3 for IPv6", errNetworkUnreachable, v6Target, true},
		{"reply 2 for IPv6 literal", errDestinationRefused, v6Target, true},
		{"reply 4-6 for IPv6", errDestinationUnreachable, v6Target, false},
		{"reply 3 for IPv4", errNetworkUnreachable, "192.0.2.1:443", false},
		{"reply 2 for IPv4", errDestinationRefused, "192.0.2.1:443", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newV6Pool()
			f.err = [2]error{c.err, c.err}
			f.dial(c.target)
			if got := f.pool.anyIPv6Off(); got != c.off {
				t.Fatalf("IPv6 off = %v, want %v", got, c.off)
			}
			if len(f.pool.failedUntil) != 0 {
				t.Fatal("the answer penalised a route")
			}
		})
	}
}

func TestIPv6GoesToTheNextRouteAndStops(t *testing.T) {
	f := newV6Pool()
	f.err[0] = errNetworkUnreachable
	routeStagger = 5 * time.Millisecond
	t.Cleanup(func() { routeStagger = 2 * time.Second })
	if err := f.dial(v6Target); err != nil {
		t.Fatal(err)
	}
	if f.asked[0] != 1 || f.asked[1] != 1 {
		t.Fatalf("asked %v, want one each", f.asked)
	}
	// Both routes should now see only what they can carry: route 0 is off.
	for range 1000 {
		if err := f.dial(v6Target); err != nil {
			t.Fatal(err)
		}
	}
	if f.asked[0] != 1 {
		t.Fatalf("route without IPv6 asked %d times", f.asked[0])
	}
	// IPv4 still goes to the first route.
	f.dial("192.0.2.1:443")
	if f.asked[0] != 2 {
		t.Fatal("IPv4 was not sent to the route")
	}
}

func TestAllRoutesWithoutIPv6(t *testing.T) {
	f := newV6Pool()
	f.err = [2]error{errNetworkUnreachable, errDestinationRefused}
	f.dial(v6Target)
	before := f.asked
	err := f.dial("[2001:db8::2]:443")
	if !errors.Is(err, errIPv6Off) || !errors.Is(err, errNoIPv6Route) {
		t.Fatalf("got %v, want errIPv6Off", err)
	}
	if f.asked != before {
		t.Fatalf("routes asked again: %v -> %v", before, f.asked)
	}
	if len(f.pool.failedUntil) != 0 {
		t.Fatal("route health penalised")
	}
}

func TestIPv6OffExpires(t *testing.T) {
	f := newV6Pool()
	f.err = [2]error{errNetworkUnreachable, errNetworkUnreachable}
	f.dial(v6Target)
	f.now = f.now.Add(ipv6OffFor - time.Second)
	if !errors.Is(f.dial("[2001:db8::3]:443"), errIPv6Off) {
		t.Fatal("expired too early")
	}
	f.err = [2]error{}
	f.now = f.now.Add(2 * time.Second)
	before := f.asked
	if err := f.dial("[2001:db8::4]:443"); err != nil {
		t.Fatal(err)
	}
	if f.asked == before {
		t.Fatal("route not asked after expiry")
	}
}

func TestIPv6OffClearedByNetworkChange(t *testing.T) {
	f := newV6Pool()
	f.err = [2]error{errNetworkUnreachable, errNetworkUnreachable}
	f.dial(v6Target)
	f.pool.resetIPv6()
	if f.pool.anyIPv6Off() {
		t.Fatal("still off after reset")
	}
}

func TestSocksReplyCodes(t *testing.T) {
	for code, want := range map[byte]error{2: errDestinationRefused, 3: errNetworkUnreachable, 4: errDestinationUnreachable, 5: errDestinationUnreachable} {
		a, b := net.Pipe()
		go func() {
			buf := make([]byte, 64)
			b.Read(buf)
			b.Write([]byte{5, code, 0, 1})
		}()
		err := socksRequest(a, "[2001:db8::1]:443")
		a.Close()
		b.Close()
		if !errors.Is(err, want) {
			t.Errorf("reply %d: %v, want %v", code, err, want)
		}
		if code != 3 && errors.Is(err, errNetworkUnreachable) {
			t.Errorf("reply %d counted as network unreachable", code)
		}
	}
}
