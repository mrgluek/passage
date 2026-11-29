package tunnel

import (
	"context"
	"net"
	"sync"
	"time"
)

// soarWriteTimeout bounds one UDP send of the soar client. It sends under its
// own lock, so a write that never returns would freeze the whole client.
const soarWriteTimeout = 250 * time.Millisecond

// ipv6Probe caches the answer of an IPv6 route check, so it can run on
// every send.
type ipv6Probe struct {
	check func() bool
	ttl   time.Duration
	now   func() time.Time
	mu    sync.Mutex
	at    time.Time
	ok    bool
}

func newIPv6Probe(check func() bool) *ipv6Probe {
	return &ipv6Probe{check: check, ttl: 3 * time.Second, now: time.Now}
}

func (p *ipv6Probe) has() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if now := p.now(); p.at.IsZero() || now.Sub(p.at) >= p.ttl {
		p.ok, p.at = p.check(), now
	}
	return p.ok
}

func isIPv6Addr(a net.Addr) bool {
	switch a := a.(type) {
	case *net.UDPAddr:
		return a.IP.To4() == nil
	case *net.TCPAddr:
		return a.IP.To4() == nil
	}
	return false
}

type guardedPacketConn struct {
	net.PacketConn
	probe *ipv6Probe
}

func (c *guardedPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if isIPv6Addr(addr) && !c.probe.has() {
		return 0, errNoIPv6Route
	}
	c.PacketConn.SetWriteDeadline(time.Now().Add(soarWriteTimeout))
	return c.PacketConn.WriteTo(b, addr)
}

// soarListenPacket opens soar's UDP socket. A send to an IPv6 resolver fails
// at once while the device has no IPv6 route (checked again after a network
// change), and no send waits longer than soarWriteTimeout.
func soarListenPacket(probe *ipv6Probe) func(context.Context, string, string) (net.PacketConn, error) {
	return func(ctx context.Context, network, address string) (net.PacketConn, error) {
		var lc net.ListenConfig
		pc, err := lc.ListenPacket(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return &guardedPacketConn{PacketConn: pc, probe: probe}, nil
	}
}

// soarDialTCP is dialResolver without IPv6 resolvers while there is no route.
func soarDialTCP(probe *ipv6Probe) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if isIPv6Address(addr) && !probe.has() {
			return nil, errNoIPv6Route
		}
		return dialResolver(ctx, network, addr)
	}
}
