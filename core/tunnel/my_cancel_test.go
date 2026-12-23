package tunnel

import (
	"context"
	"net"
	"testing"
)

// A connect cancelled because another route won says nothing about the proxy.
func TestMyCancelledConnectKeepsTheRouteUp(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := newMyClient(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.ready.Store(true)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.DialContext(ctx, "tcp", "mail.example.org:443"); err == nil {
		t.Fatal("dial with a cancelled context")
	}
	if !c.Established() {
		t.Fatal("marked down by a cancelled connect")
	}
}
