package tunnel

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	links "github.com/mrgluek/passage-link/link"
)

// helloListener returns an address that records the ALPN list of each ClientHello.
func helloListener(t *testing.T) (string, chan []string) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	got := make(chan []string, 8)
	srv.TLS = &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		got <- append([]string{}, h.SupportedProtos...)
		return nil, nil
	}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String(), got
}

func wantALPN(t *testing.T, got chan []string, want ...string) {
	t.Helper()
	select {
	case p := <-got:
		if !reflect.DeepEqual(p, want) {
			t.Fatalf("ALPN %v, want %v", p, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no ClientHello")
	}
}

func TestWSSAnnouncesHTTP1(t *testing.T) {
	addr, got := helloListener(t)
	c, err := NewWSSClient(links.WSSParams{Endpoint: "wss://" + addr + "/w", Key: wssTestKey}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c.dialWSSSession(ctx) // fails on the untrusted certificate
	wantALPN(t, got, "http/1.1")
}

func TestHTTPRouteKeepsH2(t *testing.T) {
	addr, got := helloListener(t)
	c, err := NewHTTPClient(links.HTTPParams{Endpoint: "https://" + addr + "/p", Key: wssTestKey}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c.dialHTTPSession(ctx)
	wantALPN(t, got, "h2", "http/1.1")
}

func TestSubscriptionFetchAnnouncesHTTP1(t *testing.T) {
	addr, got := helloListener(t)
	sub := Subscription{ID: strings.Repeat("ab", 16)}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	fetchSubscription(ctx, sub, "https://example.org/s", func(ctx context.Context, n, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, n, addr)
	})
	wantALPN(t, got, "http/1.1")
}

func TestDoHAnnouncesHTTP1(t *testing.T) {
	addr, got := helloListener(t)
	_, port, _ := net.SplitHostPort(addr)
	client := dohClient([]string{"127.0.0.1"})
	client.Timeout = 5 * time.Second
	client.Get("https://example.org:" + port + "/dns-query")
	wantALPN(t, got, "http/1.1")
}

func TestExtServicesSocketAnnouncesHTTP1(t *testing.T) {
	for _, own := range []string{"", "1"} {
		addr, got := helloListener(t)
		p, err := newExtProvider(map[string]string{"site": "meet.example.org", "own": own})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		tr := p.wsClient.Transport.(*http.Transport)
		tr.DialContext = (&net.Dialer{}).DialContext // the guest dialer refuses loopback
		if conn, err := tr.DialTLSContext(ctx, "tcp", addr); err == nil {
			conn.Close()
		}
		cancel()
		wantALPN(t, got, "http/1.1")
		if p.client.Transport.(*http.Transport).DialTLSContext != nil {
			t.Fatal("config page client changed")
		}
	}
}

// A stalled handshake under a long caller context keeps the "tls timeout"
// stage, while a caller timeout stays a plain timeout.
func TestHandshakeTimeoutKeepsStage(t *testing.T) {
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	go func() {
		for {
			c, err := silent.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	tr := &http.Transport{TLSHandshakeTimeout: 200 * time.Millisecond}
	announceHTTP1(tr)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err = tr.DialTLSContext(ctx, "tcp", silent.Addr().String())
	if got := transportStage(err); got != "tls timeout" {
		t.Fatalf("stage %q (%v)", got, err)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("deadline lost: %v", err)
	}
	short, cancel2 := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel2()
	tr.TLSHandshakeTimeout = 10 * time.Second
	_, err = tr.DialTLSContext(short, "tcp", silent.Addr().String())
	if got := transportStage(err); got != "timeout" {
		t.Fatalf("caller timeout stage %q (%v)", got, err)
	}
}
