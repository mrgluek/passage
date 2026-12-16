package update

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"
)

func TestDownloadAnnouncesHTTP1(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	got := make(chan []string, 4)
	srv.TLS = &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		got <- append([]string{}, h.SupportedProtos...)
		return nil, nil
	}}
	srv.StartTLS()
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	open(ctx, func(ctx context.Context, n, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, n, srv.Listener.Addr().String())
	}, "https://example.org/a", "")
	select {
	case p := <-got:
		if !reflect.DeepEqual(p, []string{"http/1.1"}) {
			t.Fatalf("ALPN %v", p)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no ClientHello")
	}
}
