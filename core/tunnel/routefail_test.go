package tunnel

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"syscall"
	"testing"
	"time"

	links "github.com/mrgluek/passage-link/link"
)

func TestTransportStage(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		want string
	}{
		"tls alert":    {tls.AlertError(40), "tls alert: handshake failure"},
		"tls text":     {errors.New("remote error: tls: handshake failure"), "tls alert: handshake failure"},
		"dns":          {&net.DNSError{Err: "no such host", Name: "example.org"}, "dns"},
		"deadline":     {context.DeadlineExceeded, "timeout"},
		"dial refused": {&net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}, "connect"},
		"reset":        {&net.OpError{Op: "read", Err: syscall.ECONNRESET}, "reset"},
		"eof":          {io.ErrUnexpectedEOF, "reset"},
		"other":        {errors.New("boom"), "network"},
	} {
		if got := transportStage(tc.err); got != tc.want {
			t.Errorf("%s: %s, want %s", name, got, tc.want)
		}
	}
}

func TestRouteFailureKeepsTheSentinel(t *testing.T) {
	err := failed(errHTTPFailed, &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED})
	if !errors.Is(err, errHTTPFailed) || errors.Is(err, errHTTPRefused) || err.Error() != "HTTP request failed (connect)" {
		t.Fatal(err)
	}
	if strings.Contains(failed(errWSSFailed, &net.OpError{Op: "dial", Addr: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443}, Err: syscall.ECONNREFUSED}).Error(), "192.0.2.1") {
		t.Fatal("address in the error text")
	}
}

// A server that answers the upgrade with a status is told apart from a cut.
func TestWSSUpgradeRefusalAndCutAreDistinct(t *testing.T) {
	key := make([]byte, 32)
	refuse := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "no", http.StatusForbidden) }))
	defer refuse.Close()
	c, err := NewWSSClient(links.WSSParams{Endpoint: "wss://" + strings.TrimPrefix(refuse.URL, "https://"), Key: key}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.httpClient = refuse.Client()
	_, err = c.dialWSSSession(context.Background())
	if !errors.Is(err, errWSSUpgrade) || errors.Is(err, errWSSFailed) || !strings.Contains(err.Error(), "HTTP 403") {
		t.Fatalf("refusal: %v", err)
	}
	// A server that is not TLS at all: the TLS stage fails, no HTTP answer.
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer plain.Close()
	c2, _ := NewWSSClient(links.WSSParams{Endpoint: "wss://" + strings.TrimPrefix(plain.URL, "http://"), Key: key}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = c2.dialWSSSession(ctx)
	if !errors.Is(err, errWSSFailed) || !strings.Contains(err.Error(), "(tls not-tls)") {
		t.Fatalf("tls cut: %v", err)
	}
}

func TestGoneRouteCoolsLongAndIsNoVerdict(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	gone := refusedWith(errWSSUpgrade, 404)
	if !routeGone(gone) || !routeGone(refusedWith(errWSSUpgrade, 410)) || routeGone(refusedWith(errWSSUpgrade, 403)) || routeGone(errors.New("x")) {
		t.Fatal("routeGone")
	}
	bad := &poolFixture{dial: func(context.Context, string, string) (net.Conn, error) { return nil, gone }}
	good := &poolFixture{dial: poolSuccess}
	p := &routePool{clients: []soarClient{bad, good}, ipv6: []bool{false, false}, now: func() time.Time { return now }}
	conn, err := p.DialContext(context.Background(), "tcp", "example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if got := p.failedUntil[0].Sub(now); got != routeGoneCooldown {
		t.Fatalf("cooldown = %v", got)
	}
	clock := time.Unix(1000, 0)
	tt, g := evidenceTunnel(&clock)
	tt.recordFailedDial(g, "br", gone, 0)
	if g.lastConnResult.Outcome != "" {
		t.Fatal("a gone route became the last result", g.lastConnResult)
	}
	tt.recordFailedDial(g, "br", refusedWith(errWSSUpgrade, 403), 0)
	if g.lastConnResult.Outcome != "refused" {
		t.Fatal("other refusals still count", g.lastConnResult)
	}
}

func TestDestinationRefusalIsNoGroupResult(t *testing.T) {
	clock := time.Unix(1000, 0)
	tt, g := evidenceTunnel(&clock)
	tt.recordFailedDial(g, "berry-uk", fmt.Errorf("x: %w", errDestinationRefused), 0)
	tt.recordFailedDial(g, "berry-uk", errDestinationUnreachable, 0)
	if g.lastConnResult.Outcome != "" || !g.lastConn.IsZero() {
		t.Fatal("policy refusal recorded", g.lastConnResult)
	}
	tt.recordConnection(g, "ok", "berry-de")
	tt.recordFailedDial(g, "berry-uk", errors.New("reset"), 0)
	if g.lastConnOK.IsZero() || g.lastConnResult.Outcome != "refused" {
		t.Fatal("ok time or failure lost", g.lastConnOK, g.lastConnResult)
	}
}

// stageOf is the stage in the error text, "" when there is none.
func stageOf(err error) string {
	var f *routeFailure
	if errors.As(err, &f) {
		return f.stage
	}
	return ""
}

func stageClient(t *testing.T, endpoint string, http bool) *WSSClient {
	t.Helper()
	key := make([]byte, 32)
	var c *WSSClient
	var err error
	if http {
		c, err = NewHTTPClient(links.HTTPParams{Endpoint: endpoint, Key: key}, nil)
	} else {
		c, err = NewWSSClient(links.WSSParams{Endpoint: endpoint, Key: key}, nil)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// Each failure class has its own stage, in the WSS and the HTTP route alike,
// and the text carries no address.
func TestRouteFailureStagesAgainstLocalServers(t *testing.T) {
	// TLS server that only speaks 1.3, reached by a client limited to 1.2: a real alert.
	modern := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	modern.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	modern.StartTLS()
	defer modern.Close()
	// Server that answers with a fixed status.
	status := func(code int) *httptest.Server {
		return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "x", code) }))
	}
	s403, s503 := status(403), status(503)
	defer s403.Close()
	defer s503.Close()
	// Server that accepts and never answers.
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
	// A port nobody listens on.
	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	closedAddr := closed.Addr().String()
	closed.Close()

	trust := func(c *WSSClient, s *httptest.Server) {
		c.httpClient.Transport.(*http.Transport).TLSClientConfig = s.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	}
	cases := []struct {
		name   string
		url    string // host:port
		setup  func(*WSSClient)
		timeIn time.Duration
		want   string
		base   func(bool) error
	}{
		{"connect", closedAddr, nil, 5 * time.Second, "connect", failedBase},
		{"tls alert", strings.TrimPrefix(modern.URL, "https://"), func(c *WSSClient) {
			trust(c, modern)
			c.httpClient.Transport.(*http.Transport).TLSClientConfig.MaxVersion = tls.VersionTLS12
		}, 5 * time.Second, "tls alert: protocol version not supported", failedBase},
		{"tls certificate", strings.TrimPrefix(modern.URL, "https://"), nil, 5 * time.Second, "tls certificate", failedBase},
		{"tls timeout", silent.Addr().String(), nil, 300 * time.Millisecond, "timeout", failedBase},
		{"status 403", strings.TrimPrefix(s403.URL, "https://"), func(c *WSSClient) { trust(c, s403) }, 5 * time.Second, "HTTP 403", refusedBase},
		{"status 503", strings.TrimPrefix(s503.URL, "https://"), func(c *WSSClient) { trust(c, s503) }, 5 * time.Second, "HTTP 503", refusedBase},
	}
	for _, httpRoute := range []bool{false, true} {
		for _, tc := range cases {
			name := tc.name + " wss"
			endpoint := "wss://" + tc.url + "/p"
			if httpRoute {
				name, endpoint = tc.name+" http", "https://"+tc.url+"/p"
			}
			t.Run(name, func(t *testing.T) {
				c := stageClient(t, endpoint, httpRoute)
				if tc.setup != nil {
					tc.setup(c)
				}
				ctx, cancel := context.WithTimeout(context.Background(), tc.timeIn)
				defer cancel()
				var err error
				if httpRoute {
					_, err = c.openHTTPSession(ctx)
				} else {
					_, err = c.dialWSSSession(ctx)
				}
				if got := stageOf(err); got != tc.want {
					t.Fatalf("stage %q, want %q (%v)", got, tc.want, err)
				}
				if !errors.Is(err, tc.base(httpRoute)) {
					t.Fatalf("base lost: %v", err)
				}
				if strings.Contains(err.Error(), "127.0.0.1") || strings.Contains(err.Error(), "localhost") {
					t.Fatalf("address in %q", err)
				}
			})
		}
	}
}

func failedBase(http bool) error {
	if http {
		return errHTTPFailed
	}
	return errWSSFailed
}

func refusedBase(http bool) error {
	if http {
		return errHTTPRefused
	}
	return errWSSUpgrade
}

func TestTransportStageDetail(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		want string
	}{
		"alert":       {&net.OpError{Op: "remote error", Err: tls.AlertError(40)}, "tls alert: handshake failure"},
		"remote text": {errors.New("Get x: remote error: tls: bad certificate"), "tls alert: bad certificate"},
		"certificate": {&tls.CertificateVerificationError{Err: errors.New("x")}, "tls certificate"},
		"not tls":     {tls.RecordHeaderError{Msg: "first record does not look like a TLS handshake"}, "tls not-tls"},
		"tls timeout": {errors.New("net/http: TLS handshake timeout"), "tls timeout"},
	} {
		if got := transportStage(tc.err); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
	if err := failed(errWSSFailed, context.DeadlineExceeded); !errors.Is(err, context.DeadlineExceeded) || !isDialTimeout(err) || err.Error() != "WSS handshake failed (timeout)" {
		t.Fatal(err)
	}
}

// DialContext keeps the stage of a handshake that timed out; it used to
// replace it with the bare context error.
func TestDialContextKeepsTheTimeoutStage(t *testing.T) {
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
	for _, httpRoute := range []bool{false, true} {
		endpoint := "wss://" + silent.Addr().String() + "/p"
		if httpRoute {
			endpoint = "https://" + silent.Addr().String() + "/p"
		}
		c := stageClient(t, endpoint, httpRoute)
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		_, err := c.DialContext(ctx, "tcp", "target.example.org:443")
		cancel()
		if got := stageOf(err); got != "timeout" {
			t.Fatalf("http=%v: stage %q (%v)", httpRoute, got, err)
		}
		if !errors.Is(err, failedBase(httpRoute)) || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("http=%v: lost the base or the deadline: %v", httpRoute, err)
		}
	}
}

// A route failure keeps its own text in reports, whatever its cause is.
func TestShortErrorOfRouteFailure(t *testing.T) {
	for name, cause := range map[string]error{
		"alert":       tls.AlertError(70),
		"bad alert":   tls.AlertError(42),
		"certificate": &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}},
		"connect":     &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED},
	} {
		err := failed(errWSSFailed, cause)
		if got := shortError(err); got != err.Error() {
			t.Errorf("%s: got %q, want %q", name, got, err.Error())
		}
	}
}

// The exit's own failure is not an answer of the destination.
func TestRouteFailureIsNotADestinationAnswer(t *testing.T) {
	for name, cause := range map[string]error{
		"refused":     &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED},
		"unreachable": &net.OpError{Op: "dial", Err: syscall.ENETUNREACH},
		"dns":         &net.DNSError{Err: "no such host", Name: "exit.example.org"},
	} {
		err := failed(errWSSFailed, cause)
		if got := otherOutcomeOf(err); got != otherFailed {
			t.Errorf("%s: outcome %v", name, got)
		}
		got := logErr(&group{kind: kindOther}, "198.51.100.10:443", err)
		if got != err.Error() || strings.Contains(got, "198.51.100") {
			t.Errorf("%s: log text %q", name, got)
		}
	}
	if got := otherOutcomeOf(&net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}); got != otherRefused {
		t.Errorf("a destination refusal became %v", got)
	}
}

// A caller's cancel is context.Canceled, not a network failure, in both routes.
func TestDialContextCancelStaysCanceled(t *testing.T) {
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
	for _, httpRoute := range []bool{false, true} {
		endpoint := "wss://" + silent.Addr().String() + "/p"
		if httpRoute {
			endpoint = "https://" + silent.Addr().String() + "/p"
		}
		c := stageClient(t, endpoint, httpRoute)
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(200*time.Millisecond, cancel)
		_, err := c.DialContext(ctx, "tcp", "target.example.org:443")
		if !errors.Is(err, context.Canceled) || stageOf(err) != "" {
			t.Fatalf("http=%v: %v", httpRoute, err)
		}
	}
}

// An HTTP exit that answers 200 and then stalls is a timeout, every time: the
// ended session must not win against the expired deadline.
func TestHTTPStallAfter200IsATimeout(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer srv.Close()
	for i := 0; i < 20; i++ {
		c := stageClient(t, "https://"+strings.TrimPrefix(srv.URL, "https://")+"/p", true)
		c.httpClient.Transport.(*http.Transport).TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
		_, err := c.openHTTPSession(ctx)
		cancel()
		if stageOf(err) != "timeout" || !errors.Is(err, errHTTPFailed) {
			t.Fatalf("round %d: %v", i, err)
		}
	}
}
