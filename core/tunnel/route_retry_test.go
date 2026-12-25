package tunnel

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	links "github.com/mrgluek/passage-link/link"
)

// helloFilter stands in front of a TLS server: it closes a connection whose
// first record has one of the names, and passes the rest on. A name split
// across records is not seen.
func helloFilter(t *testing.T, backend string, blocked ...string) string {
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
				head := make([]byte, 5)
				if _, err := io.ReadFull(c, head); err != nil {
					return
				}
				body := make([]byte, int(head[3])<<8|int(head[4]))
				if _, err := io.ReadFull(c, body); err != nil {
					return
				}
				for _, name := range blocked {
					if name == "*" || bytes.Contains(body, []byte(name)) {
						return
					}
				}
				b, err := net.Dial("tcp", backend)
				if err != nil {
					return
				}
				defer b.Close()
				b.Write(append(head, body...))
				go io.Copy(b, c)
				io.Copy(c, b)
			}()
		}
	}()
	return l.Addr().String()
}

// filtered is an http or wss route behind helloFilter. The test certificate
// covers example.com and its subdomains.
func filtered(t *testing.T, sni, other string, blocked ...string) routeServer {
	t.Helper()
	srv := tlsFixture(t, func(http.ResponseWriter, *http.Request) {})
	addr := helloFilter(t, srv.Listener.Addr().String(), blocked...)
	return routeServer{addr: addr, tls: true, name: sni, host: "example.com", retryNames: true, other: other}
}

func stageList(stages []RouteStage) string {
	var out []string
	for _, s := range stages {
		n := s.Stage
		if s.Plan != "" {
			n += "=" + s.Plan
		}
		if !s.OK {
			n += "!"
		}
		out = append(out, n)
	}
	return strings.Join(out, " ")
}

func TestCheckRouteRetriesAFailedHandshake(t *testing.T) {
	tests := []struct {
		name    string
		sni     string
		other   string
		blocked []string
		want    string
	}{
		{"nothing blocked", "front.example.com", "ref.example.org", nil, "tcp tls"},
		{"the route's name", "front.example.com", "ref.example.org", []string{"front.example.com"},
			"tcp tls! tls-name tls-split=split:sni! tls-split=tlsfrag:1 tls-other"},
		{"every name", "front.example.com", "ref.example.org", []string{"*"},
			"tcp tls! tls-name! tls-split=split:sni! tls-split=tlsfrag:1! tls-split=disorder:sni! tls-other!"},
		{"no other name of its own", "example.com", "", []string{"*"},
			"tcp tls! tls-split=split:sni! tls-split=tlsfrag:1! tls-split=disorder:sni!"},
		{"reference equal to the endpoint", "front.example.com", "example.com", []string{"front.example.com"},
			"tcp tls! tls-name tls-split=split:sni! tls-split=tlsfrag:1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := filtered(t, tt.sni, tt.other, tt.blocked...)
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			c := checkRoute(ctx, "http", server, nil, nil)
			if got := stageList(c.Stages); got != tt.want {
				t.Fatalf("stages %q, want %q: %+v", got, tt.want, c.Stages)
			}
			for _, s := range c.Stages {
				if s.Addr != "pinned" {
					t.Errorf("%s: addr %q", s.Stage, s.Addr)
				}
				failedTLS := !s.OK && s.Stage != "tcp"
				if failedTLS != (s.TLSBytes != nil) {
					t.Errorf("%s: tls bytes %v", s.Stage, s.TLSBytes)
				}
				if failedTLS && *s.TLSBytes != 0 {
					t.Errorf("%s: %d bytes from a closed connection", s.Stage, *s.TLSBytes)
				}
			}
			out, err := json.Marshal(c)
			if err != nil {
				t.Fatal(err)
			}
			for _, secret := range []string{"127.0.0.1", "example.com", "example.org"} {
				if bytes.Contains(out, []byte(secret)) {
					t.Errorf("the check names %s: %s", secret, out)
				}
			}
			if strings.Contains(tt.want, "!") && !bytes.Contains(out, []byte(`"tls_bytes":0`)) {
				t.Errorf("silence is not written out: %s", out)
			}
		})
	}
}

func TestCheckRouteRetriesOnlyWebRoutes(t *testing.T) {
	server := filtered(t, "front.example.com", "ref.example.org", "*")
	server.retryNames = false // a relay over TLS
	if got := stageList(checkRoute(context.Background(), "turn", server, nil, nil).Stages); got != "tcp tls!" {
		t.Fatalf("stages %q", got)
	}
}

// The other handshakes run beside the data stage and end with the route's ctx.
func TestCheckRouteRetriesBesideTheDataStage(t *testing.T) {
	var held atomic.Int32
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
			held.Add(1)
			t.Cleanup(func() { c.Close() }) // says nothing
		}
	}()
	server := routeServer{addr: l.Addr().String(), tls: true, name: "front.example.com", host: "example.com", retryNames: true, other: "ref.example.org"}
	var dataAt atomic.Int64
	start := time.Now()
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		dataAt.Store(int64(time.Since(start)))
		<-ctx.Done()
		return nil, ctx.Err()
	}
	// The tls stage fails at its own limit; the rest share what is left.
	ctx, cancel := context.WithTimeout(context.Background(), checkTLSTimeout+time.Second)
	defer cancel()
	c := checkRoute(ctx, "http", server, dial, []dataTarget{{addr: "a.example.org:443"}})
	if took := time.Since(start); took > checkTLSTimeout+3*time.Second {
		t.Fatalf("took %v", took)
	}
	if got, want := stageList(c.Stages), "tcp tls! tls-name! tls-split=split:sni! tls-other! data!"; got != want {
		t.Fatalf("stages %q, want %q", got, want)
	}
	for _, s := range c.Stages[1 : len(c.Stages)-1] {
		if s.TLSBytes == nil || *s.TLSBytes != 0 || s.Error != "timeout" {
			t.Errorf("%s: %+v", s.Stage, s)
		}
	}
	if at := time.Duration(dataAt.Load()); at > checkTLSTimeout+time.Second/2 {
		t.Fatalf("data waited for the other handshakes: started at %v", at)
	}
}

func TestAddrKind(t *testing.T) {
	for _, tt := range []struct{ pinned, ip, want string }{
		{"192.0.2.1", "192.0.2.1", "pinned"},
		{"192.0.2.1", "192.0.2.2", "resolved-v4"},
		{"", "192.0.2.1", "resolved-v4"},
		{"192.0.2.1", "2001:db8::1", "resolved-v6"},
		{"2001:db8::1", "2001:db8:0::1", "pinned"},
		{"192.0.2.1", "", ""},
	} {
		if got := addrKind(tt.pinned, net.ParseIP(tt.ip)); got != tt.want {
			t.Errorf("addrKind(%q, %q) = %q, want %q", tt.pinned, tt.ip, got, tt.want)
		}
	}
}

// A pinned route that moves on to a resolved address says so: a report can
// tell which of the two the error is about.
func TestCheckRouteNamesTheKindOfTheLastAddress(t *testing.T) {
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(closed.Addr().String())
	closed.Close()
	for _, tt := range []struct {
		name     string
		resolved []string
		want     string
	}{
		{"nothing else to try", nil, "pinned"},
		{"another address", []string{"::1"}, "resolved-v6"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			params := links.HTTPParams{Endpoint: "https://route.example.org:" + port + "/x", Key: wssTestKey, DialIP: "127.0.0.1"}
			open := func() (*WSSClient, error) {
				c, err := NewHTTPClient(params, nil)
				if err == nil {
					// No lookup leaves the test.
					c.pin.lookup = func(context.Context, string) ([]string, error) { return tt.resolved, nil }
				}
				return c, err
			}
			client, err := open()
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			server := sessionServer(webServer(params.Endpoint, params.DialIP, ""), client, open)
			server.addr = "" // only the stages through the route
			server.app = nil
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			c := checkRoute(ctx, "http", server, client.DialContext, []dataTarget{{addr: "a.example.org:443"}})
			if stageNames(c.Stages) != "data! fresh!" {
				t.Fatalf("stages %+v", c.Stages)
			}
			for _, s := range c.Stages {
				if s.Addr != tt.want {
					t.Errorf("%s: addr %q (%s), want %q", s.Stage, s.Addr, s.Error, tt.want)
				}
			}
		})
	}
}

// A route that gives an address is pinned to it; a name is looked up.
func TestCheckServerAddressKind(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	for host, want := range map[string]string{"127.0.0.1": "pinned", "localhost": "resolved-"} {
		stages, _ := checkServer(context.Background(), routeServer{addr: net.JoinHostPort(host, port)})
		tcp := stages[len(stages)-1]
		if tcp.Stage != "tcp" || !strings.HasPrefix(tcp.Addr, want) {
			t.Errorf("%s: %+v", host, stages)
		}
	}
	if s := webServer("https://192.0.2.9/x", "", ""); s.pinned != "192.0.2.9" {
		t.Errorf("literal endpoint: pinned %q", s.pinned)
	}
}

func TestWebServer(t *testing.T) {
	s := webServer("https://example.org/passage", "192.0.2.1", "front.example.net")
	if s.addr != "192.0.2.1:443" || s.name != "front.example.net" || s.host != "example.org" || s.pinned != "192.0.2.1" || !s.retryNames {
		t.Fatalf("got %+v", s)
	}
	if got := referenceName([]string{"192.0.2.7:443", "ref.example.org:443"}); got != "ref.example.org" {
		t.Fatalf("reference %q", got)
	}
}
