package tunnel

import (
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

type headerLog struct {
	mu   sync.Mutex
	seen map[string]http.Header
}

func (l *headerLog) wrap(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		l.mu.Lock()
		l.seen[r.URL.Path] = r.Header.Clone()
		l.mu.Unlock()
		next(w, r)
	}
}

func wantHeaders(t *testing.T, got http.Header, want map[string]string) {
	t.Helper()
	for k, v := range want {
		if got.Get(k) != v {
			t.Errorf("%s = %q, want %q", k, got.Get(k), v)
		}
	}
}

func TestDefaultHeadersHTTPAndWebSocket(t *testing.T) {
	f := newFakeConference(t)
	l := &headerLog{seen: map[string]http.Header{}}
	f.srv.Config.Handler = l.wrap(f.handle)
	if _, err := f.provider(nil).Fetch(context.Background()); err != nil {
		t.Fatal(err)
	}
	base := map[string]string{"User-Agent": defaultUA, "Accept": "*/*", "Accept-Language": "en-US,en;q=0.5",
		"Sec-Fetch-Dest": "empty", "Sec-Fetch-Site": "same-origin", "Accept-Encoding": "gzip"}
	wantHeaders(t, l.seen["/config.js"], base)
	wantHeaders(t, l.seen["/config.js"], map[string]string{"Sec-Fetch-Mode": "cors", "Pragma": "", "Origin": ""})
	delete(base, "Accept-Encoding")
	wantHeaders(t, l.seen["/xmpp-websocket"], base)
	wantHeaders(t, l.seen["/xmpp-websocket"], map[string]string{"Sec-Fetch-Mode": "websocket", "Pragma": "no-cache",
		"Cache-Control": "no-cache", "Origin": f.srv.URL})
}

func TestGuestHeadersDefaultAndOverride(t *testing.T) {
	f := newFakeCallService(t)
	f.ttl = 600
	l := &headerLog{seen: map[string]http.Header{}}
	f.srv.Config.Handler = l.wrap(f.handle)
	fetch := func(cfg map[string]string) {
		t.Helper()
		g, err := newGuestProvider(cfg, TURNV2Options{})
		if err != nil {
			t.Fatal(err)
		}
		g.client, g.allowHTTP, g.floor = f.srv.Client(), true, 0
		if _, err := g.Fetch(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	cfg := f.cfg()
	delete(cfg, "ua")
	delete(cfg, "origin")
	fetch(cfg)
	wantHeaders(t, l.seen["/open"], map[string]string{"User-Agent": defaultUA, "Accept-Language": "en-US,en;q=0.5",
		"Sec-Fetch-Mode": "cors", "Sec-Fetch-Site": "same-origin", "Content-Type": "application/json"})

	cfg = f.cfg()
	cfg["headers"] = `{"user-agent":"Lost/1","accept-language":"de","X-Extra":"one","origin":"https://lost.example.org","accept":"text/plain"}`
	cfg["call2"] = strings.Replace(cfg["call2"], `"header":{`, `"header":{"Accept":"application/json",`, 1)
	fetch(cfg)
	wantHeaders(t, l.seen["/open"], map[string]string{"User-Agent": "TestAgent/1", "Origin": "https://app.example.org",
		"Accept-Language": "de", "X-Extra": "one", "Accept": "text/plain", "Sec-Fetch-Site": "same-site"})
	wantHeaders(t, l.seen["/ticket"], map[string]string{"Accept": "application/json", "X-Extra": "one"})

	cfg = f.cfg()
	delete(cfg, "ua")
	cfg["headers"] = `{"User-Agent":"Route/2"}`
	fetch(cfg)
	wantHeaders(t, l.seen["/relay"], map[string]string{"User-Agent": "Route/2"})
}

func TestRouteHeadersRejected(t *testing.T) {
	f := newFakeCallService(t)
	long := strings.Repeat("a", routeMaxHeaderValue+1)
	bad := []map[string]string{
		{"Host": "x"}, {"content-length": "1"}, {"Connection": "close"}, {"Cookie": "a=b"}, {"authorization": "x"},
		{"Proxy-Authorization": "x"}, {"Transfer-Encoding": "chunked"}, {"Upgrade": "h2c"}, {"Accept-Encoding": "br"},
		{"Sec-WebSocket-Key": "x"}, {"sec-websocket-protocol": "x"}, {"X-A": "a\r\nB: c"}, {"X-A": "a\nb"}, {"X-A": "a\rb"},
		{"X-A\r\n": "v"}, {"X A": "v"}, {"": "v"}, {"X-" + strings.Repeat("a", 40): "v"}, {"X-A": long}, {"X-A": "1", "x-a": "2"},
		{"A": "", "B": "", "C": "", "D": "", "E": "", "F": "", "G": "", "H": "", "I": ""},
	}
	raws := []string{"", "nope", `["a"]`, `{"X-A":1}`}
	for _, m := range bad {
		raws = append(raws, mustJSON(t, m))
	}
	for _, raw := range raws {
		cfg := f.cfg()
		cfg["headers"] = raw
		if _, err := newGuestProvider(cfg, TURNV2Options{}); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
}

func TestCompressedReply(t *testing.T) {
	f := newFakeConference(t)
	var compressed bool
	f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/config.js" || !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			f.handle(w, r)
			return
		}
		rec := httptest.NewRecorder()
		f.handle(rec, r)
		compressed = true
		w.Header().Set("Content-Encoding", "gzip")
		z := gzip.NewWriter(w)
		io.Copy(z, rec.Body)
		z.Close()
	})
	if _, err := f.provider(nil).Fetch(context.Background()); err != nil || !compressed {
		t.Fatal(compressed, err)
	}
}
