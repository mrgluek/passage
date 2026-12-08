package tunnel

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	links "github.com/mrgluek/passage-link/link"
)

func TestSiteServersOrderDedupeAndEmptyField(t *testing.T) {
	pub := dotServersOf(dotServers(Config{}.Effective()), false)
	cases := []struct {
		name           string
		cfg            Config
		ownDoT, pubDoT []string
		ownDoH, pubDoH []string
	}{
		{"no own servers: exactly the built-in ones", Config{}, nil, dotAddrs(pub), nil, []string{"https://8.8.8.8/dns-query", "https://9.9.9.9/dns-query"}},
		{"own first, built-in after", Config{
			DoT: []string{"203.0.113.5:853"},
			DoH: []links.DoHServer{{URL: "https://doh.example.org/dns-query"}},
		}, []string{"203.0.113.5:853"}, dotAddrs(pub), []string{"https://doh.example.org/dns-query"}, []string{"https://8.8.8.8/dns-query", "https://9.9.9.9/dns-query"}},
		{"own server equal to a built-in one is not asked twice", Config{
			DoT: []string{"77.88.8.8:853"},
			DoH: []links.DoHServer{{URL: "https://9.9.9.9/dns-query"}, {URL: "https://doh.example.org/x"}},
		}, []string{"77.88.8.8:853"}, []string{"77.88.8.1:853"}, []string{"https://9.9.9.9/dns-query", "https://doh.example.org/x"}, []string{"https://8.8.8.8/dns-query"}},
	}
	for _, c := range cases {
		s := serversFor(c.cfg)
		if got := dotAddrs(s.ownDoT); !reflect.DeepEqual(got, c.ownDoT) {
			t.Errorf("%s: own DoT %v, want %v", c.name, got, c.ownDoT)
		}
		if got := dotAddrs(s.pubDoT); !reflect.DeepEqual(got, c.pubDoT) {
			t.Errorf("%s: public DoT %v, want %v", c.name, got, c.pubDoT)
		}
		if got, want := dohURLs(s.ownDoH), c.ownDoH; !reflect.DeepEqual(got, want) {
			t.Errorf("%s: own DoH %v, want %v", c.name, got, want)
		}
		if got, want := dohURLs(s.pubDoH), c.pubDoH; !reflect.DeepEqual(got, want) {
			t.Errorf("%s: public DoH %v, want %v", c.name, got, want)
		}
		for _, o := range s.ownDoH {
			if !strings.HasPrefix(o.Label, "own") {
				t.Errorf("%s: own server shows as %q in logs", c.name, o.Label)
			}
		}
	}
}

func dotAddrs(l []dotServer) (out []string) {
	for _, s := range l {
		out = append(out, s.Addr)
	}
	return
}

func dohURLs(l []dohServer) (out []string) {
	for _, s := range l {
		out = append(out, s.URL)
	}
	return
}

func TestSiteDNSOwnServersFirstThenPublic(t *testing.T) {
	old := siteOwnShare
	siteOwnShare = 80 * time.Millisecond
	defer func() { siteOwnShare = old }()
	ok := func(context.Context, string) ([]string, error) { return []string{"192.0.2.9"}, nil }
	hang := func(ctx context.Context, _ string) ([]string, error) { <-ctx.Done(); return nil, ctx.Err() }
	gone := func(context.Context, string) ([]string, error) {
		return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
	}
	cases := []struct {
		name            string
		own, public     lookupFunc
		wantPublicCalls int32
		wantErr         bool
	}{
		{"own answers: public never asked", ok, ok, 0, false},
		{"own unreachable: public answers", dotDown, ok, 1, false},
		{"own silent: public answers after the own share", hang, ok, 1, false},
		{"own says no such name: final", gone, ok, 0, true},
		{"both down", dotDown, dotDown, 1, true},
	}
	for _, c := range cases {
		var pub atomic.Int32
		d := fakeSiteDNS(func(ctx context.Context, h string) ([]string, error) { pub.Add(1); return c.public(ctx, h) }, nil)
		d.ownDot, d.ownDoH = c.own, nil
		addrs, err := d.encrypted(context.Background(), "example.net")
		if (err != nil) != c.wantErr || pub.Load() != c.wantPublicCalls || err == nil && addrs[0] != "192.0.2.9" {
			t.Errorf("%s: %v %v, public calls %d", c.name, addrs, err, pub.Load())
		}
	}
}

func TestDoHPinnedAddressAndGETFallback(t *testing.T) {
	var mu sync.Mutex
	var methods []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		methods = append(methods, r.Method)
		mu.Unlock()
		if r.Method == http.MethodPost {
			http.Error(w, "post not allowed", http.StatusMethodNotAllowed)
			return
		}
		raw, err := base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
		if err != nil || r.URL.Query().Get("token") != "s3cret" {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		qtype := uint16(raw[len(raw)-4])<<8 | uint16(raw[len(raw)-3])
		resp := append([]byte{raw[0], raw[1], 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0}, raw[12:]...)
		if qtype == 1 {
			resp[7] = 1
			resp = append(resp, 0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7)
		}
		w.Write(resp)
	}))
	defer srv.Close()
	var gotIPs []string
	old := dohClient
	dohClient = func(ips []string) *http.Client { gotIPs = ips; return srv.Client() }
	defer func() { dohClient = old }()
	s := dohServer{URL: srv.URL + "/dns-query?token=s3cret", IPs: []string{"203.0.113.9"}, Label: "own1"}
	addrs, err := dohLookup(context.Background(), "www.example.net", []dohServer{s})
	if err != nil || len(addrs) != 1 || addrs[0] != "192.0.2.7" || len(gotIPs) != 1 || gotIPs[0] != "203.0.113.9" {
		t.Fatalf("%v %v %v", addrs, err, gotIPs)
	}
	mu.Lock()
	defer mu.Unlock()
	if methods[0] != http.MethodPost || !contains(methods, http.MethodGet) {
		t.Fatalf("methods %v", methods)
	}
}

func contains(l []string, s string) bool {
	for _, v := range l {
		if v == s {
			return true
		}
	}
	return false
}

// dotTestServer is a DoT server on loopback with a certificate the client
// trusts; answer builds the response to a query (nil closes the connection).
func dotTestServer(t *testing.T, answer func(q []byte) []byte) string {
	t.Helper()
	cert := httptest.NewUnstartedServer(nil)
	cert.StartTLS()
	c := cert.Certificate()
	tlsCert := cert.TLS.Certificates[0]
	cert.Close()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{tlsCert}})
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(c)
	old := dotRoots
	dotRoots = pool
	t.Cleanup(func() { ln.Close(); dotRoots = old })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				for {
					var n [2]byte
					if _, err := io.ReadFull(conn, n[:]); err != nil {
						return
					}
					q := make([]byte, int(n[0])<<8|int(n[1]))
					if _, err := io.ReadFull(conn, q); err != nil {
						return
					}
					r := answer(q)
					if r == nil {
						return
					}
					conn.Write(append([]byte{byte(len(r) >> 8), byte(len(r))}, r...))
				}
			}()
		}
	}()
	return ln.Addr().String()
}

func reply(q []byte, rcode byte, a []byte) []byte {
	r := append([]byte{q[0], q[1], 0x81, 0x80 | rcode, 0, 1, 0, 0, 0, 0, 0, 0}, q[12:]...)
	if a != nil && q[len(q)-3] == 1 {
		r[7] = 1
		r = append(r, 0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
		r = append(r, a...)
	}
	return r
}

func TestDoTAttemptStageAndRcode(t *testing.T) {
	// A closed port: the dial fails.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := ln.Addr().String()
	ln.Close()
	// A plain TCP server that is not TLS: the handshake fails.
	plain, _ := net.Listen("tcp", "127.0.0.1:0")
	defer plain.Close()
	go func() {
		for {
			c, err := plain.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("not tls at all, sorry"))
			c.Close()
		}
	}()
	hangup := dotTestServer(t, func([]byte) []byte { return nil })
	nx := dotTestServer(t, func(q []byte) []byte { return reply(q, 3, nil) })
	sf := dotTestServer(t, func(q []byte) []byte { return reply(q, 2, nil) })
	empty := dotTestServer(t, func(q []byte) []byte { return reply(q, 0, nil) })
	good := dotTestServer(t, func(q []byte) []byte { return reply(q, 0, []byte{192, 0, 2, 5}) })
	cases := []struct {
		addr          string
		stage, result string
	}{
		{closed, "dial", "refused"},
		{plain.Addr().String(), "handshake", ""}, // a failure, whichever way Go words it
		{hangup, "query", "closed"},
		{nx, "answer", "NXDOMAIN"},
		{sf, "answer", "SERVFAIL"},
		{empty, "answer", "no records"},
		{good, "answer", "ok"},
	}
	for _, c := range cases {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		addrs, at := dotQuery(ctx, dotServer{c.addr, "x"}, "www.example.net")
		cancel()
		if at.Stage != c.stage || c.result != "" && at.Result != c.result || at.Result == "" || (c.result == "ok") != (len(addrs) > 0) {
			t.Errorf("%s: %+v %v, want %s %s", c.addr, at, addrs, c.stage, c.result)
		}
	}
	// NXDOMAIN ends the search as an authenticated answer, other failures do not.
	_, err := dotSiteLookup(context.Background(), "www.example.net", []dotServer{{nx, "a"}, {good, "b"}})
	if !isNotFound(err) || len(attemptsOf(err)) != 1 {
		t.Fatalf("%v", err)
	}
	addrs, err := dotSiteLookup(context.Background(), "www.example.net", []dotServer{{sf, "a"}, {good, "b"}})
	if err != nil || addrs[0] != "192.0.2.5" {
		t.Fatalf("%v %v", addrs, err)
	}
}

func TestClassifyDNSErr(t *testing.T) {
	cases := map[string]error{
		"NXDOMAIN":        &net.DNSError{IsNotFound: true},
		"SERVFAIL":        &rcodeError{2},
		"REFUSED":         &rcodeError{5},
		"rcode 9":         &rcodeError{9},
		"timeout":         context.DeadlineExceeded,
		"closed":          io.EOF,
		"bad certificate": x509.UnknownAuthorityError{},
		"error":           errors.New("something else 203.0.113.1"),
	}
	for want, err := range cases {
		if got := classifyDNSErr(err); got != want {
			t.Errorf("%v: %q, want %q", err, got, want)
		}
	}
	if got := classifyDNSErr2(&net.DNSError{Err: "server misbehaving"}); got != "SERVFAIL" {
		t.Errorf("system SERVFAIL: %q", got)
	}
}

func TestFallbackLineAndRateLimit(t *testing.T) {
	tried := []dnsAttempt{{"dot", "77.88.8.8:853", "handshake", "timeout", 1500}, {"doh", "own1", "answer", "SERVFAIL", 90}}
	got := fallbackLine(tried, fallbackResult{n: 2, ms: 31})
	want := "name fell back to the system resolver after dot 77.88.8.8:853 handshake timeout 1500ms; doh own1 answer SERVFAIL 90ms; system answered 2 addresses 31ms"
	if got != want {
		t.Fatalf("%q", got)
	}
	got = fallbackLine(tried[:1], fallbackResult{err: &net.DNSError{IsNotFound: true}, ms: 12})
	if !strings.HasSuffix(got, "system failed NXDOMAIN 12ms") {
		t.Fatalf("%q", got)
	}
	tt := newBrowserTunnel(t, testSites, nil, nil)
	now := time.Now()
	tt.now = func() time.Time { return now }
	count := func() int {
		n := 0
		for _, e := range tt.log.last(100) {
			if strings.Contains(e.Msg, "fell back") {
				n++
			}
		}
		return n
	}
	tt.noteSiteFallback("example.net", tried, fallbackResult{})
	tt.noteSiteFallback("example.net", tried, fallbackResult{})
	now = now.Add(time.Minute)
	tt.noteSiteFallback("example.net", tried, fallbackResult{}) // same name within 10 min
	tt.noteSiteFallback("other.example.net", tried, fallbackResult{})
	if count() != 2 {
		t.Fatalf("%d lines: %+v", count(), tt.log.last(10))
	}
	now = now.Add(11 * time.Minute)
	tt.noteSiteFallback("example.net", tried, fallbackResult{})
	if count() != 3 {
		t.Fatalf("%d lines", count())
	}
}

func TestConfigWithoutDNSFieldsIsUnchanged(t *testing.T) {
	var c Config
	if err := json.Unmarshal([]byte(`{"zone":"z.example.org","key":"k","resolvers":["192.0.2.1:53"]}`), &c); err != nil || c.DoT != nil || c.DoH != nil {
		t.Fatalf("%+v %v", c, err)
	}
	out, _ := json.Marshal(c)
	if strings.Contains(string(out), "dot") || strings.Contains(string(out), "doh") {
		t.Fatalf("empty fields are written: %s", out)
	}
	bad := Config{DoT: []string{"not an address"}, DoH: []links.DoHServer{{URL: "http://plain.example.org/dns-query"}}}
	n, err := bad.Normalize()
	if err != nil || n.DoT != nil || n.DoH != nil {
		t.Fatalf("invalid servers kept: %+v %v", n, err)
	}
}

func TestImportTakesOwnDNSServersOnlyFromTheTrustedAuthor(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	old := AuthorKey
	AuthorKey = base64.RawURLEncoding.EncodeToString(pub)
	defer func() { AuthorKey = old }()
	route := links.Route{ID: "first", Type: "soar", Wire: "soar-v1", Priority: 100, Params: map[string]any{"zone": "tunnel.example.org", "key": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))}}
	b := links.Bundle{V: 2, Kind: "routes", Mode: "merge", Routes: []links.Route{route},
		DoT: []string{"203.0.113.5:853"}, DoH: []links.DoHServer{{URL: "https://doh.example.org/dns-query", IPs: []string{"203.0.113.6"}}}}
	uri := func(k ed25519.PrivateKey) string {
		raw, err := links.Encode(b, k)
		if err != nil {
			t.Fatal(err)
		}
		u, _ := links.URI(raw, "")
		return u
	}
	r, err := ImportLink(Config{}, uri(key), false)
	if err != nil || r.Signature != "trusted_author" || !reflect.DeepEqual(r.Config.DoT, b.DoT) || !reflect.DeepEqual(r.Config.DoH, b.DoH) {
		t.Fatalf("%+v %v", r.Config, err)
	}
	r, err = ImportLink(Config{}, uri(other), false)
	if err != nil || r.Config.DoT != nil || r.Config.DoH != nil {
		t.Fatalf("untrusted signer set DNS servers: %+v %v", r.Config, err)
	}
	// A bundle without the fields leaves the stored servers alone.
	b.DoT, b.DoH = nil, nil
	r, err = ImportLink(Config{DoT: []string{"203.0.113.5:853"}}, uri(key), false)
	if err != nil || len(r.Config.DoT) != 1 {
		t.Fatalf("%+v %v", r.Config, err)
	}
}

// An app without these fields still reads the signed bundle: the CBOR
// decoder it uses skips unknown keys, and the signature covers the bytes.
func TestOldAppReadsABundleWithDNSServers(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	b := links.Bundle{V: 2, Kind: "routes", Mode: "merge", Name: "n",
		Routes: []links.Route{{ID: "first", Type: "soar", Wire: "soar-v1", Priority: 100, Params: map[string]any{"zone": "tunnel.example.org", "key": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))}}},
		DoT:    []string{"203.0.113.5:853"}, DoH: []links.DoHServer{{URL: "https://doh.example.org/dns-query"}}}
	raw, err := links.Encode(b, key)
	if err != nil {
		t.Fatal(err)
	}
	var tag cbor.RawTag
	var parts []cbor.RawMessage
	var body []byte
	if cbor.Unmarshal(raw, &tag) != nil || cbor.Unmarshal(tag.Content, &parts) != nil || cbor.Unmarshal(parts[2], &body) != nil {
		t.Fatal("envelope")
	}
	type oldBundle struct { // the fields before DoT and DoH
		Updates []string      `cbor:"updates,omitempty"`
		V       uint64        `cbor:"v"`
		Kind    string        `cbor:"kind"`
		Mode    string        `cbor:"mode"`
		Name    string        `cbor:"name,omitempty"`
		Routes  []links.Route `cbor:"routes"`
	}
	opts := cbor.DecOptions{DupMapKey: cbor.DupMapKeyEnforcedAPF, IndefLength: cbor.IndefLengthForbidden, MaxNestedLevels: 16, MaxArrayElements: 128, MaxMapPairs: 128}
	dm, _ := opts.DecMode()
	var o oldBundle
	if err := dm.Unmarshal(body, &o); err != nil || o.Name != "n" || len(o.Routes) != 1 || o.Kind != "routes" {
		t.Fatalf("%+v %v", o, err)
	}
}

// A listed name that falls back to the system resolver logs one line, on the
// resolver the tunnel builds itself and on the one rebuilt after a network
// change; repeats inside the rate limits add nothing.
func TestSiteResolverLogsFallbackOnce(t *testing.T) {
	tt := newBrowserTunnel(t, testSites, nil, nil)
	now := time.Now()
	tt.now = func() time.Time { return now }
	tt.siteDNS, tt.siteDNSBuilt = nil, false
	count := func() int {
		n := 0
		for _, e := range tt.log.last(100) {
			if strings.Contains(e.Msg, "fell back") {
				n++
			}
		}
		return n
	}
	// The built resolver keeps its onFallback; only the lookups are faked.
	fake := func(d *siteDNS) *siteDNS {
		d.dot, d.doh, d.ownDot, d.ownDoH = dotDown, nil, nil, nil
		d.system = func(context.Context, string) ([]string, error) { return []string{"198.51.100.1"}, nil }
		return d
	}
	lookup := func(host string) {
		t.Helper()
		if _, err := tt.siteResolver().lookup(context.Background(), host, true); err != nil {
			t.Fatal(err)
		}
	}
	fake(tt.siteResolver())
	lookup("example.net")
	if count() != 1 {
		t.Fatalf("built resolver: %d lines: %+v", count(), tt.log.last(10))
	}
	// Same name, and another name inside siteFallbackGap: no new line.
	tt.siteResolver().reset()
	lookup("example.net")
	lookup("other.example.net")
	if count() != 1 {
		t.Fatalf("repeat: %d lines", count())
	}
	// Same name after the gap but inside lookupLogEvery: still none.
	now = now.Add(time.Minute)
	tt.siteResolver().reset()
	lookup("example.net")
	if count() != 1 {
		t.Fatalf("same name in window: %d lines", count())
	}
	// Rebuilt after a network change: wired again, a new name logs.
	tt.NetworkChanged()
	fake(tt.siteResolver())
	lookup("other.example.net")
	if count() != 2 {
		t.Fatalf("rebuilt resolver: %d lines: %+v", count(), tt.log.last(10))
	}
}

func TestSiteDNSOwnFailureKeptWhenPublicTierIsEmpty(t *testing.T) {
	failed := func(context.Context, string) ([]string, error) {
		return nil, traceOf([]dnsAttempt{{Proto: "dot", Server: "own1", Stage: "dial", Result: "refused"}})
	}
	d := &siteDNS{ownDot: failed, system: failed, now: time.Now}
	addrs, err := d.encrypted(context.Background(), "example.net")
	if len(addrs) != 0 || err == nil || len(attemptsOf(err)) != 1 {
		t.Fatalf("%v %v", addrs, err)
	}
}
