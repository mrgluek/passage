package tunnel

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// dohTestServer answers A with 192.0.2.7 and AAAA with 2001:db8::7; name
// "gone.example" does not exist.
func dohTestServer(t *testing.T, hits *atomic.Int32) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits != nil {
			hits.Add(1)
		}
		q, _ := io.ReadAll(r.Body)
		if r.Header.Get("Content-Type") != "application/dns-message" || len(q) < 17 {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		end := len(q) - 4 // type and class follow the name
		qtype := uint16(q[end])<<8 | uint16(q[end+1])
		resp := append([]byte{q[0], q[1], 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0}, q[12:]...)
		if strings.Contains(string(q), "gone") {
			resp[3] = 0x83
			w.Write(resp)
			return
		}
		resp[7] = 1
		rdata := net.ParseIP("192.0.2.7").To4()
		if qtype == 28 {
			rdata = net.ParseIP("2001:db8::7")
		}
		resp = append(resp, 0xC0, 12, byte(qtype>>8), byte(qtype), 0, 1, 0, 0, 0, 60, 0, byte(len(rdata)))
		w.Write(append(resp, rdata...))
	}))
	old := dohClient
	dohClient = func([]string) *http.Client { return srv.Client() }
	t.Cleanup(func() { srv.Close(); dohClient = old })
	return srv
}

func TestDoHLookupReturnsBothFamilies(t *testing.T) {
	srv := dohTestServer(t, nil)
	addrs, err := dohLookup(context.Background(), "www.example.net", []dohServer{{URL: srv.URL, Label: "t"}})
	if err != nil || len(addrs) != 2 || addrs[0] != "192.0.2.7" || addrs[1] != "2001:db8::7" {
		t.Fatalf("%v %v", addrs, err)
	}
}

func TestDoHLookupNoSuchName(t *testing.T) {
	srv := dohTestServer(t, nil)
	_, err := dohLookup(context.Background(), "gone.example", []dohServer{{URL: srv.URL, Label: "t"}})
	var dnsErr *net.DNSError
	if !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
		t.Fatalf("%v", err)
	}
}

func TestDoHLookupRefusesUntrustedCertificate(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	if _, err := dohLookup(context.Background(), "example.net", []dohServer{{URL: srv.URL, Label: "t"}}); err == nil {
		t.Fatal("answer over an untrusted certificate")
	}
}

func TestDoHLookupBadStatusAndTimeout(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		if r.URL.Path == "/slow" {
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
			return
		}
		http.Error(w, "no", http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	old := dohClient
	dohClient = func([]string) *http.Client { return srv.Client() }
	defer func() { dohClient = old }()
	if _, err := dohLookup(context.Background(), "example.net", []dohServer{{URL: srv.URL, Label: "t"}}); err == nil {
		t.Fatal("status 503 accepted")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := dohLookup(ctx, "example.net", []dohServer{{URL: srv.URL + "/slow", Label: "t"}}); err == nil || time.Since(start) > 2*time.Second {
		t.Fatalf("err %v after %v", err, time.Since(start))
	}
}

func TestSiteDNSEncryptedTransports(t *testing.T) {
	ok := func(context.Context, string) ([]string, error) { return []string{"192.0.2.9"}, nil }
	hang := func(ctx context.Context, _ string) ([]string, error) { <-ctx.Done(); return nil, ctx.Err() }
	cases := []struct {
		name     string
		dot, doh lookupFunc
		want     bool
	}{
		{"dot fails, doh answers", dotDown, ok, true},
		{"doh fails, dot answers", ok, dotDown, true},
		{"dot hangs, doh answers at once", hang, ok, true},
		{"both fail", dotDown, dotDown, false},
	}
	for _, c := range cases {
		d := fakeSiteDNS(c.dot, nil)
		d.doh = c.doh
		start := time.Now()
		addrs, err := d.encrypted(context.Background(), "example.net")
		if (err == nil) != c.want || c.want && addrs[0] != "192.0.2.9" || time.Since(start) > time.Second {
			t.Errorf("%s: %v %v after %v", c.name, addrs, err, time.Since(start))
		}
	}
}

func TestSiteDNSEncryptedTimeout(t *testing.T) {
	hang := func(ctx context.Context, _ string) ([]string, error) { <-ctx.Done(); return nil, ctx.Err() }
	d := fakeSiteDNS(hang, nil)
	d.doh = hang
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := d.encrypted(ctx, "example.net"); err == nil {
		t.Fatal("no error")
	}
}

func TestSiteDNSFallbackIsReportedOnlyWhenTaken(t *testing.T) {
	sys := func(context.Context, string) ([]string, error) { return []string{"198.51.100.1"}, nil }
	d := fakeSiteDNS(dotDown, sys)
	var n atomic.Int32
	d.onFallback = func(string, []dnsAttempt, fallbackResult) { n.Add(1) }
	if _, err := d.lookup(context.Background(), "example.net", false); err == nil || n.Load() != 0 {
		t.Fatalf("tunnel site fell back: %v, %d", err, n.Load())
	}
	if _, err := d.lookup(context.Background(), "example.net", true); err != nil || n.Load() != 1 {
		t.Fatalf("%v, %d", err, n.Load())
	}
}

func TestSiteDNSResetDropsCache(t *testing.T) {
	var n atomic.Int32
	d := fakeSiteDNS(func(context.Context, string) ([]string, error) {
		n.Add(1)
		return []string{"192.0.2.1"}, nil
	}, nil)
	d.lookup(context.Background(), "example.net", false)
	d.lookup(context.Background(), "example.net", false)
	d.reset()
	d.lookup(context.Background(), "example.net", false)
	if n.Load() != 2 {
		t.Fatalf("%d lookups", n.Load())
	}
}

func TestDoHPostRefusedFallsBackToGet(t *testing.T) {
	const secret = "/dns/s3cr3t-token"
	tests := []struct {
		name       string
		postStatus int
		wantOK     bool
		wantGets   int32
	}{
		{"413", 413, true, 1},
		{"405", 405, true, 1},
		{"415", 415, true, 1},
		{"400", 400, true, 1},
		{"501", 501, true, 1},
		{"404", 404, false, 0},
		{"429", 429, false, 0},
		{"500", 500, false, 0},
		{"200", 200, true, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var posts, gets atomic.Int32
			inner := dohTestServer(t, nil)
			var logs strings.Builder
			log.SetOutput(&logs)
			defer log.SetOutput(os.Stderr)
			front := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					gets.Add(1)
					dns, _ := base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
					r2 := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(string(dns)))
					r2.Header.Set("Content-Type", "application/dns-message")
					inner.Config.Handler.ServeHTTP(w, r2)
					return
				}
				posts.Add(1)
				if tc.postStatus != 200 {
					http.Error(w, "no", tc.postStatus)
					return
				}
				inner.Config.Handler.ServeHTTP(w, r)
			}))
			defer front.Close()
			client := front.Client()
			dohClient = func([]string) *http.Client { return client }
			endpoint := front.URL + secret
			defer func() {
				dohGET.Lock()
				clear(dohGET.until)
				dohGET.Unlock()
			}()

			addrs, stage, err := dohExchange(context.Background(), client, endpoint, "www.example.net", 1)
			if tc.wantOK != (err == nil && len(addrs) == 1) {
				t.Fatalf("addrs %v stage %s err %v", addrs, stage, err)
			}
			if posts.Load() != 1 || gets.Load() != tc.wantGets {
				t.Fatalf("posts %d gets %d", posts.Load(), gets.Load())
			}
			if err != nil && strings.Contains(err.Error(), "s3cr3t") {
				t.Fatalf("secret in error: %v", err)
			}
			if tc.wantGets == 1 {
				if _, _, err := dohExchange(context.Background(), client, endpoint, "www.example.net", 28); err != nil {
					t.Fatal(err)
				}
				if posts.Load() != 1 || gets.Load() != 2 {
					t.Fatalf("second call: posts %d gets %d", posts.Load(), gets.Load())
				}
			}
			// A failed lookup must not leak the path in its error or the log.
			front.Close()
			_, lerr := dohLookup(context.Background(), "www.example.net", []dohServer{{URL: endpoint, Label: "own1"}})
			if lerr == nil || strings.Contains(lerr.Error(), "s3cr3t") || strings.Contains(logs.String(), "s3cr3t") {
				t.Fatalf("lookup err %v, log %q", lerr, logs.String())
			}
			_, _, derr := dohExchange(context.Background(), client, endpoint, "www.example.net", 1)
			if derr == nil || strings.Contains(derr.Error(), "s3cr3t") {
				t.Fatalf("exchange err %v", derr)
			}
		})
	}
}

func TestDoHGetMemoryExpires(t *testing.T) {
	const ep = "https://example.org/dns/x"
	dohRememberGET(ep)
	if !dohGETFirst(ep) {
		t.Fatal("not remembered")
	}
	dohGET.Lock()
	dohGET.until[ep] = time.Now().Add(-time.Second)
	dohGET.Unlock()
	if dohGETFirst(ep) {
		t.Fatal("memory did not expire")
	}
}
