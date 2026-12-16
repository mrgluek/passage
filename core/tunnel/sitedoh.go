package tunnel

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	links "github.com/mrgluek/passage-link/link"
)

// dohServer is a DNS-over-HTTPS endpoint (RFC 8484): the URL with its path,
// and optional addresses to dial so that no name lookup is needed. A secret
// belongs in the URL's path or query.
type dohServer struct {
	URL   string
	IPs   []string
	Label string // what logs call it; the URL of a private server stays out
}

// builtinDoH are public servers outside Yandex's address block, reached by
// IP with the certificate checked, so a block of 77.88.8.x or port 853 does
// not stop them.
var builtinDoH = []dohServer{
	{URL: "https://8.8.8.8/dns-query", Label: "8.8.8.8"},
	{URL: "https://9.9.9.9/dns-query", Label: "9.9.9.9"},
}

// dohClient makes the HTTPS client for a server; tests replace it.
var dohClient = func(ips []string) *http.Client {
	d := &net.Dialer{Timeout: 2 * time.Second}
	tr := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{NextProtos: []string{"http/1.1"}}}
	if len(ips) > 0 {
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, _ := net.SplitHostPort(addr)
			var err error
			for _, ip := range ips {
				var c net.Conn
				if c, err = d.DialContext(ctx, network, net.JoinHostPort(ip, port)); err == nil {
					return c, nil
				}
			}
			return nil, err
		}
	} else {
		tr.DialContext = d.DialContext
	}
	return &http.Client{Transport: tr}
}

func ownDoH(list []links.DoHServer) []dohServer {
	var out []dohServer
	for i, s := range list {
		out = append(out, dohServer{URL: s.URL, IPs: s.IPs, Label: fmt.Sprintf("own%d", i+1)})
	}
	return out
}

// dohLookup asks every server for A and AAAA at once and returns the first
// answer that has addresses.
func dohLookup(ctx context.Context, host string, servers []dohServer) ([]string, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type res struct {
		addrs []string
		at    dnsAttempt
	}
	ch := make(chan res, len(servers))
	for _, s := range servers {
		go func() {
			a, at := dohQuery(ctx, s, host)
			ch <- res{a, at}
		}()
	}
	var attempts []dnsAttempt
	for range servers {
		r := <-ch
		if len(r.addrs) > 0 {
			return r.addrs, nil
		}
		attempts = append(attempts, r.at)
	}
	return nil, traceOf(attempts)
}

// dohQuery runs the A and AAAA queries of one server; at describes the
// attempt that explains a failure.
func dohQuery(ctx context.Context, s dohServer, host string) ([]string, dnsAttempt) {
	start := time.Now()
	client := dohClient(s.IPs)
	defer client.CloseIdleConnections()
	type part struct {
		addrs []string
		stage string
		err   error
	}
	var parts [2]part
	var wg sync.WaitGroup
	for i, qtype := range []uint16{1, 28} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a, stage, err := dohExchange(ctx, client, s.URL, host, qtype)
			parts[i] = part{a, stage, err}
		}()
	}
	wg.Wait()
	var out []string
	var first part
	for i, p := range parts {
		out = append(out, p.addrs...)
		if p.err != nil && (i == 0 || first.err == nil) {
			first = p
		}
	}
	at := dnsAttempt{Proto: "doh", Server: s.Label, Stage: "answer", Result: "no records", MS: time.Since(start).Milliseconds()}
	if first.err != nil {
		at.Stage, at.Result = first.stage, classifyDNSErr(first.err)
	}
	if len(out) > 0 {
		at.Result = "ok"
	}
	return out, at
}

// dohExchange sends one query by POST, and by GET when the server does not
// take POST. The stage names where it stopped: dial, handshake, query, answer.
func dohExchange(ctx context.Context, client *http.Client, endpoint, host string, qtype uint16) ([]string, string, error) {
	q, err := dnsQuery(host, qtype)
	if err != nil {
		return nil, "query", err
	}
	var stage atomic.Value
	stage.Store("dial")
	trace := &httptrace.ClientTrace{
		ConnectDone: func(_, _ string, err error) {
			if err == nil {
				stage.Store("handshake")
			}
		},
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			if err == nil {
				stage.Store("query")
			}
		},
	}
	ctx = httptrace.WithClientTrace(ctx, trace)
	var body []byte
	var status int
	if dohGETFirst(endpoint) {
		body, status, err = dohRequest(ctx, client, http.MethodGet, endpoint, q)
	} else {
		body, status, err = dohRequest(ctx, client, http.MethodPost, endpoint, q)
		if err == nil && dohTryGET(status) {
			body, status, err = dohRequest(ctx, client, http.MethodGet, endpoint, q)
			if err == nil && status == http.StatusOK {
				dohRememberGET(endpoint)
			}
		}
	}
	if err != nil {
		return nil, stage.Load().(string), err
	}
	if status != http.StatusOK {
		return nil, "query", fmt.Errorf("DoH status %d", status)
	}
	a, err := dnsAnswers(body, q[:2], qtype)
	return a, "answer", err
}

// dohTryGET reports whether a POST answer means the server may still take GET:
// any client error but not-found and rate limit, which GET would repeat, and
// not-implemented.
func dohTryGET(status int) bool {
	return status != http.StatusNotFound && status != http.StatusTooManyRequests &&
		(status >= 400 && status < 500 || status == http.StatusNotImplemented)
}

const (
	dohGETMemory    = 24 * time.Hour
	dohGETMemoryMax = 8
)

// dohGET remembers, in memory only, the endpoints where GET worked after POST
// was refused. The key is the URL, which holds a secret: it is never logged.
var dohGET struct {
	sync.Mutex
	until map[string]time.Time
}

func dohGETFirst(endpoint string) bool {
	dohGET.Lock()
	defer dohGET.Unlock()
	t, ok := dohGET.until[endpoint]
	if ok && !time.Now().Before(t) {
		delete(dohGET.until, endpoint)
		return false
	}
	return ok
}

func dohRememberGET(endpoint string) {
	dohGET.Lock()
	defer dohGET.Unlock()
	if _, ok := dohGET.until[endpoint]; !ok && len(dohGET.until) >= dohGETMemoryMax {
		clear(dohGET.until)
	}
	if dohGET.until == nil {
		dohGET.until = map[string]time.Time{}
	}
	dohGET.until[endpoint] = time.Now().Add(dohGETMemory)
}

// noURL drops the request URL from a transport error: it holds the secret path.
func noURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

func dohRequest(ctx context.Context, client *http.Client, method, endpoint string, q []byte) ([]byte, int, error) {
	var req *http.Request
	var err error
	if method == http.MethodGet {
		u, perr := url.Parse(endpoint)
		if perr != nil {
			return nil, 0, noURL(perr)
		}
		v := u.Query()
		v.Set("dns", base64.RawURLEncoding.EncodeToString(q))
		u.RawQuery = v.Encode()
		req, err = http.NewRequestWithContext(ctx, method, u.String(), nil)
	} else {
		req, err = http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(q))
		if err == nil {
			req.Header.Set("Content-Type", "application/dns-message")
		}
	}
	if err != nil {
		return nil, 0, noURL(err)
	}
	req.Header.Set("Accept", "application/dns-message")
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, noURL(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return body, resp.StatusCode, noURL(err)
}

// dnsQuery builds a query with a random id, recursion desired.
func dnsQuery(host string, qtype uint16) ([]byte, error) {
	m := make([]byte, 12, 64)
	if _, err := rand.Read(m[:2]); err != nil {
		return nil, err
	}
	m[2], m[5] = 1, 1 // RD, one question
	for _, l := range strings.Split(strings.TrimSuffix(host, "."), ".") {
		if l == "" || len(l) > 63 {
			return nil, errors.New("bad host name")
		}
		m = append(m, byte(len(l)))
		m = append(m, l...)
	}
	m = append(m, 0, byte(qtype>>8), byte(qtype), 0, 1)
	return m, nil
}

// rcodeError is a DNS answer with a code other than success and "no such name".
type rcodeError struct{ code int }

func (e *rcodeError) Error() string { return "DNS " + rcodeName(e.code) }

func rcodeName(c int) string {
	switch c {
	case 0:
		return "NOERROR"
	case 2:
		return "SERVFAIL"
	case 3:
		return "NXDOMAIN"
	case 5:
		return "REFUSED"
	}
	return fmt.Sprintf("rcode %d", c)
}

// dnsAnswers returns the A or AAAA addresses of a response. A name that does
// not exist gives a not-found DNSError, as the system resolver does.
func dnsAnswers(m, id []byte, qtype uint16) ([]string, error) {
	if len(m) < 12 || !bytes.Equal(m[:2], id) || m[2]&0x80 == 0 {
		return nil, errors.New("bad DNS response")
	}
	switch rcode := int(m[3] & 15); rcode {
	case 0:
	case 3:
		return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
	default:
		return nil, &rcodeError{rcode}
	}
	skipName := func(i int) int {
		for i < len(m) {
			switch l := int(m[i]); {
			case l == 0:
				return i + 1
			case l&0xC0 == 0xC0:
				return i + 2
			default:
				i += l + 1
			}
		}
		return -1
	}
	i := 12
	for range int(binary.BigEndian.Uint16(m[4:])) {
		if i = skipName(i); i < 0 {
			return nil, errors.New("bad DNS response")
		}
		i += 4
	}
	var out []string
	for range int(binary.BigEndian.Uint16(m[6:])) {
		if i = skipName(i); i < 0 || i+10 > len(m) {
			return nil, errors.New("bad DNS response")
		}
		typ, n := binary.BigEndian.Uint16(m[i:]), int(binary.BigEndian.Uint16(m[i+8:]))
		i += 10
		if i+n > len(m) {
			return nil, errors.New("bad DNS response")
		}
		if ip, ok := netip.AddrFromSlice(m[i : i+n]); ok && typ == qtype && (typ == 1) == (n == 4) {
			out = append(out, ip.String())
		}
		i += n
	}
	return out, nil
}
