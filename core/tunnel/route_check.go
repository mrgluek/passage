package tunnel

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	links "github.com/mrgluek/passage-link/link"
)

// Each stage of a route check has its own limit; the stages before the data
// stage together fit in the app's network test.
const (
	checkDNSTimeout = 3 * time.Second
	checkTCPTimeout = 5 * time.Second
	checkTLSTimeout = 5 * time.Second
	checkAppTimeout = 5 * time.Second
	// One handshake with a split hello; the plans run one after another.
	checkSplitTimeout = 3 * time.Second
	checkMaxAddrs     = 4
	checkDataLimit    = 256 << 10
	// A route that can retry on a fresh session keeps time for it.
	checkDataRetryTimeout = 8 * time.Second
)

// RouteCheck is one route tested stage by stage. It never names the route's
// server.
type RouteCheck struct {
	Exit   string       `json:"exit,omitempty"`
	Route  string       `json:"route"`
	Stages []RouteStage `json:"stages"`
}

// RouteStage is one stage: dns, tcp, tls, app, data or fresh. The stages up
// to app connect directly and end at the first failure; data goes through
// the route itself, so it runs either way. fresh repeats a failed data stage
// on a new session, where the route has sessions.
//
// When tls fails on an http or wss route, the same address is asked again in
// other ways: tls-name with the endpoint's own name (when the route sends
// another one), tls-split with the same name and the hello split, tls-other
// with a reference name.
type RouteStage struct {
	Stage string `json:"stage"`
	OK    bool   `json:"ok"`
	MS    int64  `json:"ms"`
	Bytes int64  `json:"bytes,omitempty"` // data only, also when it broke off
	Error string `json:"error,omitempty"`
	// Data only: the last target tried, and how many before it were refused.
	Target  string `json:"target,omitempty"`
	Refused int    `json:"refused,omitempty"`
	// Received is what the route's sessions had read from the network when
	// data failed.
	Received int64 `json:"received,omitempty"`
	// Addr is the kind of address the stage used, never the address itself:
	// pinned (the route's dial_ip), resolved-v4 or resolved-v6. For data and
	// fresh it is that of the route's last connection attempt.
	Addr string `json:"addr,omitempty"`
	// Plan is how tls-split sent the hello.
	Plan string `json:"plan,omitempty"`
	// TLSBytes, on a failed tls stage that had a connection, is what the
	// server sent during the handshake: 0 is silence.
	TLSBytes *int64 `json:"tls_bytes,omitempty"`
}

// routeServer is where a route connects first. A route without one, like
// soar, has no staged check.
type routeServer struct {
	addr string // host:port
	name string // TLS name when addr has none of its own
	tls  bool
	app  func(context.Context) error // nil: nothing to check above TLS
	// fresh, when set, opens a new session.
	fresh    func() (freshSession, error)
	received func() int64
	// pinned is the address the route's sessions are pinned to, for lastAddr.
	pinned string
	// lastAddr is the kind of address of the route's last connection attempt.
	lastAddr func() string
	// retryNames: ask again with other names and a split hello when tls fails.
	retryNames bool
	host       string // the endpoint's own name
	other      string // a reference name, for tls-other
}

// freshSession is a route's new session for one retry.
type freshSession struct {
	dial     dialFunc
	lastAddr func() string // may be nil
	close    func()
}

func wssServer(p links.WSSParams, exit links.ExitKey, client *WSSClient) routeServer {
	s := webServer(p.Endpoint, p.DialIP, p.SNI)
	return sessionServer(s, client, func() (*WSSClient, error) { return NewWSSClient(p, exit) })
}

func turnServer(p links.TURNParams, exit links.ExitKey, client *WSSClient) routeServer {
	s := routeServer{}
	if u, err := links.TURNURL(p.Relay); err == nil && (u.Scheme == "turns" || u.Query().Get("transport") == "tcp") {
		port := u.Port()
		if port == "" {
			port = "3478"
			if u.Scheme == "turns" {
				port = "443"
			}
		}
		s.addr = net.JoinHostPort(cmp.Or(p.DialIP, u.Hostname()), port)
		s.name = cmp.Or(p.SNI, u.Hostname())
		s.tls = u.Scheme == "turns"
	}
	return sessionServer(s, client, func() (*WSSClient, error) { return NewTURNClient(p, exit) })
}

func httpServer(p links.HTTPParams, exit links.ExitKey, client *WSSClient) routeServer {
	s := webServer(p.Endpoint, p.DialIP, p.SNI)
	return sessionServer(s, client, func() (*WSSClient, error) { return NewHTTPClient(p, exit) })
}

// webServer is where an http or wss route connects and which name it sends.
func webServer(endpoint, dialIP, sni string) routeServer {
	s := urlServer(endpoint)
	if host, port, err := net.SplitHostPort(s.addr); err == nil {
		s.addr = net.JoinHostPort(cmp.Or(dialIP, host), port)
		s.name = cmp.Or(sni, host)
		s.host, s.pinned, s.retryNames = host, dialIP, true
		if dialIP == "" && net.ParseIP(host) != nil {
			s.pinned = host
		}
	}
	return s
}

func sessionServer(s routeServer, client *WSSClient, open func() (*WSSClient, error)) routeServer {
	s.app = func(ctx context.Context) error { return probeSession(ctx, open) }
	s.received = client.received
	pinned := s.pinned
	s.lastAddr = func() string { return addrKind(pinned, client.lastDialed()) }
	s.fresh = func() (freshSession, error) {
		c, err := open()
		if err != nil {
			return freshSession{}, err
		}
		return freshSession{c.DialContext, func() string { return addrKind(pinned, c.lastDialed()) }, func() { c.Close() }}, nil
	}
	return s
}

// addrKind names ip for a report without giving it away.
func addrKind(pinned string, ip net.IP) string {
	switch {
	case ip == nil:
		return ""
	case ip.Equal(net.ParseIP(pinned)):
		return "pinned"
	case ip.To4() != nil:
		return "resolved-v4"
	}
	return "resolved-v6"
}

func urlServer(raw string) routeServer {
	u, err := url.Parse(raw)
	if err != nil {
		return routeServer{}
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return routeServer{addr: net.JoinHostPort(u.Hostname(), port), tls: true}
}

func probeSession(ctx context.Context, open func() (*WSSClient, error)) error {
	client, err := open()
	if err != nil {
		return err
	}
	defer client.Close()
	s, err := client.dialSession(ctx)
	if err != nil {
		return err
	}
	s.fail(net.ErrClosed)
	return nil
}

// dataTarget is somewhere the data stage can reach through a route.
type dataTarget struct {
	addr     string
	telegram bool
}

// checkRoute runs the direct stages against server, then the data stage
// through dial. An exit may refuse a target, which says nothing about the
// route, so the stage moves on to the next one. After a failed tls stage the
// other handshakes run beside the data stage, within the same ctx.
func checkRoute(ctx context.Context, name string, server routeServer, dial dialFunc, targets []dataTarget) (c RouteCheck) {
	stages, failedTLS := checkServer(ctx, server)
	c = RouteCheck{Route: name, Stages: stages}
	if failedTLS != "" && server.retryNames {
		at := len(stages) // they follow the failed tls stage
		var again []RouteStage
		done := make(chan struct{})
		go func() {
			defer close(done)
			again = retryHandshake(ctx, server, failedTLS, stages[at-1].Addr)
		}()
		defer func() {
			<-done
			c.Stages = slices.Insert(c.Stages, at, again...)
		}()
	}
	if len(targets) == 0 {
		return c
	}
	dataCtx, cancel := ctx, func() {}
	if server.fresh != nil {
		dataCtx, cancel = context.WithTimeout(ctx, checkDataRetryTimeout)
	}
	defer cancel()
	s, rest := probeTargets(dataCtx, dial, targets, "data")
	if server.lastAddr != nil {
		s.Addr = server.lastAddr()
	}
	if s.OK || errors.Is(s.err, errDestinationRefused) || server.fresh == nil {
		c.Stages = append(c.Stages, s.RouteStage)
		return c
	}
	if server.received != nil {
		s.Received = server.received()
	}
	c.Stages = append(c.Stages, s.RouteStage)
	session, err := server.fresh()
	if err != nil {
		c.Stages = append(c.Stages, newStage("fresh", time.Now(), err))
		return c
	}
	defer session.close()
	f, _ := probeTargets(ctx, session.dial, rest, "fresh")
	if session.lastAddr != nil {
		f.Addr = session.lastAddr()
	}
	c.Stages = append(c.Stages, f.RouteStage)
	return c
}

// splitPlans are the smart strategies tls-split tries, in this order.
var splitPlans = []string{"split:sni", "tlsfrag:1", "disorder:sni"}

// retryHandshake asks addr, where the tls stage failed, again: with the
// endpoint's own name, with the same hello split, and with a reference name.
// The three run at once, the split plans one after another until one works.
// The names and the address all come from the configuration.
func retryHandshake(ctx context.Context, server routeServer, addr, kind string) []RouteStage {
	plain := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, network, addr)
	}
	var own, split, other []RouteStage
	var wg sync.WaitGroup
	run := func(f func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f()
		}()
	}
	if server.host != server.name && server.host != "" && net.ParseIP(server.host) == nil {
		run(func() {
			own = append(own, handshakeStage(ctx, "tls-name", checkTLSTimeout, plain, addr, server.host, false))
		})
	}
	run(func() {
		all := smartStrategies()
		for _, plan := range splitPlans {
			i := slices.IndexFunc(all, func(s strategy) bool { return s.name == plan })
			if i < 0 || ctx.Err() != nil {
				continue
			}
			s := handshakeStage(ctx, "tls-split", checkSplitTimeout, all[i].dial, addr, server.name, false)
			s.Plan = plan
			split = append(split, s)
			if s.OK {
				return
			}
		}
	})
	if server.other != "" && server.other != server.name && server.other != server.host {
		run(func() {
			other = append(other, handshakeStage(ctx, "tls-other", checkTLSTimeout, plain, addr, server.other, true))
		})
	}
	wg.Wait()
	all := slices.Concat(own, split, other)
	for i := range all {
		all[i].Addr = kind // the same address as the failed tls stage
	}
	return all
}

// handshakeStage is one TLS handshake with addr. anyAnswer counts an alert
// or any certificate as an answer, for a name the server does not hold.
func handshakeStage(ctx context.Context, stage string, limit time.Duration, dial dialFunc, addr, sni string, anyAnswer bool) RouteStage {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	start := time.Now()
	var got *countingConn
	conn, err := dial(ctx, "tcp", addr)
	if err == nil {
		defer conn.Close()
		got = &countingConn{Conn: conn}
		err = tls.Client(got, &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS12, RootCAs: probeRoots, InsecureSkipVerify: anyAnswer}).HandshakeContext(ctx)
		if anyAnswer && err != nil && strings.Contains(err.Error(), "remote error") {
			err = nil
		}
	}
	s := newStage(stage, start, err)
	if err != nil && got != nil {
		n := got.n.Load()
		s.TLSBytes = &n
	}
	return s
}

// referenceName is the first reference target's name, "" if none.
func referenceName(references []string) string {
	for _, hp := range references {
		if h, _, err := net.SplitHostPort(hp); err == nil && h != "" && net.ParseIP(h) == nil {
			return h
		}
	}
	return ""
}

// targetsResult is a data stage and the error behind it.
type targetsResult struct {
	RouteStage
	err error
}

// probeTargets tries the targets until one is not refused and returns the
// stage with the targets from that one on.
func probeTargets(ctx context.Context, dial dialFunc, targets []dataTarget, stage string) (targetsResult, []dataTarget) {
	start := time.Now()
	var n int64
	var err error
	at := 0
	for i, t := range targets {
		at = i
		if n, err = probeTarget(ctx, dial, t); !errors.Is(err, errDestinationRefused) {
			break
		}
	}
	s := newStage(stage, start, err)
	s.Bytes, s.Target, s.Refused = n, targets[at].addr, at
	return targetsResult{s, err}, targets[at:]
}

func probeTarget(ctx context.Context, dial dialFunc, t dataTarget) (int64, error) {
	if !t.telegram {
		return probeDataVia(ctx, dial, t.addr)
	}
	var conn *countingConn
	err := probeMTProtoVia(ctx, func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		conn = &countingConn{Conn: c}
		return conn, nil
	}, t.addr)
	if conn == nil {
		return 0, err
	}
	return conn.n.Load(), err
}

func newStage(stage string, start time.Time, err error) RouteStage {
	s := RouteStage{Stage: stage, OK: err == nil, MS: time.Since(start).Milliseconds()}
	if err != nil {
		s.Error = shortError(err)
	}
	return s
}

// checkServer runs the direct stages. failedTLS is the address of a
// connection whose handshake failed, "" otherwise.
func checkServer(ctx context.Context, server routeServer) (stages []RouteStage, failedTLS string) {
	// step runs one stage and says whether the next may run.
	step := func(stage string, limit time.Duration, f func(context.Context) error) bool {
		cctx, cancel := context.WithTimeout(ctx, limit)
		defer cancel()
		start := time.Now()
		err := f(cctx)
		stages = append(stages, newStage(stage, start, err))
		return err == nil
	}
	host, port, err := net.SplitHostPort(server.addr)
	if err != nil {
		if server.addr == "" && server.app != nil {
			step("app", checkAppTimeout, server.app)
			return stages, ""
		}
		return nil, ""
	}
	ips := []net.IP{net.ParseIP(host)}
	if ips[0] == nil {
		ok := step("dns", checkDNSTimeout, func(c context.Context) (err error) {
			ips, err = net.DefaultResolver.LookupIP(c, "ip", host)
			return err
		})
		if !ok {
			return stages, ""
		}
	}
	var conn net.Conn
	ok := step("tcp", checkTCPTimeout, func(c context.Context) (err error) {
		conn, err = dialFirst(c, ips, port)
		return err
	})
	// The kind of the address connected to, or of the last one tried.
	var ip net.IP
	if ok {
		if a, isTCP := conn.RemoteAddr().(*net.TCPAddr); isTCP {
			ip = a.IP
		}
	} else if len(ips) > 0 {
		ip = ips[min(len(ips), checkMaxAddrs)-1]
	}
	kind := addrKind("", ip)
	if net.ParseIP(host) != nil && kind != "" {
		kind = "pinned" // the route gives the address itself: no lookup
	}
	stages[len(stages)-1].Addr = kind
	if !ok {
		return stages, ""
	}
	defer conn.Close()
	if server.tls {
		got := &countingConn{Conn: conn}
		ok = step("tls", checkTLSTimeout, func(c context.Context) error {
			return tls.Client(got, &tls.Config{ServerName: cmp.Or(server.name, host), MinVersion: tls.VersionTLS12, RootCAs: probeRoots}).HandshakeContext(c)
		})
		stages[len(stages)-1].Addr = kind
		if !ok {
			n := got.n.Load()
			stages[len(stages)-1].TLSBytes = &n
			return stages, conn.RemoteAddr().String()
		}
	}
	if server.app != nil {
		step("app", checkAppTimeout, server.app)
	}
	return stages, ""
}

// dialFirst tries the addresses in turn, sharing the time so one that never
// answers leaves room for the next.
func dialFirst(ctx context.Context, ips []net.IP, port string) (net.Conn, error) {
	if len(ips) > checkMaxAddrs {
		ips = ips[:checkMaxAddrs]
	}
	var last error
	for i, ip := range ips {
		limit := checkTCPTimeout / time.Duration(len(ips))
		if i == len(ips)-1 {
			limit = checkTCPTimeout
		}
		c, cancel := context.WithTimeout(ctx, limit)
		conn, err := new(net.Dialer).DialContext(c, "tcp", net.JoinHostPort(ip.String(), port))
		cancel()
		if err == nil {
			return conn, nil
		}
		last = err
	}
	return nil, last
}

// countingConn counts the bytes read, TLS records included.
type countingConn struct {
	net.Conn
	n atomic.Int64
}

func countingDial(dial dialFunc) dialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return &countingConn{Conn: c}, nil
	}
}

// notingDial keeps the address of the last connection attempt in last, for
// the network test. The connection is passed on as it is.
func notingDial(dial dialFunc, last *atomic.Pointer[net.IP]) dialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := dial(ctx, network, addr)
		var at net.Addr
		var op *net.OpError
		if err == nil {
			at = c.RemoteAddr()
		} else if errors.As(err, &op) {
			at = op.Addr
		}
		if a, ok := at.(*net.TCPAddr); ok {
			last.Store(&a.IP)
		} else {
			last.Store(nil)
		}
		return c, err
	}
}

func (c *countingConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.n.Add(int64(n))
	return n, err
}

// probeDataVia does a TLS handshake with target through dial and, on port
// 443, fetches a page. It returns the bytes received, also on failure.
func probeDataVia(ctx context.Context, dial dialFunc, target string) (int64, error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return 0, err
	}
	raw, err := dial(ctx, "tcp", target)
	if err != nil {
		return 0, err
	}
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	conn := &countingConn{Conn: raw}
	secure := tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, RootCAs: probeRoots})
	if err = secure.HandshakeContext(ctx); err == nil && port == "443" {
		if _, err = fmt.Fprintf(secure, "GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: curl/8.7.1\r\nAccept: */*\r\nConnection: close\r\n\r\n", host); err == nil {
			_, err = io.CopyN(io.Discard, secure, checkDataLimit)
			if errors.Is(err, io.EOF) {
				err = nil
			}
		}
	}
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	return conn.n.Load(), err
}
