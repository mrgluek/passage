package tunnel

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"syscall"
	"time"
)

// dnsAttempt is one try at one server, for the log: where it stopped (dial,
// handshake, query, answer) and what came back.
type dnsAttempt struct {
	Proto, Server, Stage, Result string
	MS                           int64
}

func (a dnsAttempt) String() string {
	return fmt.Sprintf("%s %s %s %s %dms", a.Proto, a.Server, a.Stage, a.Result, a.MS)
}

// lookupTrace is a failed lookup with what each server did.
type lookupTrace struct {
	attempts []dnsAttempt
	err      error
}

func (e *lookupTrace) Error() string { return e.err.Error() }
func (e *lookupTrace) Unwrap() error { return e.err }

// traceOf makes the error of a lookup that failed at every server: a
// not-found answer stays visible to errors.As, as it ends the search.
func traceOf(attempts []dnsAttempt) error {
	err := errors.New("no DNS answer")
	for _, a := range attempts {
		if a.Result == "NXDOMAIN" {
			err = &net.DNSError{Err: "no such host", IsNotFound: true}
		}
	}
	return &lookupTrace{attempts, err}
}

func attemptsOf(err error) []dnsAttempt {
	var t *lookupTrace
	if errors.As(err, &t) {
		return t.attempts
	}
	return nil
}

// classifyDNSErr names a failure in a few words, without addresses.
func classifyDNSErr(err error) string {
	var dnsErr *net.DNSError
	var rc *rcodeError
	var certErr x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	var invalid x509.CertificateInvalidError
	switch {
	case errors.As(err, &dnsErr) && dnsErr.IsNotFound:
		return "NXDOMAIN"
	case errors.As(err, &rc):
		return rcodeName(rc.code)
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded), netTimeout(err):
		return "timeout"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	case errors.Is(err, syscall.ECONNRESET):
		return "reset"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "closed"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.As(err, &certErr), errors.As(err, &hostErr), errors.As(err, &invalid), strings.Contains(err.Error(), "x509"):
		return "bad certificate"
	}
	return "error"
}

func netTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// dotRoots replaces the system roots in tests.
var dotRoots *x509.CertPool

// dotServer is a DNS-over-TLS server: address and the name logs use.
type dotServer struct{ Addr, Label string }

func dotServersOf(addrs []string, own bool) []dotServer {
	var out []dotServer
	for i, a := range addrs {
		s := dotServer{Addr: a, Label: a}
		if own {
			s.Label = fmt.Sprintf("own%d", i+1)
		}
		out = append(out, s)
	}
	return out
}

// dotSiteLookup tries the servers in order, each with its share of the time.
func dotSiteLookup(ctx context.Context, host string, servers []dotServer) ([]string, error) {
	var attempts []dnsAttempt
	for _, s := range servers {
		sctx, cancel := context.WithTimeout(ctx, max(pinnedDoTLimit/time.Duration(len(servers)), 1500*time.Millisecond))
		addrs, at := dotQuery(sctx, s, host)
		cancel()
		if len(addrs) > 0 {
			return addrs, nil
		}
		attempts = append(attempts, at)
		if at.Result == "NXDOMAIN" {
			break
		}
	}
	return nil, traceOf(attempts)
}

// dotQuery asks one server for A and AAAA over one connection.
func dotQuery(ctx context.Context, s dotServer, host string) ([]string, dnsAttempt) {
	start := time.Now()
	at := dnsAttempt{Proto: "dot", Server: s.Label, Stage: "dial"}
	fail := func(err error) ([]string, dnsAttempt) {
		at.Result, at.MS = classifyDNSErr(err), time.Since(start).Milliseconds()
		return nil, at
	}
	d := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", s.Addr)
	if err != nil {
		return fail(err)
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	at.Stage = "handshake"
	serverName, _, _ := net.SplitHostPort(s.Addr)
	tc := tls.Client(conn, &tls.Config{ServerName: serverName, MinVersion: tls.VersionTLS12, RootCAs: dotRoots})
	if err := tc.HandshakeContext(ctx); err != nil {
		return fail(err)
	}
	at.Stage = "query"
	var ids [2][]byte
	for i, qtype := range []uint16{1, 28} {
		q, err := dnsQuery(host, qtype)
		if err != nil {
			return fail(err)
		}
		ids[i] = q[:2]
		if _, err := tc.Write(append([]byte{byte(len(q) >> 8), byte(len(q))}, q...)); err != nil {
			return fail(err)
		}
	}
	var out []string
	var firstErr error
	for range 2 {
		var n [2]byte
		if _, err := io.ReadFull(tc, n[:]); err != nil {
			if len(out) > 0 {
				break
			}
			return fail(err)
		}
		m := make([]byte, int(n[0])<<8|int(n[1]))
		if _, err := io.ReadFull(tc, m); err != nil {
			if len(out) > 0 {
				break
			}
			return fail(err)
		}
		at.Stage = "answer"
		var addrs []string
		var aerr error
		if len(m) >= 2 && string(m[:2]) == string(ids[0]) {
			addrs, aerr = dnsAnswers(m, ids[0], 1)
		} else {
			addrs, aerr = dnsAnswers(m, ids[1], 28)
		}
		out = append(out, addrs...)
		if aerr != nil && firstErr == nil {
			firstErr = aerr
		}
	}
	at.MS = time.Since(start).Milliseconds()
	at.Result = "ok"
	if len(out) == 0 {
		at.Result = "no records"
		if firstErr != nil {
			at.Result = classifyDNSErr(firstErr)
		}
	}
	return out, at
}
