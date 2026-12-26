package tunnel

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	links "github.com/mrgluek/passage-link/link"
)

var errIrohExited = errors.New("transport exited")
var (
	errSocksAuthNotOffered = errors.New("SOCKS authentication not offered")
	errSocksAuthRefused    = errors.New("SOCKS authentication refused")
)

var errDestinationRefused = errors.New("destination connection refused")

// ErrDestinationRefused is errDestinationRefused for callers outside the package.
var ErrDestinationRefused = errDestinationRefused

// errDestinationUnreachable is a refusal the exit may not repeat: it could
// not connect, as opposed to a destination it does not allow.
var errDestinationUnreachable = fmt.Errorf("%w: unreachable", errDestinationRefused)

// errNetworkUnreachable is SOCKS reply 3: the exit has no path to the
// destination's network, as for IPv6 on an exit without it.
var errNetworkUnreachable = fmt.Errorf("%w: network", errDestinationUnreachable)

// errIPv6Off is returned for an IPv6 destination when every route that
// carries IPv6 has answered that it cannot reach IPv6 lately.
var errIPv6Off = fmt.Errorf("%w: routes answered no IPv6", errNoIPv6Route)

// irohConnSilence (seconds) ends a forwarded connection that stayed silent, so
// a peer that vanished does not keep its buffers. Long enough for a chat
// connection waiting in IMAP IDLE, which is renewed within 29 minutes.
const irohConnSilence = "2400"

// irohKeepalive is the helper's --keepalive (seconds): it pings idle pooled
// connections that often and drops one that was silent that long, so a peer that
// restarted or a network that changed is noticed in about that time. The phone
// uses a longer interval: fewer radio wake-ups, and a short stall on a mobile
// link does not drop good connections.
func irohKeepalive(goos string) string {
	if goos == "android" {
		return "5"
	}
	return "3"
}

// irohDirectKeepalive is --keepalive for a direct route. A direct path that
// goes silent is used alone for about 7 seconds before iroh sends through the
// relay again, so a shorter limit would drop the open connections instead.
const irohDirectKeepalive = "10"

// irohArgs are the helper's options after the listen ones. A relay-only
// route listens on loopback only: relay traffic needs no socket on the
// network. A direct route listens on all addresses, so that UDP to the exit
// can work; the relay still carries the start and stays the fallback.
func irohArgs(p links.IrohParams, direct bool, goos string) []string {
	args := []string{"--relay", p.Relay}
	v4, v6, keepalive := "127.0.0.1:0", "[::1]:0", irohKeepalive(goos)
	if direct {
		v4, v6, keepalive = "0.0.0.0:0", "[::]:0", irohDirectKeepalive
	} else {
		args = append(args, "--no-direct")
	}
	return append(args, "--idle-timeout", irohConnSilence, "--keepalive", keepalive, "--ipv4-addr", v4, "--ipv6-addr", v6, p.Ticket)
}

// startIroh starts the helper for r. path, if set, gets each path the helper
// reports to its exit (direct, relay, mixed or none).
func startIroh(ctx context.Context, r links.Route, binaryPath string, privateDir string, dns []string, path func(string)) (dialFunc, func(), error) {
	if !filepath.IsAbs(binaryPath) {
		return nil, nil, errors.New("provide an absolute dumbpipe path")
	}
	p, _ := links.Params[links.IrohParams](r)
	if privateDir != "" {
		privateDir = filepath.Clean(privateDir)
	}
	sweepIrohDirs(ctx, privateDir, time.Now())
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	dir, err := os.MkdirTemp(privateDir, "iroh-*")
	if err != nil {
		return nil, nil, err
	}
	irohActive.Store(dir, true)
	started := false
	defer func() {
		if !started {
			irohActive.Delete(dir)
		}
	}()
	key := make([]byte, 32)
	if _, err = rand.Read(key); err != nil {
		os.RemoveAll(dir)
		return nil, nil, err
	}
	if err = os.WriteFile(filepath.Join(dir, "iroh-secret.txt"), []byte(hex.EncodeToString(key)+"\n"), 0600); err != nil {
		os.RemoveAll(dir)
		return nil, nil, err
	}
	rest := irohArgs(p, r.Direct, runtime.GOOS)
	var env []string
	for _, v := range os.Environ() {
		if !strings.HasPrefix(v, "IROH_SECRET=") {
			env = append(env, v)
		}
	}
	if host := irohResolver(dns, hasIPv6Route()); host != "" {
		rest = append(rest, "--dns-server", host)
	}
	var network, address string
	var done <-chan struct{}
	var status func() string
	var cancel context.CancelFunc
	for try := 1; ; try++ {
		var listen []string
		network, address, listen, err = irohListen(dir)
		if err != nil {
			os.RemoveAll(dir)
			return nil, nil, err
		}
		var childCtx context.Context
		childCtx, cancel = context.WithCancel(ctx)
		var stderr io.Writer
		if path != nil {
			stderr = &irohPathWriter{on: path}
		}
		done, status, err = startHelper(childCtx, binaryPath, append(listen, rest...), env, dir, stderr)
		if err != nil {
			cancel()
			os.RemoveAll(dir)
			return nil, nil, startError(err)
		}
		// A helper that cannot bind its port exits at once: try another port.
		if network != "tcp" {
			break
		}
		exited, werr := awaitBind(ctx, done, address, irohBindWait)
		if werr != nil {
			cancel()
			<-done
			os.RemoveAll(dir)
			return nil, nil, werr
		}
		if !exited {
			break
		}
		cancel()
		if try == irohBindTries {
			os.RemoveAll(dir)
			return nil, nil, exitedError(status())
		}
	}
	started = true
	if path != nil {
		// A helper that exits on its own no longer has a path.
		go func() { <-done; path("") }()
	}
	cleanup := func() { cancel(); <-done; os.RemoveAll(dir); irohActive.Delete(dir) }
	dial := func(ctx context.Context, _, target string) (net.Conn, error) {
		for {
			attempt, cancel := context.WithTimeout(ctx, 3*time.Second)
			conn, e := (&net.Dialer{}).DialContext(attempt, network, address)
			if e == nil {
				deadline, _ := attempt.Deadline()
				conn.SetDeadline(deadline)
				e = socks(conn, target, p.Socks)
				if e == nil {
					conn.SetDeadline(time.Time{})
					cancel()
					return conn, nil
				}
				conn.Close()
				if errors.Is(e, errDestinationRefused) {
					cancel()
					return nil, e
				}
			}
			cancel()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-done:
				return nil, exitedError(status())
			case <-time.After(300 * time.Millisecond):
			}
		}
	}
	return dial, cleanup, nil
}

// irohResolver picks the helper's DNS server: the first IPv4 address, else
// the first IPv6 one when this device has an IPv6 route. An unreachable
// IPv6 resolver stalls every relay lookup in the helper.
func irohResolver(dns []string, ipv6 bool) string {
	if !ipv6 {
		dns, _ = withoutIPv6(dns)
	}
	for _, resolver := range ipv4First(dns) {
		host, _, err := net.SplitHostPort(resolver)
		if err == nil && net.ParseIP(host) != nil {
			return host
		}
	}
	return ""
}

// irohTCP is true where the helper has no socket mode and listens on a
// loopback port. irohBindWait and irohBindTries bound the retries when that
// port is taken before the helper binds it.
var (
	irohTCP       = runtime.GOOS == "windows"
	irohBindWait  = 2 * time.Second
	irohBindTries = 4
)

// irohBindPoll is how often awaitBind tries the helper's port.
const irohBindPoll = 50 * time.Millisecond

// awaitBind returns as soon as the helper accepts on address (false), or
// when done closes first (true). After wait it assumes the helper is up.
func awaitBind(ctx context.Context, done <-chan struct{}, address string, wait time.Duration) (bool, error) {
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	tick := time.NewTicker(irohBindPoll)
	defer tick.Stop()
	for {
		select {
		case <-done:
			return true, nil
		default:
		}
		d := net.Dialer{Timeout: irohBindPoll}
		if conn, err := d.DialContext(ctx, "tcp", address); err == nil {
			conn.Close()
			select {
			case <-done:
				return true, nil
			default:
				return false, nil
			}
		}
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-done:
			return true, nil
		case <-deadline.C:
			return false, nil
		case <-tick.C:
		}
	}
}

// irohListen picks where the helper listens: a socket in dir, or a free
// loopback port when irohTCP is set.
func irohListen(dir string) (network, address string, args []string, err error) {
	if !irohTCP {
		socket := filepath.Join(dir, "proxy.sock")
		return "unix", socket, []string{"connect-unix", "--socket-path", socket}, nil
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", "", nil, err
	}
	address = ln.Addr().String()
	ln.Close()
	return "tcp", address, []string{"connect-tcp", "--addr", address}, nil
}

// socks opens target through a SOCKS5 proxy on conn, with username and
// password when auth has a username.
func socks(conn net.Conn, target string, auth links.SocksAuth) error {
	method := byte(2)
	if auth.Username == "" {
		method = 0
	}
	if _, err := conn.Write([]byte{5, 1, method}); err != nil {
		return err
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return err
	}
	if reply[0] != 5 || reply[1] != method {
		return errSocksAuthNotOffered
	}
	if method == 0 {
		return socksRequest(conn, target)
	}
	request := []byte{1, byte(len(auth.Username))}
	request = append(request, auth.Username...)
	request = append(request, byte(len(auth.Password)))
	request = append(request, auth.Password...)
	if _, err := conn.Write(request); err != nil {
		return err
	}
	if _, err := io.ReadFull(conn, reply); err != nil {
		return err
	}
	if reply[0] != 1 || reply[1] != 0 {
		return errSocksAuthRefused
	}
	return socksRequest(conn, target)
}

func socksRequest(conn net.Conn, target string) error {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return err
	}
	var n uint16
	if _, err := parsePort(port, &n); err != nil {
		return err
	}
	request := []byte{5, 1, 0}
	ip := net.ParseIP(host)
	if ip4 := ip.To4(); ip4 != nil {
		request = append(request, 1)
		request = append(request, ip4...)
	} else if ip != nil {
		request = append(request, 4)
		request = append(request, ip.To16()...)
	} else {
		if len(host) > 255 {
			return errors.New("hostname too long")
		}
		request = append(request, 3, byte(len(host)))
		request = append(request, host...)
	}
	request = binary.BigEndian.AppendUint16(request, n)
	if _, err = conn.Write(request); err != nil {
		return err
	}
	head := make([]byte, 4)
	if _, err = io.ReadFull(conn, head); err != nil {
		return err
	}
	if head[0] != 5 || head[2] != 0 {
		return errors.New("invalid SOCKS reply")
	}
	if head[1] == 2 {
		return errDestinationRefused
	}
	if head[1] == 3 {
		return errNetworkUnreachable
	}
	if head[1] >= 4 && head[1] <= 6 {
		return errDestinationUnreachable
	}
	if head[1] != 0 {
		return errors.New("SOCKS connection failed")
	}
	count := 0
	switch head[3] {
	case 1:
		count = 4
	case 4:
		count = 16
	case 3:
		one := []byte{0}
		if _, err = io.ReadFull(conn, one); err != nil {
			return err
		}
		count = int(one[0])
	default:
		return errors.New("invalid SOCKS address")
	}
	_, err = io.CopyN(io.Discard, conn, int64(count+2))
	return err
}
func parsePort(s string, out *uint16) (int, error) {
	var n uint64
	if s == "" {
		return 0, errors.New("missing port")
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, errors.New("invalid port")
		}
		n = n*10 + uint64(c-'0')
		if n > 65535 {
			return 0, errors.New("invalid port")
		}
	}
	if n == 0 {
		return 0, errors.New("invalid port")
	}
	*out = uint16(n)
	return len(s), nil
}
