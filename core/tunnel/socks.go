package tunnel

import (
	"bytes"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
)

// SOCKS5 reply codes (RFC 1928 §6).
const (
	repSucceeded          = 0x00
	repGeneralFailure     = 0x01
	repNetworkUnreachable = 0x03
	repHostUnreachable    = 0x04
	repCmdUnsupported     = 0x07
	repAtypUnsupported    = 0x08
)

// socksHandshake reads a SOCKS5 greeting and CONNECT request from c and
// returns the requested host:port. With a non-empty user it requires
// username/password auth (RFC 1929), so other apps on the device can't use
// the proxy. The caller sends the final reply with socksReply.
func socksHandshake(c io.ReadWriter, user, pass string) (string, error) {
	addr, _, err := socksHandshakeIso(c, user, pass, "")
	return addr, err
}

// socksHandshakeIso is socksHandshake for a listener with a pass separator:
// the username is "<user><sep><id>" and the second result is the id. Without
// a separator the id is empty.
func socksHandshakeIso(c io.ReadWriter, user, pass, sep string) (string, string, error) {
	var hdr [2]byte
	var iso string
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return "", "", closedAt(err, "before greeting")
	}
	if hdr[0] != 5 {
		return "", "", fmt.Errorf("not SOCKS5 (version %d)", hdr[0])
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return "", "", closedIn(err, "during method negotiation")
	}
	want := byte(0xff)
	for _, m := range methods {
		if m == 0x02 && want == 0xff {
			want = 0x02
		}
		if m == 0x00 && user == "" {
			want = 0x00
		}
	}
	if want == 0xff {
		c.Write([]byte{5, 0xff})
		return "", "", fmt.Errorf("client offers no acceptable auth method (offered: %s)", methodList(methods))
	}
	if _, err := c.Write([]byte{5, want}); err != nil {
		return "", "", err
	}
	if want == 0x02 {
		id, err := socksAuth(c, user, pass, sep)
		if err != nil {
			return "", "", err
		}
		iso = id
	}

	var req [4]byte // VER CMD RSV ATYP
	if _, err := io.ReadFull(c, req[:]); err != nil {
		return "", "", closedAt(err, "before the request")
	}
	if req[1] != 1 {
		socksReply(c, repCmdUnsupported)
		return "", "", fmt.Errorf("unsupported command %d", req[1])
	}
	var host string
	switch req[3] {
	case 1:
		b := make([]byte, 4)
		if _, err := io.ReadFull(c, b); err != nil {
			return "", "", closedIn(err, "during the request")
		}
		host = net.IP(b).String()
	case 4:
		b := make([]byte, 16)
		if _, err := io.ReadFull(c, b); err != nil {
			return "", "", closedIn(err, "during the request")
		}
		host = net.IP(b).String()
	case 3: // domain name, resolved at the far end
		var n [1]byte
		if _, err := io.ReadFull(c, n[:]); err != nil {
			return "", "", closedIn(err, "during the request")
		}
		b := make([]byte, n[0])
		if _, err := io.ReadFull(c, b); err != nil {
			return "", "", closedIn(err, "during the request")
		}
		host = string(b)
	default:
		socksReply(c, repAtypUnsupported)
		return "", "", fmt.Errorf("unsupported address type %d", req[3])
	}
	var p [2]byte
	if _, err := io.ReadFull(c, p[:]); err != nil {
		return "", "", closedIn(err, "during the request")
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(p[:])))), iso, nil
}

func socksAuth(c io.ReadWriter, user, pass, sep string) (string, error) {
	var ver [1]byte
	if _, err := io.ReadFull(c, ver[:]); err != nil {
		return "", closedIn(err, "after method reply, sent no credentials")
	}
	if ver[0] != 1 {
		return "", fmt.Errorf("bad auth version %d", ver[0])
	}
	u, err := readLenPrefixed(c)
	if err != nil {
		return "", closedIn(err, "during auth")
	}
	p, err := readLenPrefixed(c)
	if err != nil {
		return "", closedIn(err, "during auth")
	}
	ok, id := user == "", ""
	if user != "" {
		// Every comparison runs whatever the shape of the username, so a
		// missing separator or an empty id costs the same as a wrong password.
		name, rest := u, []byte(nil)
		found := false
		if sep != "" {
			if i := bytes.Index(u, []byte(sep)); i >= 0 {
				name, rest, found = u[:i], u[i+len(sep):], true
			}
		}
		good := subtle.ConstantTimeCompare(name, []byte(user)) & subtle.ConstantTimeCompare(p, []byte(pass))
		if sep != "" {
			good &= boolInt(found && len(rest) > 0)
		}
		ok = good == 1
		if ok && sep != "" {
			id = string(rest)
		}
	}
	if !ok {
		c.Write([]byte{1, 1})
		return "", errors.New("bad SOCKS credentials")
	}
	_, err = c.Write([]byte{1, 0})
	return id, err
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func readLenPrefixed(r io.Reader) ([]byte, error) {
	var n [1]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return nil, err
	}
	b := make([]byte, n[0])
	_, err := io.ReadFull(r, b)
	return b, err
}

// socksReply sends a CONNECT reply with a zero IPv4 bind address.
func socksReply(w io.Writer, code byte) error {
	_, err := w.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
	return err
}

// closedAt names the handshake stage when the client closed the connection
// cleanly on a field boundary. Other errors pass through unchanged.
func closedAt(err error, stage string) error {
	if err == io.EOF {
		return &closedError{"client closed " + stage}
	}
	return err
}

// closedIn is closedAt for a field cut short as well.
func closedIn(err error, stage string) error {
	if err == io.ErrUnexpectedEOF {
		err = io.EOF
	}
	return closedAt(err, stage)
}

// closedError is a clean client close at a named stage; it unwraps to io.EOF.
type closedError struct{ msg string }

func (e *closedError) Error() string { return e.msg }
func (e *closedError) Unwrap() error { return io.EOF }

// methodList formats offered method codes as numbers only.
func methodList(m []byte) string {
	if len(m) == 0 {
		return "none"
	}
	s := make([]string, len(m))
	for i, b := range m {
		s[i] = strconv.Itoa(int(b))
	}
	return strings.Join(s, ",")
}
