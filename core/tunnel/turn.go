package tunnel

import (
	"bytes"
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	links "github.com/mrgluek/passage-link/link"
	"github.com/mrgluek/passage/core/internal/handshake"
)

const turnCookie uint32 = 0x2112a442
const turnACK uint32 = 0xffffffff

type turnAttr struct {
	kind  uint16
	value []byte
}

func turnU32(n uint32) []byte { return binary.BigEndian.AppendUint32(nil, n) }
func turnMessage(kind uint16, id []byte, attrs []turnAttr, key []byte) []byte {
	b := make([]byte, 20)
	binary.BigEndian.PutUint16(b, kind)
	binary.BigEndian.PutUint32(b[4:], turnCookie)
	copy(b[8:], id)
	for _, a := range attrs {
		if a.kind == 0x12 && len(a.value) == 20 && a.value[1] == 2 {
			a.value = bytes.Clone(a.value)
			for i := 0; i < 12; i++ {
				a.value[8+i] ^= id[i]
			}
		}
		b = binary.BigEndian.AppendUint16(b, a.kind)
		b = binary.BigEndian.AppendUint16(b, uint16(len(a.value)))
		b = append(b, a.value...)
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
	}
	if key != nil {
		binary.BigEndian.PutUint16(b[2:], uint16(len(b)-20+24))
		m := hmac.New(sha1.New, key)
		m.Write(b)
		b = binary.BigEndian.AppendUint16(b, 8)
		b = binary.BigEndian.AppendUint16(b, 20)
		b = append(b, m.Sum(nil)...)
	}
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)-20))
	return b
}
func turnAttrs(b []byte) (map[uint16][]byte, error) {
	if len(b) < 20 || binary.BigEndian.Uint32(b[4:]) != turnCookie || int(binary.BigEndian.Uint16(b[2:])) != len(b)-20 {
		return nil, errors.New("invalid STUN message")
	}
	out := map[uint16][]byte{}
	for i := 20; i < len(b); {
		if i+4 > len(b) {
			return nil, io.ErrUnexpectedEOF
		}
		n := int(binary.BigEndian.Uint16(b[i+2:]))
		k := binary.BigEndian.Uint16(b[i:])
		i += 4
		if i+n > len(b) {
			return nil, io.ErrUnexpectedEOF
		}
		out[k] = b[i : i+n]
		i += (n + 3) &^ 3
		if i > len(b) {
			return nil, io.ErrUnexpectedEOF
		}
	}
	return out, nil
}

func turnIntegrity(b, key []byte) bool {
	if _, err := turnAttrs(b); err != nil {
		return false
	}
	for i := 20; i+4 <= len(b); {
		n := int(binary.BigEndian.Uint16(b[i+2:]))
		if binary.BigEndian.Uint16(b[i:]) == 8 {
			if n != 20 {
				return false
			}
			prefix := bytes.Clone(b[:i])
			binary.BigEndian.PutUint16(prefix[2:], uint16(i+24-20))
			m := hmac.New(sha1.New, key)
			m.Write(prefix)
			return hmac.Equal(m.Sum(nil), b[i+4:i+24])
		}
		i += 4 + (n+3)&^3
	}
	return false
}
func turnPeer(address string) []byte {
	h, p, _ := net.SplitHostPort(address)
	port, _ := strconv.Atoi(p)
	ip := net.ParseIP(h)
	family := byte(2)
	if v := ip.To4(); v != nil {
		ip = v
		family = 1
	} else {
		ip = ip.To16()
	}
	b := []byte{0, family}
	b = binary.BigEndian.AppendUint16(b, uint16(port)^uint16(turnCookie>>16))
	mask := binary.BigEndian.AppendUint32(nil, turnCookie)
	mask = append(mask, make([]byte, 12)...)
	for i, v := range ip {
		b = append(b, v^mask[i])
	}
	return b
}

type turnWire struct {
	conn                             net.Conn
	wire                             *countingConn
	stream                           bool
	mu                               sync.Mutex
	pendingMu                        sync.Mutex
	nonceMu                          sync.Mutex // guards nonce
	pending                          map[string]chan []byte
	data                             chan []byte
	done                             chan struct{}
	once                             sync.Once
	username, password, realm, nonce string
	key                              []byte
	peer                             string
	maxData                          int          // largest ChannelData payload accepted; 0 means 1200
	fault                            atomic.Int32 // pathFault that ended the read loop
}

func (w *turnWire) close() { w.once.Do(func() { close(w.done); w.conn.Close() }) }
func (w *turnWire) write(b []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	for len(b) > 0 {
		n, err := w.conn.Write(b)
		if err != nil {
			return err
		}
		b = b[n:]
		if !w.stream {
			break
		}
	}
	return nil
}
func (w *turnWire) send(data []byte) error {
	b := []byte{0x40, 0}
	b = binary.BigEndian.AppendUint16(b, uint16(len(data)))
	b = append(b, data...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return w.write(b)
}
func (w *turnWire) readLoop() {
	var readErr error
	defer func() {
		if readErr != nil {
			w.fault.Store(int32(readFault(readErr))) // before close: readers of done see it
		}
		w.close()
	}()
	for {
		var b []byte
		if w.stream {
			h := make([]byte, 4)
			if _, err := io.ReadFull(w.conn, h); err != nil {
				readErr = err
				return
			}
			n := int(binary.BigEndian.Uint16(h[2:]))
			if h[0]&0xc0 == 0 {
				n += 16
			}
			if n > 65536 {
				return
			}
			body := make([]byte, (n+3)&^3)
			if _, err := io.ReadFull(w.conn, body); err != nil {
				readErr = err
				return
			}
			b = append(h, body[:n]...)
		} else {
			b = make([]byte, 65536)
			n, err := w.conn.Read(b)
			if err != nil {
				readErr = err
				return
			}
			b = b[:n]
		}
		if len(b) >= 4 && binary.BigEndian.Uint16(b) == 0x4000 {
			n := int(binary.BigEndian.Uint16(b[2:]))
			if n <= len(b)-4 && n <= cmp.Or(w.maxData, 1200) {
				// A full queue drops the packet: the reader may be idle (a
				// pooled allocation), and control replies must keep flowing.
				select {
				case w.data <- bytes.Clone(b[4 : 4+n]):
				case <-w.done:
					return
				default:
				}
			}
			continue
		}
		if _, err := turnAttrs(b); err != nil {
			continue
		}
		w.pendingMu.Lock()
		ch := w.pending[string(b[8:20])]
		w.pendingMu.Unlock()
		if ch != nil {
			select {
			case ch <- b:
			default:
			}
		}
	}
}
func (w *turnWire) request(ctx context.Context, kind uint16, attrs []turnAttr, auth bool) ([]byte, error) {
	for stale := 0; stale < 2; stale++ {
		id := make([]byte, 12)
		rand.Read(id)
		a := slices.Clone(attrs)
		var key []byte
		if auth {
			w.nonceMu.Lock()
			nonce := w.nonce
			w.nonceMu.Unlock()
			a = append(a, turnAttr{6, []byte(w.username)}, turnAttr{0x14, []byte(w.realm)}, turnAttr{0x15, []byte(nonce)})
			key = w.key
		}
		b := turnMessage(kind, id, a, key)
		ch := make(chan []byte, 1)
		w.pendingMu.Lock()
		w.pending[string(id)] = ch
		w.pendingMu.Unlock()
		response, err := func() ([]byte, error) {
			defer func() { w.pendingMu.Lock(); delete(w.pending, string(id)); w.pendingMu.Unlock() }()
			timer := time.NewTicker(500 * time.Millisecond)
			defer timer.Stop()
			for attempt := 0; attempt < 12; attempt++ {
				if err := w.write(b); err != nil {
					return nil, err
				}
				select {
				case r := <-ch:
					return r, nil
				case <-timer.C:
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-w.done:
					return nil, net.ErrClosed
				}
			}
			return nil, errTURNTimeout
		}()
		if err != nil {
			return nil, err
		}
		at, err := turnAttrs(response)
		if err != nil {
			return nil, err
		}
		if binary.BigEndian.Uint16(response) == kind|0x100 {
			if auth && !turnIntegrity(response, w.key) {
				return nil, errors.New("invalid TURN response integrity")
			}
			return response, nil
		}
		code := at[9]
		if auth && len(code) >= 4 && code[2] == 4 && code[3] == 38 && len(at[0x15]) > 0 {
			w.nonceMu.Lock()
			w.nonce = string(at[0x15])
			w.nonceMu.Unlock()
			continue
		}
		if !auth {
			return response, nil
		}
		if len(code) >= 4 && code[2] == 4 && (code[3] == 1 || code[3] == 41) {
			return nil, errTURNAuth
		}
		return nil, errors.New("TURN request refused")
	}
	return nil, errors.New("TURN stale nonce")
}

var errTURNTimeout = errors.New("TURN request timeout")

// errTURNAuth means the relay rejected the credentials, not a stale nonce.
var errTURNAuth = errors.New("TURN credentials rejected")

// turnTarget is what one allocation needs; turn-v1 and turn-v2 both fill it.
type turnTarget struct {
	Relay, Exit, Username, Credential, Secret, DialIP, SNI string
	MaxData                                                int
	PublicOnly                                             bool // refuse non-public addresses when dialing
}

func openTURN(ctx context.Context, p links.TURNParams) (*turnWire, error) {
	return openTURNTarget(ctx, turnTarget{Relay: p.Relay, Exit: p.Exit, Username: p.Username, Credential: p.Credential, Secret: p.Secret, DialIP: p.DialIP, SNI: p.SNI})
}
func openTURNTarget(ctx context.Context, p turnTarget) (*turnWire, error) {
	u, err := links.TURNURL(p.Relay)
	if err != nil {
		return nil, err
	}
	port := u.Port()
	if port == "" {
		port = "3478"
		if u.Scheme == "turns" {
			port = "443"
		}
	}
	network := "udp"
	if u.Scheme == "turns" || u.Query().Get("transport") == "tcp" {
		network = "tcp"
	}
	dialer := &net.Dialer{}
	if p.PublicOnly {
		dialer.Control = publicOnlyControl
	}
	conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(cmp.Or(p.DialIP, u.Hostname()), port))
	if err != nil {
		return nil, err
	}
	wire := &countingConn{Conn: conn}
	conn = wire
	if u.Scheme == "turns" {
		secure := tls.Client(conn, &tls.Config{ServerName: cmp.Or(p.SNI, u.Hostname()), MinVersion: tls.VersionTLS12, RootCAs: probeRoots})
		if err = secure.HandshakeContext(ctx); err != nil {
			conn.Close()
			return nil, err
		}
		conn = secure
	}
	w := &turnWire{conn: conn, wire: wire, stream: network == "tcp", pending: map[string]chan []byte{}, data: make(chan []byte, 64), done: make(chan struct{}), username: p.Username, password: p.Credential, peer: p.Exit, maxData: p.MaxData}
	if w.username == "" {
		if p.Secret == "" {
			return nil, errors.New("turn: no secret or credentials")
		}
		w.username, w.password = turnSecretCredentials(p.Secret, time.Now().Add(time.Hour))
	}
	go w.readLoop()
	ok, allocated := false, false
	defer func() {
		if ok {
			return
		}
		if allocated { // give the allocation back: the relay keeps it for its whole lifetime otherwise
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				w.request(ctx, 4, []turnAttr{{0xd, turnU32(0)}}, true)
				w.close()
			}()
			return
		}
		w.close()
	}()
	attrs := []turnAttr{{0x19, turnU32(17 << 24)}}
	r, err := w.request(ctx, 3, attrs, false)
	if err != nil {
		return nil, err
	}
	a, err := turnAttrs(r)
	if err != nil {
		return nil, err
	}
	code := a[9]
	if binary.BigEndian.Uint16(r) != 0x113 || len(code) < 4 || code[2] != 4 || code[3] != 1 || len(a[0x14]) == 0 || len(a[0x15]) == 0 {
		return nil, errors.New("TURN challenge refused")
	}
	w.realm, w.nonce = string(a[0x14]), string(a[0x15])
	sum := md5.Sum([]byte(w.username + ":" + w.realm + ":" + w.password))
	w.key = sum[:]
	if _, err = w.request(ctx, 3, attrs, true); err != nil {
		return nil, err
	}
	allocated = true
	if err = w.bind(ctx); err != nil {
		return nil, err
	}
	ok = true
	return w, nil
}

// turnSecretCredentials is the shared-secret scheme of coturn: the user name
// is the expiry time and the password an HMAC of it.
func turnSecretCredentials(secret string, expires time.Time) (username, password string) {
	username = strconv.FormatInt(expires.Unix(), 10)
	m := hmac.New(sha1.New, []byte(secret))
	m.Write([]byte(username))
	return username, base64.StdEncoding.EncodeToString(m.Sum(nil))
}
func (w *turnWire) bind(ctx context.Context) error {
	_, err := w.request(ctx, 9, []turnAttr{{0xc, turnU32(0x40000000)}, {0x12, turnPeer(w.peer)}}, true)
	return err
}

// turnARQ carries the record byte stream in authenticated, bounded UDP chunks.
type turnARQ struct {
	conn                           net.Conn
	bridge                         net.Conn
	input                          chan []byte
	done                           chan struct{}
	once                           sync.Once
	nonce, token, sendKey, recvKey []byte
	send                           func([]byte) error
	cleanup                        func()
}

func newTurnARQ(key, nonce, token []byte, client bool, send func([]byte) error) *turnARQ {
	a, b := net.Pipe()
	tx, rx := "pkt-s2c", "pkt-c2s"
	if client {
		tx, rx = rx, tx
	}
	return &turnARQ{conn: a, bridge: b, input: make(chan []byte, 128), done: make(chan struct{}), nonce: bytes.Clone(nonce), token: token, sendKey: wssKey(key, nonce, tx), recvKey: wssKey(key, nonce, rx), send: send}
}
func (a *turnARQ) close() {
	a.once.Do(func() {
		close(a.done)
		a.conn.Close()
		a.bridge.Close()
		if a.cleanup != nil {
			a.cleanup()
		}
	})
}
func (a *turnARQ) valid(b []byte) bool {
	h := 29
	if len(b) > 0 && b[0] == 1 {
		h = 53
	}
	if len(b) < h+16 || len(b) > h+1024+16 || (b[0] != 1 && b[0] != 2) || !bytes.Equal(b[1:17], a.nonce) {
		return false
	}
	m := hmac.New(sha256.New, a.recvKey)
	m.Write(b[:len(b)-16])
	return hmac.Equal(m.Sum(nil)[:16], b[len(b)-16:])
}
func (a *turnARQ) receive(b []byte) {
	select {
	case a.input <- b:
	case <-a.done:
	default:
	}
}
func (a *turnARQ) run() {
	defer a.close()
	chunks := make(chan []byte)
	deliver := make(chan []byte, 64)
	go func() {
		defer a.close()
		for {
			b := make([]byte, 1024)
			n, err := a.bridge.Read(b)
			if err != nil {
				return
			}
			select {
			case chunks <- b[:n]:
			case <-a.done:
				return
			}
		}
	}()
	go func() {
		defer a.close()
		for {
			select {
			case b := <-deliver:
				if _, err := a.bridge.Write(b); err != nil {
					return
				}
			case <-a.done:
				return
			}
		}
	}()
	pending := map[uint32][]byte{}
	received := map[uint32][]byte{}
	var next, ack, base uint32
	last := time.Now()
	sent := time.Time{}
	retry := time.Now()
	backoff := 200 * time.Millisecond
	confirmed := false
	packet := func(seq uint32, payload []byte) error {
		b := []byte{2}
		if a.token != nil && !confirmed {
			b[0] = 1
			b = append(b, a.token...)
		} else {
			b = append(b, a.nonce...)
		}
		b = binary.BigEndian.AppendUint32(b, seq)
		b = binary.BigEndian.AppendUint32(b, ack)
		var mask uint32
		for i := uint32(1); i <= 32; i++ {
			if _, ok := received[ack+i]; ok {
				mask |= 1 << (i - 1)
			}
		}
		b = binary.BigEndian.AppendUint32(b, mask)
		b = append(b, payload...)
		m := hmac.New(sha256.New, a.sendKey)
		m.Write(b)
		b = append(b, m.Sum(nil)[:16]...)
		sent = time.Now()
		return a.send(b)
	}
	// An empty Init authenticates the session before the first record is sent.
	if a.token != nil {
		pending[0] = nil
		next = 1
		if packet(0, nil) != nil {
			return
		}
	}
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		var outgoing <-chan []byte
		if next-base < 32 && next < turnACK {
			outgoing = chunks
		}
		select {
		case payload := <-outgoing:
			pending[next] = payload
			if packet(next, payload) != nil {
				return
			}
			next++
		case b := <-a.input:
			if !a.valid(b) {
				continue
			}
			last = time.Now()
			confirmed = true
			h := 17
			if b[0] == 1 {
				h = 41
			}
			seq := binary.BigEndian.Uint32(b[h:])
			peerAck := binary.BigEndian.Uint32(b[h+4:])
			mask := binary.BigEndian.Uint32(b[h+8:])
			if peerAck > next {
				continue
			}
			if peerAck > base {
				base = peerAck
				backoff = 200 * time.Millisecond
				retry = time.Now()
			}
			for n := range pending {
				if n < peerAck || n > peerAck && n-peerAck <= 32 && mask&(1<<(n-peerAck-1)) != 0 {
					delete(pending, n)
				}
			}
			if seq != turnACK {
				if seq >= ack && seq-ack < 32 {
					if _, ok := received[seq]; !ok {
						received[seq] = bytes.Clone(b[h+12 : len(b)-16])
					}
				}
				for {
					payload, ok := received[ack]
					if !ok {
						break
					}
					if len(payload) > 0 {
						select {
						case deliver <- payload:
						case <-a.done:
							return
						}
					}
					delete(received, ack)
					ack++
				}
				if packet(turnACK, nil) != nil {
					return
				}
			}
		case now := <-tick.C:
			if now.Sub(last) > 45*time.Second {
				return
			}
			if len(pending) > 0 && now.Sub(retry) >= backoff {
				for n, p := range pending {
					if packet(n, p) != nil {
						return
					}
				}
				retry = now
				backoff = min(backoff*2, time.Second)
			} else if now.Sub(sent) >= 15*time.Second {
				if packet(turnACK, nil) != nil {
					return
				}
			}
		case <-a.done:
			return
		}
	}
}

// NewTURNClient takes the exit_pub of the route like every client constructor.
// turn-v1 cannot use one, so it must be nil.
func NewTURNClient(p links.TURNParams, exitKey links.ExitKey) (*WSSClient, error) {
	if exitKey != nil {
		return nil, errors.New("turn-v1 does not support an exit key")
	}
	r := links.Route{ID: "turn", Type: "turn", Wire: "turn-v1", Params: map[string]any{"relay": p.Relay, "exit": p.Exit, "key": p.Key, "secret": p.Secret, "username": p.Username, "credential": p.Credential, "dial_ip": p.DialIP, "sni": p.SNI}}
	if _, err := links.ValidateRoute(r); err != nil {
		return nil, err
	}
	c, err := NewWSSClient(links.WSSParams{Endpoint: "wss://example.org/", Key: p.Key}, nil)
	if err != nil {
		return nil, err
	}
	c.turnMode = true
	c.turnParams = p
	c.params.Key = wssKey(p.Key, nil, "turn-v1")
	return c, nil
}
func (c *WSSClient) dialTURNSession(ctx context.Context) (*wssSession, error) {
	ctx, cancel := context.WithCancel(ctx)
	stopClient := context.AfterFunc(c.life, cancel)
	defer func() { stopClient(); cancel() }()
	w, err := openTURN(ctx, c.turnParams)
	if err != nil {
		return nil, err
	}
	token, nonce := wssToken(c.params.Key, time.Now())
	raw, _ := base64.RawURLEncoding.DecodeString(token)
	a := newTurnARQ(c.params.Key, nonce, raw, true, w.send)
	a.cleanup = w.close
	s := newWSSSession(c.life, nil, &wssRecords{conn: a.conn, seal: wssAEAD(wssKey(c.params.Key, nonce, "c2s"))}, 1, nil, c.forget)
	s.wire = w.wire
	stop := context.AfterFunc(s.life, a.close)
	go func() {
		defer stop()
		defer a.close()
		for {
			select {
			case b := <-w.data:
				a.receive(b)
			case <-w.done:
				return
			case <-a.done:
				return
			case <-s.life.Done():
				return
			}
		}
	}()
	go func() {
		defer a.close()
		ticker := time.NewTicker(4 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				refresh, cancel := context.WithTimeout(s.life, 10*time.Second)
				_, err := w.request(refresh, 4, []turnAttr{{0xd, turnU32(600)}}, true)
				if err == nil {
					err = w.bind(refresh)
				}
				cancel()
				if err != nil {
					return
				}
			case <-w.done:
				return
			case <-a.done:
				return
			case <-s.life.Done():
				return
			}
		}
	}()
	go a.run()
	go s.run(func() error {
		salt := make([]byte, 16)
		if _, err := io.ReadFull(a.conn, salt); err != nil {
			return err
		}
		s.rec.open = wssAEAD(wssKey(c.params.Key, slices.Concat(nonce, salt), "s2c"))
		return nil
	})
	select {
	case <-s.ready:
		return s, nil
	case <-s.done:
		return nil, errors.New("TURN session refused")
	case <-ctx.Done():
		s.fail(ctx.Err())
		return nil, ctx.Err()
	}
}

// TURNExit serves turn-v1 and turn-v2 packets. Dial must enforce the
// destination policy. turn-v1 sessions are single-address ARQ sessions;
// turn-v2 sessions are multipath sessions (see turn_v2_exit.go) and share the
// socket, the key and the session cap with turn-v1.
type TURNExit struct {
	v2       *turnExitV2
	key      []byte
	keyed    *handshake.Responder   // nil without an exit key
	answered map[[16]byte]time.Time // handshake requests answered, until they expire
	// requestWait is how long a session that starts with a request may take
	// to send it and its first record: as long as the client allows, since
	// that is about two round trips through the relay.
	requestWait                           time.Duration
	required                              bool // only sessions with the exit key are served
	sessionsV1, sessionsV2, sessionsKeyed atomic.Uint64
	dial                                  func(string, uint16) (net.Conn, byte)
	mu                                    sync.Mutex
	sessions                              map[string]*turnExitSession
	used                                  map[string]time.Time
	conn                                  net.PacketConn
	conns                                 []net.PacketConn // ServeV2 sockets
	closed                                bool
}
type turnExitSession struct {
	arq  *turnARQ
	addr net.Addr
}

// NewTURNExit takes the exit's own keys: none, one, or two while a key is
// being replaced. turn-v2 clients with and without an exit key are served; turn-v1
// has no use for one.
func NewTURNExit(key []byte, exitKeys []handshake.PrivateKey, dial func(string, uint16) (net.Conn, byte)) (*TURNExit, error) {
	if len(key) != 32 || dial == nil {
		return nil, errors.New("invalid TURN exit configuration")
	}
	e := &TURNExit{v2: newTURNExitV2(key), key: wssKey(key, nil, "turn-v1"), dial: dial, sessions: map[string]*turnExitSession{}, used: map[string]time.Time{}, answered: map[[16]byte]time.Time{}, requestWait: handshakeTimeout}
	if len(exitKeys) > 0 {
		var err error
		if e.keyed, err = handshake.NewResponder(key, handshake.TURN, exitKeys...); err != nil {
			return nil, err
		}
		e.v2.keyed = true
	}
	return e, nil
}

// TURNExitSessions counts the sessions a TURN exit has started, by protocol:
// turn-v1, turn-v2 without the exit key and turn-v2 with it.
type TURNExitSessions struct{ V1, V2, V2Keyed uint64 }

// Sessions returns the counts since the exit was made.
func (e *TURNExit) Sessions() TURNExitSessions {
	return TURNExitSessions{V1: e.sessionsV1.Load(), V2: e.sessionsV2.Load(), V2Keyed: e.sessionsKeyed.Load()}
}

// RequireExitKey refuses clients that do not use the exit key, turn-v1 ones
// included. Call it before Serve.
func (e *TURNExit) RequireExitKey() error {
	if e.keyed == nil {
		return errNoExitKey
	}
	e.required = true
	return nil
}

func (e *TURNExit) Close() error {
	e.mu.Lock()
	e.closed = true
	conn := e.conn
	extra := e.conns
	all := make([]*turnARQ, 0, len(e.sessions))
	for _, s := range e.sessions {
		all = append(all, s.arq)
	}
	e.mu.Unlock()
	if conn != nil {
		conn.Close()
	}
	for _, c := range extra {
		c.Close()
	}
	e.v2.close()
	for _, a := range all {
		a.close()
	}
	return nil
}

// turnMaxPacket bounds what the exit reads: a turn-v2 packet (at most 1179
// bytes) carries the cloak's 24 or 30 (plus up to 48 of padding) on top.
const turnMaxPacket = 1300

// Serve reads turn-v1 and turn-v2 packets from conn until it fails.
func (e *TURNExit) Serve(conn net.PacketConn) error {
	e.mu.Lock()
	if e.closed || e.conn != nil {
		e.mu.Unlock()
		return net.ErrClosed
	}
	e.conn = conn
	e.mu.Unlock()
	defer e.Close()
	return e.read(conn, true)
}

// ServeV2 reads only turn-v2 packets from conn, a second socket for the v2
// listener address (see passage-turn-exit). It returns when conn fails.
func (e *TURNExit) ServeV2(conn net.PacketConn) error {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return net.ErrClosed
	}
	e.conns = append(e.conns, conn)
	e.mu.Unlock()
	return e.read(conn, false)
}

func (e *TURNExit) read(conn net.PacketConn, v1 bool) error {
	if err := e.v2.start(e); err != nil {
		return err
	}
	for {
		b := make([]byte, turnMaxPacket+1)
		n, addr, err := conn.ReadFrom(b)
		if err != nil {
			return err
		}
		if n > turnMaxPacket || n < 45 {
			continue
		}
		b = b[:n]
		if e.v2.handles(b) {
			e.v2.packet(b, addr, conn)
		} else if v1 && !e.required && n <= 1200 {
			e.packet(b, addr)
		}
	}
}
func (e *TURNExit) packet(b []byte, addr net.Addr) {
	if b[0] != 1 && b[0] != 2 {
		return
	}
	nonce := b[1:17]
	id := string(nonce)
	e.mu.Lock()
	entry := e.sessions[id]
	if entry == nil {
		if b[0] != 1 || len(b) < 69 || e.closed {
			e.mu.Unlock()
			return
		}
		raw := b[1:41]
		sent := time.Unix(int64(binary.BigEndian.Uint64(raw[16:24])), 0)
		m := hmac.New(sha256.New, wssKey(e.key, nil, "auth"))
		m.Write(raw[:24])
		if time.Since(sent).Abs() > 5*time.Minute || !hmac.Equal(m.Sum(nil)[:16], raw[24:]) {
			e.mu.Unlock()
			return
		}
		for k, t := range e.used {
			if time.Now().After(t) {
				delete(e.used, k)
			}
		}
		if _, ok := e.used[id]; ok || len(e.sessions) >= 128 || len(e.used) >= 4096 {
			e.mu.Unlock()
			return
		}
		entry = &turnExitSession{addr: addr}
		a := newTurnARQ(e.key, nonce, nil, false, func(data []byte) error {
			e.mu.Lock()
			peer := entry.addr
			e.mu.Unlock()
			_, err := e.conn.WriteTo(data, peer)
			return err
		})
		entry.arq = a
		if !a.valid(b) {
			e.mu.Unlock()
			a.close()
			return
		}
		e.sessions[id] = entry
		e.used[id] = sent.Add(5 * time.Minute)
		e.sessionsV1.Add(1)
		a.cleanup = func() { e.mu.Lock(); delete(e.sessions, id); e.mu.Unlock() }
		go a.run()
		go e.session(a)
	}
	if entry.arq.valid(b) {
		entry.addr = addr
		entry.arq.receive(b)
	}
	e.mu.Unlock()
}
func (e *TURNExit) session(a *turnARQ) { e.records(a.conn, a.close, e.key, a.nonce, 32) }

// records runs the record layer of one session over conn; closer ends the
// transport when the session ends.
func (e *TURNExit) records(conn net.Conn, closer func(), key, nonce []byte, streams int) {
	salt := make([]byte, wssSalt)
	rand.Read(salt)
	rec := &wssRecords{conn: conn, open: wssAEAD(wssKey(key, nonce, "c2s")), seal: wssAEAD(wssKey(key, slices.Concat(nonce, salt), "s2c"))}
	e.serveRecords(rec, closer, salt, streams, nil)
}

// serveRecords sends first, then runs the session over rec. heard, unless nil,
// is called once the client's first record is in.
func (e *TURNExit) serveRecords(rec *wssRecords, closer func(), first []byte, streams int, heard func()) {
	defer closer()
	conn := rec.conn
	s := newWSSSession(context.Background(), nil, rec, streams, e.dial, nil)
	stop := context.AfterFunc(s.life, closer)
	defer stop()
	defer s.fail(net.ErrClosed)
	if _, err := conn.Write(first); err != nil {
		return
	}
	if err := s.send(frameHello, 0, []byte{byte(streams >> 8), byte(streams)}); err != nil {
		return
	}
	s.run(func() error {
		frame, err := rec.read()
		if err != nil {
			return err
		}
		if heard != nil {
			heard()
			heard = nil
		}
		return s.handle(frame)
	})
}
