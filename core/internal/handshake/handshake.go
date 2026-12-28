// Package handshake agrees session keys between a client and an exit with
// Noise_NKpsk0_25519_AESGCM_SHA256. The client knows the exit's public key; the
// 32-byte route key admits the client.
//
// Wire format, integers big endian:
//
//	request  = suite(1) || n(2) || noise message 1 (n) || mac1(16)
//	payload  = unix seconds(8) || extension(0..64)
//	mac1     = HMAC-SHA256(mac1 key, suite || n || noise message 1)[:16]
//	response = noise message 2, empty payload (48)
//
//	mac1 key = HKDF-SHA256(route key, salt = exit public key, "passage handshake v1 mac1")
//	psk      = HKDF-SHA256(route key, no salt, "passage handshake v1 psk")
//	prologue = "passage handshake v1" || 0 || transport || 0 || suite(1) || context
//
// A request is self-delimiting and may arrive in several pieces. The length of a
// response is fixed by the suite.
//
// The extension is reserved: clients send it empty and an exit ignores what it
// does not know. The first message has no forward secrecy and may be sent
// again by others, so the extension must not carry tokens or secrets.
package handshake

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/flynn/noise"
)

// Suite is the algorithm suite of this version.
const Suite = 1

// Transport is the carrier of a handshake. A message made for one transport is
// not accepted on another.
type Transport string

const (
	TURN Transport = "turn"
	WSS  Transport = "wss"
	HTTP Transport = "http"
)

const (
	// MaxExtension bounds the client's extra data in a request.
	MaxExtension = 64
	// MaxContext bounds the value both sides bind to a handshake without
	// sending it, such as a session ID.
	MaxContext = 64
	// MaxSkew is how far the time in a request may be from the exit's.
	MaxSkew = 5 * time.Minute

	MinRequest   = headerSize + minMessage + macSize
	MaxRequest   = headerSize + maxMessage + macSize
	ResponseSize = KeySize + tagSize

	headerSize = 3
	tagSize    = 16
	macSize    = 16
	timeSize   = 8
	maxStale   = 1024
	minMessage = KeySize + timeSize + tagSize
	maxMessage = minMessage + MaxExtension

	label = "passage handshake v1"
)

var (
	// ErrMessage is a message with a wrong suite or length.
	ErrMessage = errors.New("handshake: malformed message")
	// ErrMAC is a request made with another route key or for another exit key.
	ErrMAC = errors.New("handshake: unknown request")
	// ErrAuth is a message that does not authenticate.
	ErrAuth = errors.New("handshake: authentication failed")
	// ErrTime is a request outside MaxSkew.
	ErrTime = errors.New("handshake: request time out of range")
)

// dh is a variable so that tests can count the operations.
var dh = noise.DH25519

// Keys are the record keys of one session, for AES-256-GCM. They print and
// marshal as a placeholder, but fmt cannot do that through an unexported field:
// do not keep Keys, or a pointer to them, in one.
type Keys struct {
	ClientToExit [KeySize]byte
	ExitToClient [KeySize]byte
}

const keysText = "session keys"

// Format keeps the keys out of logs, for every verb.
func (Keys) Format(s fmt.State, _ rune) { io.WriteString(s, keysText) }

// MarshalJSON keeps the keys out of structured logs.
func (Keys) MarshalJSON() ([]byte, error) { return []byte(`"` + keysText + `"`), nil }

func newKeys(c2e, e2c *noise.CipherState) Keys {
	return Keys{ClientToExit: c2e.UnsafeKey(), ExitToClient: e2c.UnsafeKey()}
}

// Initiator is a client's handshake that waits for the response.
type Initiator struct {
	state secret[*noise.HandshakeState]
}

// Start returns a request for the exit. Context may be empty; extension is
// reserved and should be.
func Start(routeKey []byte, exit PublicKey, transport Transport, context, extension []byte, now time.Time) (*Initiator, []byte, error) {
	return start(routeKey, exit, transport, context, extension, now, nil)
}

// A nil random means crypto/rand.
func start(routeKey []byte, exit PublicKey, transport Transport, context, extension []byte, now time.Time, random io.Reader) (*Initiator, []byte, error) {
	if err := checkConfig(routeKey, transport); err != nil {
		return nil, nil, err
	}
	if len(context) > MaxContext || len(extension) > MaxExtension {
		return nil, nil, errors.New("handshake: context or extension is too long")
	}
	state, err := newState(noise.Config{
		Initiator:  true,
		Random:     random,
		PeerStatic: slices.Clone(exit[:]),
	}, psk(routeKey), prologue(transport, context))
	if err != nil {
		return nil, nil, err
	}
	payload := binary.BigEndian.AppendUint64(nil, uint64(now.Unix()))
	payload = append(payload, extension...)
	request := []byte{Suite}
	request = binary.BigEndian.AppendUint16(request, uint16(KeySize+len(payload)+tagSize))
	request, _, _, err = state.WriteMessage(request, payload)
	if err != nil {
		return nil, nil, fmt.Errorf("handshake: %w", err)
	}
	request = append(request, mac1(mac1Key(routeKey, exit), request)...)
	return &Initiator{state: hide(state)}, request, nil
}

// Finish checks the exit's response and returns the session keys. It works
// once: after an error, start again.
func (i *Initiator) Finish(response []byte) (Keys, error) {
	if i.state == nil {
		return Keys{}, errors.New("handshake: already finished")
	}
	state := i.state()
	i.state = nil
	if len(response) != ResponseSize {
		return Keys{}, ErrMessage
	}
	_, c2e, e2c, err := state.ReadMessage(nil, response)
	if err != nil {
		return Keys{}, ErrAuth
	}
	return newKeys(c2e, e2c), nil
}

// Responder is an exit's side. It is safe for concurrent use.
type Responder struct {
	routeKey  secret[[]byte]
	transport Transport
	keys      secret[[]responderKey]
	random    io.Reader
	stale     *staleRequests
}

// staleRequests remembers the times of requests found outside MaxSkew, so that
// sending one again costs no X25519. It is bounded and may forget.
type staleRequests struct {
	mu   sync.Mutex
	sent map[[macSize]byte]uint64
}

func (s *staleRequests) get(id [macSize]byte) (uint64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sent, ok := s.sent[id]
	return sent, ok
}

func (s *staleRequests) add(id [macSize]byte, sent uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sent == nil || len(s.sent) >= maxStale {
		s.sent = map[[macSize]byte]uint64{}
	}
	s.sent[id] = sent
}

func inWindow(sent uint64, now time.Time) bool {
	unix, skew := uint64(now.Unix()), uint64(MaxSkew/time.Second)
	return sent >= unix-skew && sent <= unix+skew
}

type responderKey struct {
	private PrivateKey
	mac     []byte
}

// NewResponder takes one exit key, or two while a key is being replaced.
func NewResponder(routeKey []byte, transport Transport, keys ...PrivateKey) (*Responder, error) {
	if err := checkConfig(routeKey, transport); err != nil {
		return nil, err
	}
	if len(keys) < 1 || len(keys) > 2 {
		return nil, errors.New("handshake: an exit needs one or two keys")
	}
	var own []responderKey
	for _, key := range keys {
		if key.pair == nil {
			return nil, ErrKey
		}
		own = append(own, responderKey{private: key, mac: mac1Key(routeKey, key.Public())})
	}
	return &Responder{routeKey: hide(slices.Clone(routeKey)), transport: transport, keys: hide(own), stale: &staleRequests{}}, nil
}

// ReadRequest reads exactly one request from a stream. The result still has to
// pass Accept.
func ReadRequest(r io.Reader) ([]byte, error) {
	header := make([]byte, headerSize)
	if _, err := io.ReadFull(r, header); err != nil {
		return nil, err
	}
	n, err := messageSize(header)
	if err != nil {
		return nil, err
	}
	request := append(header, make([]byte, n+macSize)...)
	if _, err := io.ReadFull(r, request[headerSize:]); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return request, nil
}

func messageSize(header []byte) (int, error) {
	n := int(binary.BigEndian.Uint16(header[1:headerSize]))
	if header[0] != Suite || n < minMessage || n > maxMessage {
		return 0, ErrMessage
	}
	return n, nil
}

// Request is an authenticated request that has not been answered. Accept does
// not know which requests were answered, so the caller keeps a table of IDs:
//
//   - before Accept, drop a request whose RequestID is in the table, which
//     spares the X25519;
//   - after Accept, check and add ID in one locked step, before Reply;
//   - keep the ID until Expires.
type Request struct {
	ID        [macSize]byte
	Time      time.Time
	Expires   time.Time // from here on Accept rejects the request
	Extension []byte

	state secret[*noise.HandshakeState]
}

// RequestID returns the ID that Accept would give a request. It checks the form
// only, so it is good for looking up a table and not for adding to one.
func RequestID(request []byte) ([macSize]byte, error) {
	if err := checkRequest(request); err != nil {
		return [macSize]byte{}, err
	}
	return [macSize]byte(request[len(request)-macSize:]), nil
}

func checkRequest(request []byte) error {
	if len(request) < MinRequest || len(request) > MaxRequest {
		return ErrMessage
	}
	n, err := messageSize(request)
	if err != nil || len(request) != headerSize+n+macSize {
		return ErrMessage
	}
	return nil
}

// Accept checks a request. No X25519 operation runs before its mac1 is known to
// be good.
func (r *Responder) Accept(request, context []byte, now time.Time) (*Request, error) {
	if len(context) > MaxContext {
		return nil, errors.New("handshake: context is too long")
	}
	if err := checkRequest(request); err != nil {
		return nil, err
	}
	signed, mac := request[:len(request)-macSize], request[len(request)-macSize:]
	keys := r.keys()
	index := slices.IndexFunc(keys, func(k responderKey) bool { return hmac.Equal(mac1(k.mac, signed), mac) })
	if index < 0 {
		return nil, ErrMAC
	}
	id := [macSize]byte(mac)
	if sent, ok := r.stale.get(id); ok && !inWindow(sent, now) {
		return nil, ErrTime
	}
	pair := keys[index].private.pair()
	state, err := newState(noise.Config{
		Random:        r.random,
		StaticKeypair: noise.DHKey{Private: pair.private[:], Public: pair.public[:]},
	}, psk(r.routeKey()), prologue(r.transport, context))
	if err != nil {
		return nil, err
	}
	payload, _, _, err := state.ReadMessage(nil, signed[headerSize:])
	if err != nil || len(payload) < timeSize {
		return nil, ErrAuth
	}
	sent := binary.BigEndian.Uint64(payload)
	if !inWindow(sent, now) {
		r.stale.add(id, sent)
		return nil, ErrTime
	}
	at := time.Unix(int64(sent), 0)
	return &Request{
		ID:   id,
		Time: at,
		// Times are compared in whole seconds, hence the extra one.
		Expires:   at.Add(MaxSkew + time.Second),
		Extension: payload[timeSize:],
		state:     hide(state),
	}, nil
}

// Reply returns the response and the session keys. It works once.
func (q *Request) Reply() ([]byte, Keys, error) {
	if q.state == nil {
		return nil, Keys{}, errors.New("handshake: already answered")
	}
	state := q.state()
	q.state = nil
	response, c2e, e2c, err := state.WriteMessage(nil, nil)
	if err != nil {
		return nil, Keys{}, fmt.Errorf("handshake: %w", err)
	}
	return response, newKeys(c2e, e2c), nil
}

func checkConfig(routeKey []byte, transport Transport) error {
	if len(routeKey) != KeySize {
		return ErrKey
	}
	if transport != TURN && transport != WSS && transport != HTTP {
		return errors.New("handshake: unknown transport")
	}
	return nil
}

func newState(config noise.Config, psk, prologue []byte) (*noise.HandshakeState, error) {
	config.CipherSuite = noise.NewCipherSuite(dh, noise.CipherAESGCM, noise.HashSHA256)
	config.Pattern = noise.HandshakeNK
	config.Prologue = prologue
	config.PresharedKey = psk
	config.PresharedKeyPlacement = 0
	state, err := noise.NewHandshakeState(config)
	if err != nil {
		return nil, fmt.Errorf("handshake: %w", err)
	}
	return state, nil
}

func prologue(transport Transport, context []byte) []byte {
	p := append([]byte(label), 0)
	p = append(p, transport...)
	p = append(p, 0, Suite)
	return append(p, context...)
}

func psk(routeKey []byte) []byte { return derive(routeKey, nil, label+" psk") }

func mac1Key(routeKey []byte, exit PublicKey) []byte {
	return derive(routeKey, exit[:], label+" mac1")
}

func derive(secret, salt []byte, info string) []byte {
	key, err := hkdf.Key(sha256.New, secret, salt, info, KeySize)
	if err != nil {
		panic(err)
	}
	return key
}

func mac1(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)[:macSize]
}
