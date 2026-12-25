package handshake

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
)

// KeySize is the size of route keys, exit keys and session keys.
const KeySize = 32

// ErrKey is a key of the wrong size or encoding.
var ErrKey = errors.New("handshake: invalid key")

// PublicKey is an exit's X25519 public key.
type PublicKey [KeySize]byte

// PrivateKey is an exit's X25519 key pair. Compare keys by Public.
type PrivateKey struct {
	pair secret[*keyPair]
}

type keyPair struct {
	private, public [KeySize]byte
}

// secret holds what must stay out of logs. fmt prints a func as an address,
// with every verb and also in unexported fields, where it calls no methods.
type secret[T any] func() T

func hide[T any](value T) secret[T] { return func() T { return value } }

// GenerateKey makes a new exit key.
func GenerateKey() (PrivateKey, error) {
	raw := make([]byte, KeySize)
	rand.Read(raw)
	// X25519 ignores the top bit and no public key has it, so a private key
	// pasted as a public one is always refused.
	raw[KeySize-1] |= 0x80
	return NewPrivateKey(raw)
}

// NewPrivateKey takes the 32 bytes of a private key. All zeros, as in a blank
// file, is refused.
func NewPrivateKey(raw []byte) (PrivateKey, error) {
	key, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil || [KeySize]byte(raw) == [KeySize]byte{} {
		return PrivateKey{}, ErrKey
	}
	return PrivateKey{pair: hide(&keyPair{private: [KeySize]byte(raw), public: [KeySize]byte(key.PublicKey().Bytes())})}, nil
}

// ParsePrivateKey reads the output of Encode. Surrounding space is an error.
func ParsePrivateKey(text string) (PrivateKey, error) {
	raw, err := decode(text)
	if err != nil {
		return PrivateKey{}, err
	}
	return NewPrivateKey(raw)
}

// ParsePublicKey reads the output of PublicKey.String.
func ParsePublicKey(text string) (PublicKey, error) {
	raw, err := decode(text)
	if err != nil {
		return PublicKey{}, err
	}
	return PublicKey(raw), nil
}

// Public returns the public half, zero for the zero PrivateKey.
func (k PrivateKey) Public() PublicKey {
	if k.pair == nil {
		return PublicKey{}
	}
	return k.pair().public
}

// Encode returns the private key as standard base64, for a key file. It is
// empty for the zero PrivateKey.
func (k PrivateKey) Encode() string {
	if k.pair == nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(k.pair().private[:])
}

// String keeps the key out of logs.
func (k PrivateKey) String() string { return "private key" }

// Check refuses a key with which every exchange would fail.
func (k PublicKey) Check() error {
	public, err := ecdh.X25519().NewPublicKey(k[:])
	if err != nil {
		return ErrKey
	}
	probe, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	if _, err := probe.ECDH(public); err != nil {
		return ErrKey
	}
	return nil
}

// String returns standard base64.
func (k PublicKey) String() string { return base64.StdEncoding.EncodeToString(k[:]) }

// decode accepts only the canonical encoding of KeySize bytes.
func decode(text string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(text)
	if err != nil || len(raw) != KeySize || base64.StdEncoding.EncodeToString(raw) != text {
		return nil, ErrKey
	}
	return raw, nil
}
