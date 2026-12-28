package tunnel

import (
	"encoding/base64"
	"errors"
	"io"
	"slices"
	"time"

	links "github.com/mrgluek/passage-link/link"
	"github.com/mrgluek/passage/core/internal/handshake"
)

// exitPublicKey is the key a client was given, nil for a route without one.
func exitPublicKey(key links.ExitKey) (*handshake.PublicKey, error) {
	if key == nil {
		return nil, nil
	}
	if len(key) != handshake.KeySize {
		return nil, errors.New("invalid exit key")
	}
	public := handshake.PublicKey(key)
	if err := public.Check(); err != nil {
		return nil, errors.New("invalid exit key")
	}
	return &public, nil
}

// authenticate returns the token of one new session and the step that reads
// what the exit sends before its first record and keys rec. With an exit key,
// rec has no keys until the exit has proved that it holds the private half.
func (c *WSSClient) authenticate(transport handshake.Transport, rec *wssRecords) (string, func() error, error) {
	if c.exit == nil {
		token, nonce := wssToken(c.params.Key, time.Now())
		rec.seal = wssAEAD(wssKey(c.params.Key, nonce, "c2s"))
		return token, func() error {
			salt := make([]byte, wssSalt)
			if _, err := io.ReadFull(rec.conn, salt); err != nil {
				return err
			}
			rec.open = wssAEAD(wssKey(c.params.Key, slices.Concat(nonce, salt), "s2c"))
			return nil
		}, nil
	}
	pending, request, err := handshake.Start(c.routeKey, *c.exit, transport, nil, nil, time.Now())
	if err != nil {
		return "", nil, err
	}
	return base64.RawURLEncoding.EncodeToString(request), func() error { return finishExchange(pending, rec) }, nil
}

// finishExchange reads the exit's response and keys rec.
func finishExchange(pending *handshake.Initiator, rec *wssRecords) error {
	response := make([]byte, handshake.ResponseSize)
	if _, err := io.ReadFull(rec.conn, response); err != nil {
		return err
	}
	keys, err := pending.Finish(response)
	if err != nil {
		return err
	}
	rec.seal, rec.open = wssAEAD(keys.ClientToExit[:]), wssAEAD(keys.ExitToClient[:])
	return nil
}
