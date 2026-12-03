package tunnel

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"

	links "github.com/mrgluek/passage-link/link"
	"github.com/skip2/go-qrcode"
)

// ErrNoInvite means the subscription was added before invites were kept.
var ErrNoInvite = errors.New("no invite stored")

// Share is what the share screens show: the original invite and its QR rows.
type Share struct {
	Invite string `json:"invite"`
	// QR holds one string of 0 and 1 per row, without a quiet zone. It is
	// empty when the invite is too long for a code.
	QR []string `json:"qr,omitempty"`
}

// storedInvite keeps only text that still decodes to this subscription: an
// invite is signed by its author and cannot be rebuilt from stored fields.
func storedInvite(text string, id string, signer []byte) string {
	text = strings.TrimSpace(text)
	if !strings.HasPrefix(text, "passage:") && !strings.HasPrefix(text, "https:") {
		return ""
	}
	trusted, err := authorKeys()
	if err != nil {
		return ""
	}
	d, err := links.DecodeInvite([]byte(text), trusted)
	if err != nil || hex.EncodeToString(d.Invite.ID) != id || !bytes.Equal(d.Invite.Signer, signer) {
		return ""
	}
	return text
}

// ShareSubscription returns the original invite of a subscription.
func ShareSubscription(cfg Config, id string) (Share, error) {
	for _, sub := range cfg.Subscriptions {
		if sub.ID != id {
			continue
		}
		if sub.Closed {
			return Share{}, errors.New("closed")
		}
		text := storedInvite(sub.Invite, sub.ID, sub.Signer)
		if text == "" {
			return Share{}, ErrNoInvite
		}
		return Share{Invite: text, QR: qrRows(text)}, nil
	}
	return Share{}, errors.New("unknown subscription")
}

func qrRows(text string) []string {
	q, err := qrcode.New(text, qrcode.Low)
	if err != nil {
		return nil
	}
	q.DisableBorder = true
	bits := q.Bitmap()
	rows := make([]string, len(bits))
	for i, row := range bits {
		b := make([]byte, len(row))
		for j, on := range row {
			b[j] = '0'
			if on {
				b[j] = '1'
			}
		}
		rows[i] = string(b)
	}
	return rows
}

// CanShare reports whether the subscription has a usable stored invite.
func (s Subscription) CanShare() bool {
	return !s.Closed && storedInvite(s.Invite, s.ID, s.Signer) != ""
}
