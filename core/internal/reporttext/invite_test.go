package reporttext

import (
	"bytes"
	"crypto/ed25519"
	"strings"
	"testing"

	links "github.com/mrgluek/passage-link/link"
)

// An invite carries the subscription's read key: it must never reach a report.
func TestRedactRemovesInvite(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(nil)
	raw, err := links.EncodeInvite(links.Invite{V: 2, Kind: "sub", ID: bytes.Repeat([]byte{1}, 16), Name: "Example", Sources: []string{"https://example.org/sub"}, ReadKey: bytes.Repeat([]byte{3}, 32), Required: []string{"sub"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	for _, web := range []string{"", "https://example.org/join"} {
		invite, err := links.InviteURI(raw, web)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range []string{
			"invite " + invite,
			"share failed: " + invite + " (retry)",
			"invite=" + invite,
			`{"invite":"` + invite + `"}`,
			invite,
		} {
			got := Redact(line)
			// The long encoded part is what carries the key.
			body := invite[strings.Index(invite, ":")+1:]
			if len(body) > 40 {
				body = body[len(body)-40:]
			}
			if strings.Contains(got, body) {
				t.Errorf("web %q: %q keeps the invite: %q", web, line, got)
			}
		}
	}
}

// Not every invite is a link: a bare field in a log line or JSON must go too.
func TestRedactRemovesBareInviteFields(t *testing.T) {
	for _, line := range []string{
		"invite=v2.examplepayload0123456789",
		`{"invite":"v2.examplepayload0123456789"}`,
		"invite: v2.examplepayload0123456789",
	} {
		got := Redact(line)
		if strings.Contains(got, "examplepayload") || !strings.Contains(got, "[redacted]") {
			t.Errorf("%q -> %q", line, got)
		}
	}
}
