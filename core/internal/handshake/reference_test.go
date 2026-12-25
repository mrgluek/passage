package handshake

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"os"
	"strings"
	"testing"

	"github.com/flynn/noise"
)

// TestNoiseReference runs published Noise vectors through the same setup the
// package uses, down to which session key belongs to which direction.
func TestNoiseReference(t *testing.T) {
	data, err := os.ReadFile("testdata/noise_nkpsk0.txt")
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for block := range strings.SplitSeq(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n\n") {
		fields := map[string][]byte{}
		for line := range strings.SplitSeq(block, "\n") {
			key, value, ok := strings.Cut(line, "=")
			if !ok || key == "handshake" {
				continue
			}
			if fields[key], err = hex.DecodeString(value); err != nil {
				t.Fatal(err)
			}
		}
		if len(fields) == 0 {
			continue
		}
		count++
		checkReference(t, fields)
	}
	if count != 4 {
		t.Fatalf("%d reference vectors", count)
	}
}

func checkReference(t *testing.T, v map[string][]byte) {
	t.Helper()
	exit, err := NewPrivateKey(v["resp_static"])
	if err != nil {
		t.Fatal(err)
	}
	public := exit.Public()
	state := func(c noise.Config, ephemeral string) *noise.HandshakeState {
		c.Random = bytes.NewReader(v[ephemeral])
		s, err := newState(c, v["preshared_key"], v["prologue"])
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	client := state(noise.Config{Initiator: true, PeerStatic: public[:]}, "gen_init_ephemeral")
	pair := exit.pair()
	server := state(noise.Config{StaticKeypair: noise.DHKey{Private: pair.private[:], Public: pair.public[:]}}, "gen_resp_ephemeral")

	first, _, _, err := client.WriteMessage(nil, v["msg_0_payload"])
	if err != nil || !bytes.Equal(first, v["msg_0_ciphertext"]) {
		t.Fatalf("first message %x: %v", first, err)
	}
	if _, _, _, err := server.ReadMessage(nil, first); err != nil {
		t.Fatal(err)
	}
	second, c2e, e2c, err := server.WriteMessage(nil, v["msg_1_payload"])
	if err != nil || !bytes.Equal(second, v["msg_1_ciphertext"]) {
		t.Fatalf("second message %x: %v", second, err)
	}
	exitKeys := newKeys(c2e, e2c)
	_, c2e, e2c, err = client.ReadMessage(nil, second)
	if err != nil {
		t.Fatal(err)
	}
	keys := newKeys(c2e, e2c)
	if keys != exitKeys {
		t.Fatal("session keys do not match")
	}
	// The third vector message goes from the client, the fourth from the exit.
	for message, key := range map[string][KeySize]byte{"msg_2": keys.ClientToExit, "msg_3": keys.ExitToClient} {
		got := testAEAD(t, key[:]).Seal(nil, make([]byte, 12), v[message+"_payload"], nil)
		if len(v[message+"_payload"]) == 0 || !bytes.Equal(got, v[message+"_ciphertext"]) {
			t.Fatalf("%s: %x", message, got)
		}
	}
}

func testAEAD(t *testing.T, key []byte) cipher.AEAD {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	return aead
}
