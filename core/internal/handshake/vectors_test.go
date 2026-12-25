package handshake

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"testing"
	"time"
)

// Run "go test -run Vectors -update" after an intended protocol change.
var update = flag.Bool("update", false, "rewrite testdata/vectors.json")

const vectorFile = "testdata/vectors.json"

// Byte values are hex. The first group of fields is the input of a handshake,
// the second what it must produce.
type vector struct {
	Name                   string    `json:"name"`
	Suite                  int       `json:"suite"`
	Transport              Transport `json:"transport"`
	Context                string    `json:"context"`
	Extension              string    `json:"extension"`
	Time                   int64     `json:"time"`
	RouteKey               string    `json:"route_key"`
	ExitPrivate            string    `json:"exit_private"`
	ClientEphemeralPrivate string    `json:"client_ephemeral_private"`
	ExitEphemeralPrivate   string    `json:"exit_ephemeral_private"`

	ExitPublic   string `json:"exit_public"`
	Prologue     string `json:"prologue"`
	PSK          string `json:"psk"`
	MAC1Key      string `json:"mac1_key"`
	Request      string `json:"request"`
	Response     string `json:"response"`
	ClientToExit string `json:"client_to_exit"`
	ExitToClient string `json:"exit_to_client"`
}

func vectorInputs() []vector {
	input := func(name string, transport Transport, context, extension []byte, seed byte) vector {
		return vector{
			Name: name, Suite: Suite, Transport: transport,
			Context: hex.EncodeToString(context), Extension: hex.EncodeToString(extension),
			Time:                   testTime.Unix(),
			RouteKey:               hex.EncodeToString(testBytes(seed, KeySize)),
			ExitPrivate:            hex.EncodeToString(testBytes(seed+32, KeySize)),
			ClientEphemeralPrivate: hex.EncodeToString(testBytes(seed+64, KeySize)),
			ExitEphemeralPrivate:   hex.EncodeToString(testBytes(seed+96, KeySize)),
		}
	}
	return []vector{
		input("wss", WSS, nil, nil, 1),
		input("http with extension", HTTP, nil, testBytes(10, 7), 11),
		input("turn with context and longest extension", TURN, testBytes(20, 16), testBytes(30, MaxExtension), 21),
	}
}

func compute(t *testing.T, v vector) vector {
	t.Helper()
	b := func(s string) []byte {
		raw, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	exit, err := NewPrivateKey(b(v.ExitPrivate))
	if err != nil {
		t.Fatal(err)
	}
	route, now := b(v.RouteKey), time.Unix(v.Time, 0)
	client, request, err := start(route, exit.Public(), v.Transport, b(v.Context), b(v.Extension), now, bytes.NewReader(b(v.ClientEphemeralPrivate)))
	if err != nil {
		t.Fatal(err)
	}
	responder, err := NewResponder(route, v.Transport, exit)
	if err != nil {
		t.Fatal(err)
	}
	responder.random = bytes.NewReader(b(v.ExitEphemeralPrivate))
	got, err := responder.Accept(request, b(v.Context), now)
	if err != nil {
		t.Fatal(err)
	}
	response, exitKeys, err := got.Reply()
	if err != nil {
		t.Fatal(err)
	}
	clientKeys, err := client.Finish(response)
	if err != nil {
		t.Fatal(err)
	}
	if clientKeys != exitKeys {
		t.Fatal("session keys do not match")
	}
	public := exit.Public()
	v.ExitPublic = hex.EncodeToString(public[:])
	v.Prologue = hex.EncodeToString(prologue(v.Transport, b(v.Context)))
	v.PSK = hex.EncodeToString(psk(route))
	v.MAC1Key = hex.EncodeToString(mac1Key(route, public))
	v.Request = hex.EncodeToString(request)
	v.Response = hex.EncodeToString(response)
	v.ClientToExit = hex.EncodeToString(clientKeys.ClientToExit[:])
	v.ExitToClient = hex.EncodeToString(clientKeys.ExitToClient[:])
	return v
}

func TestVectors(t *testing.T) {
	var vectors []vector
	for _, v := range vectorInputs() {
		vectors = append(vectors, compute(t, v))
	}
	got, err := json.MarshalIndent(vectors, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	if *update {
		if err := os.WriteFile(vectorFile, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(vectorFile)
	if err != nil {
		t.Fatal(err)
	}
	// A Windows checkout may have changed the line endings.
	if !bytes.Equal(bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n")), got) {
		t.Fatalf("%s does not match the implementation", vectorFile)
	}
}
