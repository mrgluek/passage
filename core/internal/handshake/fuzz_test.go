package handshake

import (
	"bytes"
	"testing"
)

// FuzzRequest parses arbitrary input, and the same input with a good mac1 so
// that it also reaches the Noise message.
func FuzzRequest(f *testing.F) {
	exit := testKey(f, 33)
	responder := testResponder(f, WSS, exit)
	for _, extension := range [][]byte{nil, testBytes(3, MaxExtension)} {
		_, request := testStart(f, exit.Public(), WSS, nil, extension)
		f.Add(request)
	}
	f.Add([]byte{})
	f.Add([]byte{Suite, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, data []byte) {
		if request, err := ReadRequest(bytes.NewReader(data)); err == nil {
			if len(request) < MinRequest || len(request) > MaxRequest || !bytes.HasPrefix(data, request) {
				t.Fatalf("read %x from %x", request, data)
			}
		}
		check := func(request []byte) {
			got, err := responder.Accept(request, nil, testTime)
			if (got == nil) == (err == nil) {
				t.Fatalf("request %v, error %v", got, err)
			}
			if err == nil && len(got.Extension) > MaxExtension {
				t.Fatalf("extension of %d bytes", len(got.Extension))
			}
		}
		check(data)
		if len(data) >= macSize {
			check(remac(data, exit.Public()))
		}
	})
}

func FuzzResponse(f *testing.F) {
	exit := testKey(f, 33)
	f.Add(testBytes(1, ResponseSize))
	f.Add(make([]byte, ResponseSize))
	f.Fuzz(func(t *testing.T, data []byte) {
		client, _ := testStart(t, exit.Public(), WSS, nil, nil)
		if _, err := client.Finish(data); err == nil {
			t.Fatalf("accepted %x", data)
		}
	})
}

func FuzzParseKey(f *testing.F) {
	f.Add(testKey(f, 33).Encode())
	f.Add("")
	f.Fuzz(func(t *testing.T, text string) {
		if k, err := ParsePublicKey(text); err == nil && k.String() != text {
			t.Fatalf("public key %q is not canonical", text)
		}
		if k, err := ParsePrivateKey(text); err == nil && k.Encode() != text {
			t.Fatalf("private key %q is not canonical", text)
		}
	})
}
