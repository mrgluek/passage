package handshake

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/flynn/noise"
)

var testTime = time.Unix(1_800_000_000, 0)

func testBytes(first byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = first + byte(i)
	}
	return b
}

func testKey(t testing.TB, first byte) PrivateKey {
	t.Helper()
	k, err := NewPrivateKey(testBytes(first, KeySize))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func testResponder(t testing.TB, transport Transport, keys ...PrivateKey) *Responder {
	t.Helper()
	r, err := NewResponder(testBytes(1, KeySize), transport, keys...)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func testStart(t testing.TB, exit PublicKey, transport Transport, context, extension []byte) (*Initiator, []byte) {
	t.Helper()
	i, request, err := Start(testBytes(1, KeySize), exit, transport, context, extension, testTime)
	if err != nil {
		t.Fatal(err)
	}
	return i, request
}

// remac gives a changed request a good mac1, to reach the checks behind it.
func remac(request []byte, exit PublicKey) []byte {
	signed := slices.Clone(request[:len(request)-macSize])
	return append(signed, mac1(mac1Key(testBytes(1, KeySize), exit), signed)...)
}

func TestHandshake(t *testing.T) {
	exit := testKey(t, 33)
	for _, transport := range []Transport{TURN, WSS, HTTP} {
		for _, extension := range [][]byte{nil, testBytes(200, 1), testBytes(100, MaxExtension)} {
			context := testBytes(50, 16)
			client, request := testStart(t, exit.Public(), transport, context, extension)
			if want := MinRequest + len(extension); len(request) != want {
				t.Fatalf("request is %d bytes, want %d", len(request), want)
			}
			got, err := testResponder(t, transport, exit).Accept(request, context, testTime)
			if err != nil {
				t.Fatal(err)
			}
			if !got.Time.Equal(testTime) || !bytes.Equal(got.Extension, extension) || !bytes.Equal(got.ID[:], request[len(request)-macSize:]) {
				t.Fatalf("request fields: %v %x %x", got.Time, got.Extension, got.ID)
			}
			response, exitKeys, err := got.Reply()
			if err != nil {
				t.Fatal(err)
			}
			if len(response) != ResponseSize {
				t.Fatalf("response is %d bytes", len(response))
			}
			clientKeys, err := client.Finish(response)
			if err != nil {
				t.Fatal(err)
			}
			if clientKeys != exitKeys || clientKeys.ClientToExit == clientKeys.ExitToClient || clientKeys.ClientToExit == ([KeySize]byte{}) {
				t.Fatal("session keys do not match")
			}
			if _, err := client.Finish(response); err == nil {
				t.Fatal("finished twice")
			}
			if _, _, err := got.Reply(); err == nil {
				t.Fatal("answered twice")
			}
		}
	}
	if MinRequest != 75 || MaxRequest != 139 || ResponseSize != 48 {
		t.Fatal("wire sizes changed")
	}
}

func TestSessionsDiffer(t *testing.T) {
	exit := testKey(t, 33)
	responder := testResponder(t, WSS, exit)
	var requests, responses [2][]byte
	var keys [2]Keys
	var clients [2]*Initiator
	for i := range 2 {
		clients[i], requests[i] = testStart(t, exit.Public(), WSS, nil, nil)
		got, err := responder.Accept(requests[i], nil, testTime)
		if err != nil {
			t.Fatal(err)
		}
		if responses[i], keys[i], err = got.Reply(); err != nil {
			t.Fatal(err)
		}
	}
	if bytes.Equal(requests[0], requests[1]) || bytes.Equal(responses[0], responses[1]) || keys[0] == keys[1] {
		t.Fatal("two sessions repeat")
	}
	if _, err := clients[0].Finish(responses[1]); !errors.Is(err, ErrAuth) {
		t.Fatalf("response of another session: %v", err)
	}
}

// A replayed request gets new keys, which the first client does not have.
func TestReplayGetsOtherKeys(t *testing.T) {
	exit := testKey(t, 33)
	responder := testResponder(t, WSS, exit)
	_, request := testStart(t, exit.Public(), WSS, nil, nil)
	var keys [2]Keys
	for i := range keys {
		got, err := responder.Accept(request, nil, testTime)
		if err != nil {
			t.Fatal(err)
		}
		if _, keys[i], err = got.Reply(); err != nil {
			t.Fatal(err)
		}
	}
	if keys[0] == keys[1] {
		t.Fatal("replay repeats the keys")
	}
}

func TestWrongKeys(t *testing.T) {
	exit, other := testKey(t, 33), testKey(t, 77)
	_, request := testStart(t, exit.Public(), WSS, nil, nil)

	if _, err := testResponder(t, WSS, other).Accept(request, nil, testTime); !errors.Is(err, ErrMAC) {
		t.Fatalf("wrong exit key: %v", err)
	}

	// An exit that knows the public key but not the private one.
	fake := PrivateKey{pair: hide(&keyPair{private: other.pair().private, public: exit.Public()})}
	if _, err := testResponder(t, WSS, fake).Accept(request, nil, testTime); !errors.Is(err, ErrAuth) {
		t.Fatalf("wrong exit private key: %v", err)
	}
	client, _ := testStart(t, exit.Public(), WSS, nil, nil)
	forged := append(slices.Clone(other.pair().public[:]), testBytes(9, tagSize)...)
	if _, err := client.Finish(forged); !errors.Is(err, ErrAuth) {
		t.Fatalf("forged response: %v", err)
	}

	wrongRoute, err := NewResponder(testBytes(2, KeySize), WSS, exit)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrongRoute.Accept(request, nil, testTime); !errors.Is(err, ErrMAC) {
		t.Fatalf("wrong route key: %v", err)
	}
	// The route key is also part of the Noise exchange, not only of mac1.
	signed := request[:len(request)-macSize]
	moved := append(slices.Clone(signed), mac1(mac1Key(testBytes(2, KeySize), exit.Public()), signed)...)
	if _, err := wrongRoute.Accept(moved, nil, testTime); !errors.Is(err, ErrAuth) {
		t.Fatalf("wrong pre-shared key: %v", err)
	}
}

func TestBinding(t *testing.T) {
	exit := testKey(t, 33)
	context := testBytes(50, 16)
	_, request := testStart(t, exit.Public(), TURN, context, nil)
	for name, c := range map[string]struct {
		transport Transport
		context   []byte
	}{
		"other transport": {WSS, context},
		"other context":   {TURN, testBytes(51, 16)},
		"no context":      {TURN, nil},
		"longer context":  {TURN, testBytes(50, 17)},
	} {
		if _, err := testResponder(t, c.transport, exit).Accept(request, c.context, testTime); !errors.Is(err, ErrAuth) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestTamperedRequest(t *testing.T) {
	exit := testKey(t, 33)
	responder := testResponder(t, WSS, exit)
	_, request := testStart(t, exit.Public(), WSS, nil, testBytes(3, 5))
	for i := range request {
		for _, bit := range []byte{0x01, 0x80} {
			bad := slices.Clone(request)
			bad[i] ^= bit
			if _, err := responder.Accept(bad, nil, testTime); err == nil {
				t.Fatalf("accepted a change at byte %d", i)
			}
			if i < len(request)-macSize {
				if _, err := responder.Accept(remac(bad, exit.Public()), nil, testTime); err == nil {
					t.Fatalf("accepted a change at byte %d with a new mac1", i)
				}
			}
		}
	}
}

func TestTamperedResponse(t *testing.T) {
	exit := testKey(t, 33)
	responder := testResponder(t, WSS, exit)
	for i := range ResponseSize {
		for _, bit := range []byte{0x01, 0x80} {
			client, request := testStart(t, exit.Public(), WSS, nil, nil)
			got, err := responder.Accept(request, nil, testTime)
			if err != nil {
				t.Fatal(err)
			}
			response, _, err := got.Reply()
			if err != nil {
				t.Fatal(err)
			}
			response[i] ^= bit
			if _, err := client.Finish(response); !errors.Is(err, ErrAuth) {
				t.Fatalf("change at byte %d: %v", i, err)
			}
		}
	}
}

func TestLengths(t *testing.T) {
	exit := testKey(t, 33)
	responder := testResponder(t, WSS, exit)
	client, request := testStart(t, exit.Public(), WSS, nil, testBytes(3, 5))
	for n := range len(request) {
		if _, err := responder.Accept(request[:n], nil, testTime); !errors.Is(err, ErrMessage) {
			t.Fatalf("request cut to %d: %v", n, err)
		}
		want := io.ErrUnexpectedEOF
		if n == 0 {
			want = io.EOF
		}
		if _, err := ReadRequest(bytes.NewReader(request[:n])); !errors.Is(err, want) {
			t.Fatalf("stream cut to %d: %v", n, err)
		}
	}
	if _, err := responder.Accept(append(slices.Clone(request), 0), nil, testTime); !errors.Is(err, ErrMessage) {
		t.Fatalf("trailing byte: %v", err)
	}
	// Lengths that agree with the header but are out of range.
	for _, n := range []int{0, minMessage - 1, maxMessage + 1, 0xffff} {
		bad := binary.BigEndian.AppendUint16([]byte{Suite}, uint16(n))
		bad = append(bad, make([]byte, n+macSize)...)
		bad = remac(bad, exit.Public())
		if _, err := responder.Accept(bad, nil, testTime); !errors.Is(err, ErrMessage) {
			t.Fatalf("length %d: %v", n, err)
		}
		if _, err := ReadRequest(bytes.NewReader(bad)); !errors.Is(err, ErrMessage) {
			t.Fatalf("stream length %d: %v", n, err)
		}
	}
	for _, suite := range []byte{0, Suite + 1, 0xff} {
		bad := slices.Clone(request)
		bad[0] = suite
		if _, err := responder.Accept(remac(bad, exit.Public()), nil, testTime); !errors.Is(err, ErrMessage) {
			t.Fatalf("suite %d: %v", suite, err)
		}
	}

	got, err := responder.Accept(request, nil, testTime)
	if err != nil {
		t.Fatal(err)
	}
	response, _, err := got.Reply()
	if err != nil {
		t.Fatal(err)
	}
	for n := range ResponseSize + 2 {
		if n == ResponseSize {
			continue
		}
		fresh, _ := testStart(t, exit.Public(), WSS, nil, nil)
		long := append(slices.Clone(response), 0)
		if _, err := fresh.Finish(long[:n]); !errors.Is(err, ErrMessage) {
			t.Fatalf("response of %d bytes: %v", n, err)
		}
	}
	if _, err := client.Finish(response); err != nil {
		t.Fatal(err)
	}
}

func TestRequestInPieces(t *testing.T) {
	exit := testKey(t, 33)
	_, request := testStart(t, exit.Public(), TURN, nil, testBytes(100, MaxExtension))
	for name, wrap := range map[string]func(io.Reader) io.Reader{
		"one byte": iotest.OneByteReader,
		"half":     iotest.HalfReader,
	} {
		stream := bytes.NewReader(append(slices.Clone(request), "next"...))
		got, err := ReadRequest(wrap(stream))
		if err != nil || !bytes.Equal(got, request) {
			t.Fatalf("%s: %v", name, err)
		}
		if rest, _ := io.ReadAll(stream); string(rest) != "next" {
			t.Fatalf("%s: read past the request, left %q", name, rest)
		}
	}
}

func TestTimeWindow(t *testing.T) {
	exit := testKey(t, 33)
	responder := testResponder(t, WSS, exit)
	_, request := testStart(t, exit.Public(), WSS, nil, nil)
	for offset, ok := range map[time.Duration]bool{
		-MaxSkew - time.Second: false,
		-MaxSkew:               true,
		MaxSkew:                true,
		MaxSkew + time.Second:  false,
	} {
		_, err := responder.Accept(request, nil, testTime.Add(offset))
		if ok && err != nil || !ok && !errors.Is(err, ErrTime) {
			t.Errorf("offset %v: %v", offset, err)
		}
	}
}

func TestTwoExitKeys(t *testing.T) {
	old, new, gone := testKey(t, 33), testKey(t, 77), testKey(t, 120)
	responder := testResponder(t, HTTP, new, old)
	for _, key := range []PrivateKey{old, new, gone} {
		client, request := testStart(t, key.Public(), HTTP, nil, nil)
		got, err := responder.Accept(request, nil, testTime)
		if key.Public() == gone.Public() {
			if !errors.Is(err, ErrMAC) {
				t.Fatalf("removed key: %v", err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		response, _, err := got.Reply()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.Finish(response); err != nil {
			t.Fatal(err)
		}
	}
}

type countingDH struct {
	noise.DHFunc
	keys, shared int
}

func (c *countingDH) GenerateKeypair(random io.Reader) (noise.DHKey, error) {
	c.keys++
	return c.DHFunc.GenerateKeypair(random)
}

func (c *countingDH) DH(private, public []byte) ([]byte, error) {
	c.shared++
	return c.DHFunc.DH(private, public)
}

func TestNoX25519BeforeMAC(t *testing.T) {
	exit := testKey(t, 33)
	responder := testResponder(t, WSS, exit, testKey(t, 77))
	_, request := testStart(t, exit.Public(), WSS, nil, nil)
	count := &countingDH{DHFunc: noise.DH25519}
	dh = count
	defer func() { dh = noise.DH25519 }()

	for i := range request {
		bad := slices.Clone(request)
		bad[i] ^= 1
		if _, err := responder.Accept(bad, nil, testTime); err == nil {
			t.Fatalf("accepted a change at byte %d", i)
		}
	}
	if count.keys != 0 || count.shared != 0 {
		t.Fatalf("X25519 ran for a bad mac1: %+v", count)
	}
	got, err := responder.Accept(request, nil, testTime)
	if err != nil {
		t.Fatal(err)
	}
	if count.keys != 0 || count.shared != 1 {
		t.Fatalf("Accept: %+v", count)
	}
	if _, _, err := got.Reply(); err != nil {
		t.Fatal(err)
	}
	if count.keys != 1 || count.shared != 2 {
		t.Fatalf("Reply: %+v", count)
	}
}

func TestLowOrderKeys(t *testing.T) {
	exit := testKey(t, 33)
	responder := testResponder(t, WSS, exit)
	_, request := testStart(t, exit.Public(), WSS, nil, nil)
	for _, point := range [][KeySize]byte{{}, {1}} {
		bad := slices.Clone(request)
		copy(bad[headerSize:], point[:])
		if _, err := responder.Accept(remac(bad, exit.Public()), nil, testTime); !errors.Is(err, ErrAuth) {
			t.Fatalf("low order ephemeral: %v", err)
		}
		if _, _, err := Start(testBytes(1, KeySize), point, WSS, nil, nil, testTime); err == nil {
			t.Fatal("started with a low order exit key")
		}
	}
}

func TestBadConfig(t *testing.T) {
	exit := testKey(t, 33)
	route := testBytes(1, KeySize)
	for _, n := range []int{0, KeySize - 1, KeySize + 1} {
		if _, _, err := Start(make([]byte, n), exit.Public(), WSS, nil, nil, testTime); !errors.Is(err, ErrKey) {
			t.Errorf("start with a route key of %d: %v", n, err)
		}
		if _, err := NewResponder(make([]byte, n), WSS, exit); !errors.Is(err, ErrKey) {
			t.Errorf("responder with a route key of %d: %v", n, err)
		}
	}
	if _, _, err := Start(route, exit.Public(), "other", nil, nil, testTime); err == nil {
		t.Error("unknown transport")
	}
	if _, _, err := Start(route, exit.Public(), WSS, make([]byte, MaxContext+1), nil, testTime); err == nil {
		t.Error("long context")
	}
	if _, _, err := Start(route, exit.Public(), WSS, nil, make([]byte, MaxExtension+1), testTime); err == nil {
		t.Error("long extension")
	}
	if _, err := testResponder(t, WSS, exit).Accept(make([]byte, MinRequest), make([]byte, MaxContext+1), testTime); err == nil {
		t.Error("long context on the exit")
	}
	for name, keys := range map[string][]PrivateKey{"none": nil, "three": {exit, exit, exit}, "empty": {{}}} {
		if _, err := NewResponder(route, WSS, keys...); err == nil {
			t.Errorf("responder with %s keys", name)
		}
	}
}

func TestKeyEncoding(t *testing.T) {
	a, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	b, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if a.Public() == b.Public() {
		t.Fatal("generated keys repeat")
	}
	if got, err := ParsePrivateKey(a.Encode()); err != nil || got.Encode() != a.Encode() || got.Public() != a.Public() {
		t.Fatalf("private key round trip: %v", err)
	}
	if got, err := ParsePublicKey(a.Public().String()); err != nil || got != a.Public() {
		t.Fatalf("public key round trip: %v", err)
	}
	if zero := (PrivateKey{}); zero.Public() != (PublicKey{}) || zero.Encode() != "" {
		t.Fatal("the zero key is not empty")
	}
	good := PublicKey(bytes.Repeat([]byte{0xfb}, KeySize)).String()
	for name, text := range map[string]string{
		"empty":         "",
		"short":         good[:len(good)-4],
		"long":          good + "AAAA",
		"no padding":    strings.TrimSuffix(good, "="),
		"newline":       good + "\n",
		"space":         " " + good,
		"URL alphabet":  strings.NewReplacer("+", "-", "/", "_").Replace(good),
		"spare bits":    good[:len(good)-2] + "t=",
		"31 bytes":      strings.Repeat("A", 42) + "==",
		"33 bytes":      strings.Repeat("A", 44),
		"not base64":    strings.Repeat("*", 43) + "=",
		"split by line": good[:10] + "\n" + good[10:],
	} {
		if _, err := ParsePublicKey(text); !errors.Is(err, ErrKey) {
			t.Errorf("public key, %s: %v", name, err)
		}
		if _, err := ParsePrivateKey(text); !errors.Is(err, ErrKey) {
			t.Errorf("private key, %s: %v", name, err)
		}
	}
	for _, n := range []int{0, KeySize - 1, KeySize + 1} {
		if _, err := NewPrivateKey(make([]byte, n)); !errors.Is(err, ErrKey) {
			t.Errorf("private key of %d bytes: %v", n, err)
		}
	}
}

func TestUnusableKeys(t *testing.T) {
	if _, err := NewPrivateKey(make([]byte, KeySize)); err != ErrKey {
		t.Error("took a private key of zeros:", err)
	}
	// Points of small order: an exchange with them gives nothing.
	one := PublicKey{1}
	for _, key := range []PublicKey{{}, one} {
		if err := key.Check(); err != ErrKey {
			t.Error("took a public key:", key[:2], err)
		}
	}
	private, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := private.Public().Check(); err != nil {
		t.Error(err)
	}
}

// A generated private key cannot pass for a public key, and its top bit does
// not change the key pair.
func TestGeneratedKeyTopBit(t *testing.T) {
	for range 64 {
		key, err := GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := decode(key.Encode())
		if err != nil {
			t.Fatal(err)
		}
		public := key.Public()
		if raw[KeySize-1]&0x80 == 0 || public[KeySize-1]&0x80 != 0 {
			t.Fatal("top bits", raw[KeySize-1]>>7, public[KeySize-1]>>7)
		}
		raw[KeySize-1] &^= 0x80
		same, err := NewPrivateKey(raw)
		if err != nil || same.Public() != public {
			t.Fatal("the public key changed:", err)
		}
	}
}
