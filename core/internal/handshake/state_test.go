package handshake

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/flynn/noise"
)

func countDH(t *testing.T) *countingDH {
	count := &countingDH{DHFunc: noise.DH25519}
	dh = count
	t.Cleanup(func() { dh = noise.DH25519 })
	return count
}

// A table that keeps IDs until Expires holds an ID whenever Accept still takes
// the request.
func TestExpires(t *testing.T) {
	exit := testKey(t, 33)
	responder := testResponder(t, WSS, exit)
	_, request := testStart(t, exit.Public(), WSS, nil, nil)
	first, err := responder.Accept(request, nil, testTime)
	if err != nil {
		t.Fatal(err)
	}
	if want := testTime.Add(MaxSkew + time.Second); !first.Expires.Equal(want) {
		t.Fatalf("expires %v, want %v", first.Expires, want)
	}
	for _, now := range []time.Time{
		testTime.Add(-MaxSkew),
		testTime.Add(MaxSkew),
		testTime.Add(MaxSkew + time.Nanosecond),
		first.Expires.Add(-time.Nanosecond),
	} {
		got, err := responder.Accept(request, nil, now)
		if err != nil {
			t.Fatalf("%v before expiry: %v", first.Expires.Sub(now), err)
		}
		if !now.Before(got.Expires) || got.ID != first.ID {
			t.Fatalf("accepted at %v, expiry %v", now, got.Expires)
		}
	}
	if _, err := responder.Accept(request, nil, first.Expires); !errors.Is(err, ErrTime) {
		t.Fatalf("at expiry: %v", err)
	}
}

func TestRequestID(t *testing.T) {
	exit := testKey(t, 33)
	_, request := testStart(t, exit.Public(), WSS, nil, nil)
	count := countDH(t)
	id, err := RequestID(request)
	if err != nil || count.shared != 0 {
		t.Fatalf("RequestID: %v, %+v", err, count)
	}
	got, err := testResponder(t, WSS, exit).Accept(request, nil, testTime)
	if err != nil || got.ID != id {
		t.Fatalf("ID %x, Accept gives %v: %v", id, got, err)
	}
	for _, bad := range [][]byte{nil, request[:len(request)-1], append(bytes.Clone(request), 0), make([]byte, MinRequest)} {
		if _, err := RequestID(bad); !errors.Is(err, ErrMessage) {
			t.Fatalf("RequestID of %d bytes: %v", len(bad), err)
		}
	}
}

func TestStaleRequestCost(t *testing.T) {
	exit := testKey(t, 33)
	responder := testResponder(t, WSS, exit)
	_, request := testStart(t, exit.Public(), WSS, nil, nil)
	count := countDH(t)
	for _, later := range []time.Duration{-time.Hour, 24 * 365 * time.Hour} {
		for range 100 {
			if _, err := responder.Accept(request, nil, testTime.Add(later)); !errors.Is(err, ErrTime) {
				t.Fatal(err)
			}
		}
	}
	if count.shared != 1 || count.keys != 0 {
		t.Fatalf("200 requests outside the window: %+v", count)
	}
	// The memory does not change the answer once the time fits.
	if _, err := responder.Accept(request, nil, testTime); err != nil {
		t.Fatal(err)
	}
}

func TestStaleRequestsBounded(t *testing.T) {
	stale := &staleRequests{}
	for i := range 3*maxStale + 1 {
		var id [macSize]byte
		binary.BigEndian.PutUint64(id[:], uint64(i))
		stale.add(id, uint64(i))
		if len(stale.sent) > maxStale {
			t.Fatalf("%d entries", len(stale.sent))
		}
		if got, ok := stale.get(id); !ok || got != uint64(i) {
			t.Fatal("the newest entry is missing")
		}
	}
}

func TestConcurrent(t *testing.T) {
	keys := []PrivateKey{testKey(t, 33), testKey(t, 77)}
	responder := testResponder(t, WSS, keys...)
	_, old, err := Start(testBytes(1, KeySize), keys[0].Public(), WSS, nil, nil, testTime.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	var wait sync.WaitGroup
	for worker := range 16 {
		wait.Go(func() {
			for i := range 100 {
				client, request, err := Start(testBytes(1, KeySize), keys[(worker+i)%2].Public(), WSS, nil, nil, testTime)
				if err != nil {
					t.Error(err)
					return
				}
				got, err := responder.Accept(request, nil, testTime)
				if err != nil {
					t.Error(err)
					return
				}
				response, exitKeys, err := got.Reply()
				if err != nil {
					t.Error(err)
					return
				}
				clientKeys, err := client.Finish(response)
				if err != nil || clientKeys != exitKeys {
					t.Errorf("keys differ: %v", err)
					return
				}
				if _, err := responder.Accept(old, nil, testTime); !errors.Is(err, ErrTime) {
					t.Errorf("old request: %v", err)
					return
				}
			}
		})
	}
	wait.Wait()
}

func TestNoRetryAfterFailure(t *testing.T) {
	exit := testKey(t, 33)
	responder := testResponder(t, WSS, exit)
	for name, bad := range map[string][]byte{"wrong size": {1}, "wrong bytes": make([]byte, ResponseSize)} {
		client, request := testStart(t, exit.Public(), WSS, nil, nil)
		got, err := responder.Accept(request, nil, testTime)
		if err != nil {
			t.Fatal(err)
		}
		response, _, err := got.Reply()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.Finish(bad); err == nil {
			t.Fatalf("%s: finished", name)
		}
		if _, err := client.Finish(response); err == nil {
			t.Fatalf("%s: finished after a failure", name)
		}
	}

	_, request := testStart(t, exit.Public(), WSS, nil, nil)
	responder.random = iotest.ErrReader(io.ErrClosedPipe)
	got, err := responder.Accept(request, nil, testTime)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := got.Reply(); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("reply without randomness: %v", err)
	}
	if response, keys, err := got.Reply(); err == nil || response != nil || keys != (Keys{}) {
		t.Fatal("answered after a failure")
	}
}

func TestResponderCopiesRouteKey(t *testing.T) {
	exit := testKey(t, 33)
	route := testBytes(1, KeySize)
	responder, err := NewResponder(route, WSS, exit)
	if err != nil {
		t.Fatal(err)
	}
	clear(route)
	_, request := testStart(t, exit.Public(), WSS, nil, nil)
	if _, err := responder.Accept(request, nil, testTime); err != nil {
		t.Fatal(err)
	}
}

// traces are the ways the start of a secret could show up in printed text.
func traces(secret []byte) []string {
	head := secret[:6]
	join := func(format, separator string) string {
		parts := make([]string, len(head))
		for i, b := range head {
			parts[i] = fmt.Sprintf(format, b)
		}
		return strings.Join(parts, separator)
	}
	quoted := fmt.Sprintf("%q", head)
	return []string{
		join("%d", " "), join("%d", ","), join("%#x", ", "), join("%x", " "), join("%02x", ""), join("%02X", ""),
		join("%q", " "), quoted[1 : len(quoted)-1], string(head), base64.StdEncoding.EncodeToString(head),
	}
}

func TestKeysAreNotPrinted(t *testing.T) {
	route, private := testBytes(0xc1, KeySize), testBytes(0x61, KeySize)
	exit, err := NewPrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	responder, err := NewResponder(route, WSS, exit)
	if err != nil {
		t.Fatal(err)
	}
	client, request, err := Start(route, exit.Public(), WSS, nil, nil, testTime)
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := responder.Accept(request, nil, testTime)
	if err != nil {
		t.Fatal(err)
	}
	keys := Keys{ClientToExit: [KeySize]byte(testBytes(0x91, KeySize)), ExitToClient: [KeySize]byte(testBytes(0x31, KeySize))}

	var secrets []string
	for _, secret := range [][]byte{route, private, keys.ClientToExit[:], keys.ExitToClient[:], psk(route), responder.keys()[0].mac} {
		secrets = append(secrets, traces(secret)...)
	}
	verbs := []string{"%v", "%+v", "%#v", "%d", "%x", "%X", "%s", "%q"}
	found := func(text string) bool {
		for _, s := range secrets {
			if strings.Contains(text, s) {
				return true
			}
		}
		return false
	}
	// The search does find a key that is printed as plain bytes.
	for _, verb := range verbs {
		if !found(fmt.Sprintf(verb, struct{ key [KeySize]byte }{keys.ClientToExit})) {
			t.Fatalf("%s: the check finds nothing", verb)
		}
	}

	for name, value := range map[string]any{
		"private key":           exit,
		"private key pointer":   &exit,
		"private keys":          []PrivateKey{exit},
		"unexported key":        struct{ key PrivateKey }{exit},
		"pointer to unexported": &struct{ key PrivateKey }{exit},
		"exported key":          struct{ Key PrivateKey }{exit},
		"keys":                  keys,
		"keys pointer":          &keys,
		"exported keys":         struct{ Keys Keys }{keys},
		"responder":             responder,
		"responder value":       *responder,
		"unexported responder":  struct{ r *Responder }{responder},
		"unexported value":      struct{ r Responder }{*responder},
		"unexported initiator":  struct{ i Initiator }{*client},
		"unexported request":    struct{ r Request }{*accepted},
		"deeper key":            &struct{ exit *struct{ key *PrivateKey } }{&struct{ key *PrivateKey }{&exit}},
		"initiator":             client,
		"initiator value":       *client,
		"request":               accepted,
		"request value":         *accepted,
	} {
		var texts []string
		for _, verb := range verbs {
			texts = append(texts, fmt.Sprintf(verb, value))
		}
		var log bytes.Buffer
		slog.New(slog.NewTextHandler(&log, nil)).Info("x", "value", value)
		slog.New(slog.NewJSONHandler(&log, nil)).Info("x", "value", value)
		marshaled, err := json.Marshal(value)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, text := range append(texts, log.String(), string(marshaled)) {
			if found(text) {
				t.Errorf("%s shows a key: %s", name, text)
			}
		}
	}
}
