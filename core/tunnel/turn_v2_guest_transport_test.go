package tunnel

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

func guestRelaysFor(t *testing.T, urls []string, mode string) []string {
	t.Helper()
	f := newFakeCallService(t)
	f.urls = urls
	cfg := f.cfgNoTTL()
	if mode != "" {
		cfg["relay_transport"] = mode
	}
	g, _, _ := testGuest(t, cfg, f, "")
	c, err := g.Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return c.Relays
}

func TestGuestKeepsTheOfferedSchemeAndTransport(t *testing.T) {
	offer := []string{
		"turn:192.0.2.10:3478",
		"turn:192.0.2.10:3478?transport=udp",
		"turn:192.0.2.10:443?transport=tcp",
		"turns:192.0.2.10:443",
		"turns:192.0.2.11:5349?transport=tcp",
		"TURNS:192.0.2.12",
		"turn:[2001:db8::1]:3478?transport=tcp",
	}
	want := []string{
		"turn:192.0.2.10:3478",
		"turn:192.0.2.10:3478?transport=udp",
		"turn:192.0.2.10:443?transport=tcp",
		"turns:192.0.2.10:443",
		"turns:192.0.2.11:5349?transport=tcp",
		"turns:192.0.2.12:443",
		"turn:[2001:db8::1]:3478?transport=tcp",
	}
	if got := guestRelaysFor(t, offer, ""); !slices.Equal(got, want) {
		t.Fatalf("relays %v, want %v", got, want)
	}
	if got := guestRelaysFor(t, offer, "auto"); !slices.Equal(got, want) {
		t.Fatalf("auto: relays %v", got)
	}
}

func TestGuestFallsBackToPlainUDPForAnInvalidOffer(t *testing.T) {
	offer := []string{
		"turns:192.0.2.10:443?transport=udp", // never valid
		"turn:192.0.2.11:3478?transport=sctp",
		"turn:192.0.2.12:3478?foo=bar",
		"192.0.2.13:3478",
		"turn:",
	}
	want := []string{"turn:192.0.2.10:443", "turn:192.0.2.11:3478", "turn:192.0.2.12:3478", "turn:192.0.2.13:3478"}
	if got := guestRelaysFor(t, offer, ""); !slices.Equal(got, want) {
		t.Fatalf("relays %v, want %v", got, want)
	}
}

func TestGuestRelayTransportOverride(t *testing.T) {
	offer := []string{"turn:192.0.2.10:3478?transport=udp", "turns:192.0.2.11:5349"}
	for mode, want := range map[string][]string{
		"udp":   {"turn:192.0.2.10:3478", "turn:192.0.2.11:5349"},
		"tcp":   {"turn:192.0.2.10:3478?transport=tcp", "turn:192.0.2.11:5349?transport=tcp"},
		"turns": {"turns:192.0.2.10:443", "turns:192.0.2.11:5349"},
	} {
		if got := guestRelaysFor(t, offer, mode); !slices.Equal(got, want) {
			t.Fatalf("%s: relays %v, want %v", mode, got, want)
		}
	}
	f := newFakeCallService(t)
	cfg := f.cfg()
	cfg["relay_transport"] = "quic"
	if _, err := newGuestProvider(cfg, TURNV2Options{}); err == nil {
		t.Fatal("unknown relay_transport accepted")
	}
}

// serveTLSTURN runs the fake relay over TLS: the same STUN and ChannelData
// frames as on UDP, read from a stream.
func serveTLSTURN(t *testing.T, srv *testTURN, cfg *tls.Config) (addr string, conns *atomic.Int64) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	n := new(atomic.Int64)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n.Add(1)
			go func() {
				defer c.Close()
				peer := srv.peer(func(b []byte) error { _, err := c.Write(b); return err })
				for {
					h := make([]byte, 4)
					if _, err := io.ReadFull(c, h); err != nil {
						return
					}
					l := int(binary.BigEndian.Uint16(h[2:]))
					if h[0]&0xc0 == 0 {
						l += 16
					}
					body := make([]byte, (l+3)&^3)
					if _, err := io.ReadFull(c, body); err != nil {
						return
					}
					peer.handle(append(h, body...))
				}
			}()
		}
	}()
	return ln.Addr().String(), n
}

// A service that offers only turns: is reached over TLS, not UDP.
func TestGuestOfferedTURNSIsDialedOverTLS(t *testing.T) {
	cert := httptest.NewUnstartedServer(nil)
	cert.StartTLS()
	cfg := cert.TLS.Clone()
	pool := x509.NewCertPool()
	pool.AddCert(cert.Certificate())
	cert.Close()
	old := probeRoots
	probeRoots = pool
	t.Cleanup(func() { probeRoots = old })

	f := newFakeCallService(t)
	dir := t.TempDir()
	env := v2Fixture(t, v2Opts{dir: dir})
	addr, conns := serveTLSTURN(t, env.srv, cfg)
	user, pass := turnSecretCredentials(turnTestSecret, time.Now().Add(time.Hour))
	f.turnURL, f.turnUser, f.turnCred = "turns:"+addr, user, pass
	prov, err := newGuestProvider(f.cfgNoTTL(), TURNV2Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	prov.client, prov.floor = f.srv.Client(), 0
	env.client.turnV2.entries[0].creds.p = prov
	env.client.turnV2.entries[0].dialIP = ""

	before := env.srv.packets.Load()
	conn := env.dial(t)
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	if err := wssRoundTrip(conn, bytes.Repeat([]byte("t"), 30000)); err != nil {
		t.Fatal(err)
	}
	if conns.Load() == 0 {
		t.Fatal("no TLS connection reached the relay")
	}
	if env.srv.packets.Load() == before {
		t.Fatal("no traffic through the TLS relay")
	}
}
