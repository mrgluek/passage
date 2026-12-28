package tunnel

import (
	"net"
	"testing"
	"time"

	"github.com/mrgluek/passage/core/internal/handshake"
)

// The exit waits for a request as long as the client waits for the exit.
func TestTURNExitRequestWaitCoversTheClient(t *testing.T) {
	exit, err := NewTURNExit(wssTestKey, nil, func(string, uint16) (net.Conn, byte) { return nil, 1 })
	if err != nil {
		t.Fatal(err)
	}
	defer exit.Close()
	if exit.requestWait < handshakeTimeout {
		t.Error("request wait", exit.requestWait, "is below the client's", handshakeTimeout)
	}
}

// Only clients of an exit key use the sealed cloak: the plain form is tried
// first without a key, and for an address that uses it.
func TestTURNExitUnwrapOrder(t *testing.T) {
	start := func(keys []handshake.PrivateKey) (*TURNExit, net.PacketConn) {
		exit, err := NewTURNExit(wssTestKey, keys, func(string, uint16) (net.Conn, byte) { return nil, 1 })
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { exit.Close() })
		socket, err := net.ListenPacket("udp4", "localhost:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { socket.Close() })
		exit.conn = socket
		exit.v2.start(exit)
		return exit, socket
	}
	peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}

	plain, _ := start(nil)
	if plain.v2.sealedFirst(peer) {
		t.Error("an exit without a key tries the sealed form first")
	}
	if _, sealed, ok := plain.v2.unwrap(newSealedCloak(plain.v2.sealed).Wrap(0, []byte{3, 0}), peer); !ok || !sealed {
		t.Error("a sealed packet is not opened without a key:", sealed, ok)
	}

	private, _ := testExitKeys(t)
	keyed, socket := start([]handshake.PrivateKey{private})
	if !keyed.v2.sealedFirst(peer) {
		t.Error("an unknown address is taken for a plain one")
	}
	keyed.v2.packet(newSRTPCloak(keyed.v2.cloakKey).Wrap(0, signedV2Hello(t, keyed)), peer, socket)
	for end := time.Now().Add(5 * time.Second); keyed.v2.sealedFirst(peer); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the plain form was not remembered")
		}
	}
	// The other form from the same address is still opened.
	if _, sealed, ok := keyed.v2.unwrap(newSealedCloak(keyed.v2.sealed).Wrap(1, []byte{3, 0}), peer); !ok || !sealed {
		t.Error("sealed packet from a plain address:", sealed, ok)
	}
}
