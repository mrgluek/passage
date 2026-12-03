//go:build darwin

package vault

import (
	"bytes"
	"errors"
	"testing"
)

// Uses the real login keychain with a throwaway item that is removed at the end.
func TestKeychainRoundTrip(t *testing.T) {
	k := KeychainFor("/passage-test-" + t.Name() + "-" + t.TempDir())
	t.Cleanup(func() { k.Remove() })
	if _, err := k.Load(); !errors.Is(err, ErrNoKey) {
		t.Skipf("keychain not usable here: %v", err)
	}
	key := bytes.Repeat([]byte{0xab}, keySize)
	// The keychain answered a read, so a failing Save is a bug, not a skip.
	if err := k.Save(key); err != nil {
		t.Fatalf("save: %v", err)
	}
	if got, err := k.Load(); err != nil || !bytes.Equal(got, key) {
		t.Fatalf("load: %v", err)
	}
	// Replacing works without an approval prompt.
	other := bytes.Repeat([]byte{0xcd}, keySize)
	if err := k.Save(other); err != nil {
		t.Fatal(err)
	}
	if got, _ := k.Load(); !bytes.Equal(got, other) {
		t.Fatal("not replaced")
	}
	if err := k.Remove(); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Load(); !errors.Is(err, ErrNoKey) {
		t.Fatalf("after remove: %v", err)
	}
	if err := k.Remove(); err != nil {
		t.Fatalf("second remove: %v", err)
	}
}

func TestVaultOverKeychainAndPortableMove(t *testing.T) {
	dir := t.TempDir()
	k := KeychainFor(dir)
	t.Cleanup(func() { k.Remove() })
	zip := New(dir, PortableIn(dir))
	if err := zip.Write("subscription.bin", []byte("data")); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Load(); !errors.Is(err, ErrNoKey) {
		t.Skipf("keychain not usable here: %v", err)
	}
	from, err := Migrate(k, PortableIn(dir))
	if err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if from != "portable" {
		t.Fatalf("from %q", from)
	}
	got, err := New(dir, k).Read("subscription.bin")
	if err != nil || string(got) != "data" {
		t.Fatalf("read after move: %q %v", got, err)
	}
}
