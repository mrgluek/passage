package vault

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestDPAPIRoundTrip(t *testing.T) {
	dir := t.TempDir()
	d := DPAPI{filepath.Join(dir, DPAPIName)}
	if _, err := d.Load(); !errors.Is(err, ErrNoKey) {
		t.Fatalf("empty: %v", err)
	}
	key := bytes.Repeat([]byte{9}, keySize)
	if err := d.Save(key); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(d.Path)
	if bytes.Contains(raw, key) {
		t.Fatal("key stored as is")
	}
	got, err := d.Load()
	if err != nil || !bytes.Equal(got, key) {
		t.Fatalf("load: %v", err)
	}
	// A damaged file is an error, not "no key".
	os.WriteFile(d.Path, []byte("garbage"), 0o600)
	// It cannot come back (another user, a moved profile): a lost key,
	// not a store that is merely busy.
	if _, err = d.Load(); !errors.Is(err, ErrKeyLost) {
		t.Fatalf("garbage: %v", err)
	}
}

func TestVaultOverDPAPIAndZipToScoopMove(t *testing.T) {
	dir := t.TempDir()
	zip := New(dir, PortableIn(dir))
	if err := zip.Write("subscription.bin", []byte("data")); err != nil {
		t.Fatal(err)
	}
	use := DPAPI{filepath.Join(dir, DPAPIName)}
	from, err := Migrate(use, PortableIn(dir))
	if err != nil || from != "portable" {
		t.Fatalf("migrate: %q %v", from, err)
	}
	if _, err := os.Stat(filepath.Join(dir, PortableName)); err == nil {
		t.Fatal("portable.bin left beside the DPAPI key")
	}
	got, err := New(dir, use).Read("subscription.bin")
	if err != nil || string(got) != "data" {
		t.Fatalf("read after move: %q %v", got, err)
	}
}
