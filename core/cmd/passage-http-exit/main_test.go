package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/mrgluek/passage/core/internal/handshake"
)

func TestReadExitKeys(t *testing.T) {
	key, err := handshake.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	good, bad := filepath.Join(dir, "good"), filepath.Join(dir, "bad")
	if err := os.WriteFile(good, []byte(key.Encode()+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bad, []byte("not a key"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := readExitKeys([]string{good}); err != nil || len(got) != 1 || got[0].Public() != key.Public() {
		t.Fatal(len(got), err)
	}
	if got, err := readExitKeys(nil); err != nil || got != nil {
		t.Fatal(got, err)
	}
	for _, path := range []string{bad, filepath.Join(dir, "missing")} {
		if _, err := readExitKeys([]string{path}); err == nil {
			t.Fatal("accepted", path)
		}
	}
}
