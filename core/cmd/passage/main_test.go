package main

import (
	"os"
	"testing"

	"github.com/mrgluek/passage/core/internal/vault"
)

func TestMain(m *testing.M) {
	// Tests use a key file in each temporary folder, never the Keychain or DPAPI.
	keyStoresFor = func(dir string) (vault.KeyStore, []vault.KeyStore) { return vault.PortableIn(dir), nil }
	os.Exit(m.Run())
}
