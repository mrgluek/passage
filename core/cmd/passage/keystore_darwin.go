package main

import (
	"os"

	"github.com/mrgluek/passage/core/internal/vault"
)

// keyStores: the login Keychain, through Apple's security tool (see
// vault.Keychain for why). A portable.bin left in the folder moves into it.
//
// PASSAGE_KEY_STORE=portable keeps the key in portable.bin instead. The test
// scripts set it so that no test run ever touches the user's Keychain.
func keyStores(dir string) (vault.KeyStore, []vault.KeyStore) {
	if os.Getenv("PASSAGE_KEY_STORE") == "portable" {
		return vault.PortableIn(dir), nil
	}
	return vault.KeychainFor(dir), []vault.KeyStore{vault.PortableIn(dir)}
}
