package main

import "github.com/mrgluek/passage/core/internal/vault"

// keyStores: the login Keychain, through Apple's security tool (see
// vault.Keychain for why). A portable.bin left in the folder moves into it.
func keyStores(dir string) (vault.KeyStore, []vault.KeyStore) {
	return vault.KeychainFor(dir), []vault.KeyStore{vault.PortableIn(dir)}
}
