//go:build !windows

package main

import "github.com/mrgluek/passage/core/internal/vault"

// keyStores: portable.bin next to the data. A stored key of another store
// kind moves into the store in use.
func keyStores(dir string) (vault.KeyStore, []vault.KeyStore) {
	return vault.PortableIn(dir), nil
}
