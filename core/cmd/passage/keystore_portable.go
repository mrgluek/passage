//go:build !windows && !darwin

package main

import "github.com/mrgluek/passage/core/internal/vault"

// keyStores: portable.bin next to the data (0600).
func keyStores(dir string) (vault.KeyStore, []vault.KeyStore) {
	return vault.PortableIn(dir), nil
}
