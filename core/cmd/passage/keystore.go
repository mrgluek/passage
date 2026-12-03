package main

import "github.com/mrgluek/passage/core/internal/vault"

// newVault opens the sealed files of dir with the key store of this platform.
func newVault(dir string) *vault.Vault {
	return vault.New(dir, vault.PortableIn(dir))
}
