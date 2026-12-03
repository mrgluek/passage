package main

import (
	"path/filepath"

	"github.com/mrgluek/passage/core/internal/vault"
)

// keyStores: a Scoop install keeps data in scoop\persist and the key under
// the DPAPI of the current user there. A zip install is portable: the key is
// portable.bin in the folder, so the folder can move with it. Moving from
// one mode to the other moves the key too.
func keyStores(dir string) (vault.KeyStore, []vault.KeyStore) {
	portable := vault.PortableIn(dir)
	dpapi := vault.DPAPI{Path: filepath.Join(dir, vault.DPAPIName)}
	if detectManaged() == "scoop" {
		return dpapi, []vault.KeyStore{portable}
	}
	return portable, []vault.KeyStore{dpapi}
}
