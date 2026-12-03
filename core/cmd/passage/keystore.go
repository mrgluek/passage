package main

import (
	"errors"
	"fmt"

	"github.com/mrgluek/passage/core/internal/vault"
)

// keyStoresFor is keyStores; tests replace it so they leave no Keychain items.
var keyStoresFor = keyStores

// newVault opens the sealed files of dir with the key store of this install
// (see keyStores). The returned text, when not empty, is a line for the log:
// a key moved between stores, or one that could not be.
func newVault(dir string) (*vault.Vault, string) {
	use, from := keyStoresFor(dir)
	note := ""
	v := vault.New(dir, use)
	if moved, err := vault.Migrate(use, from...); err != nil {
		note = fmt.Sprintf("key not moved into the %s store: %v", use.Kind(), err)
		// The old key is still where it was, but the store in use has none:
		// without this the sealed files would look like a lost key and be
		// set aside. Nothing is touched until the next start.
		if _, e := use.Load(); e != nil && !errors.Is(e, vault.ErrKeyLost) {
			v.Block()
		}
	} else if moved != "" {
		note = fmt.Sprintf("key moved from the %s store to the %s store", moved, use.Kind())
	}
	return v, note
}
