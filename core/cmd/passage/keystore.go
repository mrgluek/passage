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
	moved, err := vault.Migrate(use, from...)
	switch {
	case err == nil && moved != "":
		note = fmt.Sprintf("key moved from the %s store to the %s store", moved, use.Kind())
	case errors.Is(err, vault.ErrLeftover):
		note = fmt.Sprintf("key moved into the %s store, an old copy was not removed: %v", use.Kind(), err)
	case errors.Is(err, vault.ErrKeyLost):
		// An old store holds a key that cannot be opened (a Scoop folder moved
		// to another user, a damaged portable.bin): the key is lost, and the
		// lost-key path in openStore sets the files aside and asks for the link.
		note = fmt.Sprintf("key not moved into the %s store: %v", use.Kind(), err)
	case err != nil:
		// The store did not answer, or refused the key. The sealed files must
		// not be taken for lost: block until the next start. No further call
		// goes to the store, so the user is not asked twice.
		note = fmt.Sprintf("key not moved into the %s store: %v", use.Kind(), err)
		v.Block()
	}
	return v, note
}
