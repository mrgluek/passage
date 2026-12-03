package main

import "testing"

// Only looks at which store is chosen; nothing here reads or writes a keychain.
func TestKeyStoreChoiceOnMac(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PASSAGE_KEY_STORE", "portable")
	if use, from := keyStores(dir); use.Kind() != "portable" || len(from) != 0 {
		t.Fatalf("portable not honoured: %s %d", use.Kind(), len(from))
	}
	t.Setenv("PASSAGE_KEY_STORE", "")
	if use, _ := keyStores(dir); use.Kind() != "keychain" {
		t.Fatalf("default is %s", use.Kind())
	}
}
