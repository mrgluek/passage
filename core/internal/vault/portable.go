package vault

import (
	"bytes"
	"os"
	"path/filepath"
)

// PortableName is the key file of portable mode. It is created on first
// start with random content and is never part of a release archive.
const PortableName = "portable.bin"

var keyMagic = []byte("PSGK\x01")

// Portable keeps the key in portable.bin next to the data (0600 on Unix).
// A copied folder carries its key.
type Portable struct{ Path string }

func (p Portable) Kind() string { return "portable" }

func (p Portable) Load() ([]byte, error) {
	b, err := os.ReadFile(p.Path)
	if os.IsNotExist(err) {
		return nil, ErrNoKey
	}
	if err != nil {
		return nil, err
	}
	if !bytes.HasPrefix(b, keyMagic) || len(b) != len(keyMagic)+keySize {
		return nil, ErrKeyLost
	}
	return b[len(keyMagic):], nil
}

func (p Portable) Save(key []byte) error {
	return writeAtomic(p.Path, append(bytes.Clone(keyMagic), key...))
}

func (p Portable) Remove() error {
	err := os.Remove(p.Path)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// PortableIn is the portable store of a data folder.
func PortableIn(dir string) Portable { return Portable{filepath.Join(dir, PortableName)} }
