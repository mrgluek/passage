// Package vault keeps the private files of the desktop app and the CLI
// (subscription state, link text, proxy password) encrypted at rest. The
// files are sealed with one random key that lives in a KeyStore: portable.bin
// next to the data, the Windows user's DPAPI, or the macOS Keychain.
//
// It protects against other OS users, backups and synced copies of the
// folder (when the key is elsewhere), file scanners and a folder zipped into
// a report. It does not protect against a program running as the same user,
// and a portable folder carries its own key.
package vault

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	keySize     = 32
	fileVersion = 1
)

var (
	fileMagic = []byte("PSGV")

	// ErrNoKey is returned by a KeyStore that holds no key.
	ErrNoKey = errors.New("vault: no key")
	// ErrKeyLost means sealed files exist but the key is missing or does not
	// open them. The data cannot be recovered; the link must be imported again.
	ErrKeyLost = errors.New("vault: key lost, import the link again")
	// ErrKeyUnavailable means the key store could not answer now (a locked
	// or denied Keychain). Nothing is wrong with the files: they are left as
	// they are and a later start may work.
	ErrKeyUnavailable = errors.New("vault: key store not available")
	// ErrLeftover is returned by Migrate when the key moved or was already in
	// place but a copy could not be removed from the old store. The store in
	// use works; the caller may go on.
	ErrLeftover = errors.New("vault: old key copy not removed")
)

// KeyStore holds the one key of a folder.
type KeyStore interface {
	// Kind names the store: "portable", "dpapi" or "keychain".
	Kind() string
	// Load returns the key, or ErrNoKey when there is none. Any other error
	// means the store exists but cannot give the key (DPAPI of another user
	// or machine, a denied Keychain prompt).
	Load() ([]byte, error)
	Save(key []byte) error
	Remove() error
}

// Vault is a folder of sealed files and the store that holds their key.
type Vault struct {
	dir  string
	keys KeyStore

	mu  sync.Mutex
	key []byte
	// blocked is set when the key store did not answer. Until the app is
	// restarted no file is read, written or set aside, even if the store
	// recovers: the app holds placeholder values (a throwaway password, an
	// empty link) that must never replace sealed data.
	blocked bool
}

// New returns a vault over dir. Nothing is created until the first Write.
func New(dir string, keys KeyStore) *Vault { return &Vault{dir: dir, keys: keys} }

// Dir is the folder of the sealed files.
func (v *Vault) Dir() string { return v.dir }

// Kind names the key store.
func (v *Vault) Kind() string { return v.keys.Kind() }

func (v *Vault) path(name string) string { return filepath.Join(v.dir, name) }

// Seal encrypts data under key for the file called name. The name is
// authenticated, so a sealed file cannot be swapped for another.
func Seal(key []byte, name string, data []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return nil, err
	}
	out := append(bytes.Clone(fileMagic), fileVersion)
	out = append(out, nonce...)
	return gcm.Seal(out, nonce, data, aad(name)), nil
}

// Open decrypts what Seal made. A wrong key, a changed file and a file
// sealed for another name all give ErrKeyLost.
func Open(key []byte, name string, blob []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	head := len(fileMagic) + 1
	if len(blob) < head+gcm.NonceSize()+gcm.Overhead() || !bytes.HasPrefix(blob, fileMagic) || blob[len(fileMagic)] != fileVersion {
		return nil, ErrKeyLost
	}
	nonce, body := blob[head:head+gcm.NonceSize()], blob[head+gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, body, aad(name))
	if err != nil {
		return nil, ErrKeyLost
	}
	return plain, nil
}

// Sealed reports whether blob looks like a sealed file.
func Sealed(blob []byte) bool { return bytes.HasPrefix(blob, fileMagic) }

func aad(name string) []byte { return []byte("passage:" + name) }

func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != keySize {
		return nil, fmt.Errorf("vault: key is %d bytes", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// anySealed reports whether the folder holds a sealed file.
func (v *Vault) anySealed() bool {
	entries, _ := os.ReadDir(v.dir)
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".bin") || e.Name() == PortableName {
			continue
		}
		f, err := os.Open(v.path(e.Name()))
		if err != nil {
			continue
		}
		head := make([]byte, len(fileMagic))
		n, _ := f.Read(head)
		f.Close()
		if Sealed(head[:n]) {
			return true
		}
	}
	return false
}

// loadKey returns the cached key or asks the store. With create it makes a
// new key when none exists and no sealed file needs the old one.
func (v *Vault) loadKey(create bool) ([]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.loadKeyLocked(create)
}

func (v *Vault) loadKeyLocked(create bool) ([]byte, error) {
	if v.blocked {
		return nil, ErrKeyUnavailable
	}
	if v.key != nil {
		return v.key, nil
	}
	key, err := v.keys.Load()
	if err == nil {
		if len(key) != keySize {
			return nil, ErrKeyLost
		}
		v.key = key
		return key, nil
	}
	if errors.Is(err, ErrKeyLost) {
		return nil, err
	}
	if !errors.Is(err, ErrNoKey) {
		// The store did not answer: the sealed data stays where it is,
		// nothing is replaced and no new key is made.
		return nil, v.block(err)
	}
	if !create {
		return nil, ErrNoKey
	}
	if v.anySealed() {
		return nil, ErrKeyLost
	}
	key = make([]byte, keySize)
	if _, err = rand.Read(key); err != nil {
		return nil, err
	}
	if err = os.MkdirAll(v.dir, 0o700); err != nil {
		return nil, err
	}
	if err = v.keys.Save(key); err != nil {
		return nil, v.block(err)
	}
	// The key must come back before anything is sealed with it.
	back, err := v.keys.Load()
	if err != nil || !bytes.Equal(back, key) {
		if err == nil {
			err = fmt.Errorf("vault: key not kept by the %s store", v.keys.Kind())
		}
		return nil, v.block(err)
	}
	v.key = key
	return key, nil
}

// block records that the store failed. Callers hold v.mu.
func (v *Vault) block(cause error) error {
	v.blocked = true
	return fmt.Errorf("%w: %v", ErrKeyUnavailable, cause)
}

// Block marks the vault unavailable until restart, for a failure the vault
// did not see itself (a key that could not be moved into the system store).
// No file is read, written or set aside afterwards.
func (v *Vault) Block() {
	v.mu.Lock()
	v.blocked = true
	v.mu.Unlock()
}

// Exists reports whether the sealed file is present.
func (v *Vault) Exists(name string) bool {
	_, err := os.Stat(v.path(name))
	return err == nil
}

// Read returns the content of a sealed file. os.ErrNotExist means there is
// none. ErrKeyLost means the file exists and cannot be opened.
func (v *Vault) Read(name string) ([]byte, error) {
	// A blocked vault knows nothing about its files: a missing one is no
	// proof that there is none.
	v.mu.Lock()
	blocked := v.blocked
	v.mu.Unlock()
	if blocked {
		return nil, ErrKeyUnavailable
	}
	blob, err := os.ReadFile(v.path(name))
	if err != nil {
		return nil, err
	}
	key, err := v.loadKey(false)
	if errors.Is(err, ErrNoKey) {
		return nil, ErrKeyLost
	}
	if err != nil {
		return nil, err
	}
	return Open(key, name, blob)
}

// Write seals data into the file atomically and reads it back before the
// old file is replaced.
func (v *Vault) Write(name string, data []byte) error {
	key, err := v.loadKey(true)
	if err != nil {
		return err
	}
	blob, err := Seal(key, name, data)
	if err != nil {
		return err
	}
	if back, err := Open(key, name, blob); err != nil || !bytes.Equal(back, data) {
		return errors.New("vault: sealed copy does not match")
	}
	return writeAtomic(v.path(name), blob)
}

// Remove deletes a sealed file.
func (v *Vault) Remove(name string) error {
	v.mu.Lock()
	blocked := v.blocked
	v.mu.Unlock()
	if blocked {
		return ErrKeyUnavailable
	}
	err := os.Remove(v.path(name))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// KeptCopies is how many older set-aside copies of one file stay on disk.
const KeptCopies = 3

// Reset is the way out of ErrKeyLost: sealed files that cannot be opened are
// kept as .lost (a later restored key may still open them), and the key is
// dropped so the next Write starts clean.
func (v *Vault) Reset() error {
	_, err := v.ResetKept()
	return err
}

// ResetKept is Reset that also returns where each file went. An earlier
// .lost with other bytes is never replaced: the new one is called
// .lost-<UTC time>, and at most KeptCopies of those stay.
func (v *Vault) ResetKept() (map[string]string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.blocked {
		return nil, ErrKeyUnavailable
	}
	kept := map[string]string{}
	entries, _ := os.ReadDir(v.dir)
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".bin") || name == PortableName {
			continue
		}
		if blob, err := os.ReadFile(v.path(name)); err == nil && Sealed(blob) {
			to := v.path(name) + ".lost"
			if old, err := os.ReadFile(to); err == nil {
				if bytes.Equal(old, blob) {
					if err := os.Remove(v.path(name)); err != nil {
						return kept, err
					}
					kept[name] = to
					continue
				}
				to += "-" + time.Now().UTC().Format("20060102T150405.000000000Z")
			}
			if err := os.Rename(v.path(name), to); err != nil {
				return kept, err
			}
			kept[name] = to
			PruneCopies(v.path(name)+".lost-", KeptCopies)
		}
	}
	v.key = nil
	return kept, v.keys.Remove()
}

// Copies lists the files named prefix*, sorted. It reads the directory
// instead of using filepath.Glob, so [ ] * ? in the path mean themselves.
func Copies(prefix string) []string {
	entries, _ := os.ReadDir(filepath.Dir(prefix))
	base := filepath.Base(prefix)
	var names []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), base) {
			names = append(names, filepath.Join(filepath.Dir(prefix), e.Name()))
		}
	}
	sort.Strings(names)
	return names
}

// PruneCopies deletes all but the newest keep files named prefix*; the
// timestamp in the name sorts them.
func PruneCopies(prefix string, keep int) {
	names := Copies(prefix)
	for len(names) > keep {
		os.Remove(names[0])
		names = names[1:]
	}
}

// Adopt moves a plain file into the vault. A plain file that is still there
// is always the newest copy (only an older app writes it), so it replaces
// the sealed one. The old file stays as .migrated until the next start finds
// the sealed copy readable; then it is deleted, so the secrets do not stay
// in plain form.
func (v *Vault) Adopt(plain, name string) (bool, error) {
	data, err := os.ReadFile(plain)
	if os.IsNotExist(err) {
		if _, e := os.Stat(plain + ".migrated"); e == nil {
			if _, e = v.Read(name); e == nil {
				os.Remove(plain + ".migrated")
			}
		}
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err = v.Write(name, data); err != nil {
		return false, err
	}
	back, err := v.Read(name)
	if err != nil || !bytes.Equal(back, data) {
		return false, errors.New("vault: migrated copy does not match")
	}
	if err = os.Rename(plain, plain+".migrated"); err != nil {
		return false, err
	}
	return true, nil
}

// writeAtomic writes through a temporary file and a rename.
func writeAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".vault-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// MoveKey copies the key of one store into another and checks it, then
// removes the old copy. A key the old store cannot give moves nothing. It
// returns false when the old store has no key.
func MoveKey(from, to KeyStore) (bool, error) {
	key, err := from.Load()
	if errors.Is(err, ErrNoKey) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err = to.Save(key); err != nil {
		return false, err
	}
	back, err := to.Load()
	if err != nil || !bytes.Equal(back, key) {
		to.Remove()
		return false, fmt.Errorf("vault: key not kept by the %s store: %v", to.Kind(), err)
	}
	if err = from.Remove(); err != nil {
		return true, fmt.Errorf("%w: %v", ErrLeftover, err)
	}
	return true, nil
}

// File is one sealed file as a plain reader and writer.
type File struct {
	V    *Vault
	Name string
}

func (f File) Read() ([]byte, error) { return f.V.Read(f.Name) }
func (f File) Write(b []byte) error  { return f.V.Write(f.Name, b) }

// Migrate makes use the store of this install. When use has no key yet, the
// key of the first store in from that has one is moved into it (checked, then
// removed from the old store). When use already has a key, a copy of the same
// key left in another store is removed, so the key does not stay where the
// protection of use is not. It returns the kind of the store the key came
// from, or "". A different key in an old store is left alone.
func Migrate(use KeyStore, from ...KeyStore) (string, error) {
	have, err := use.Load()
	if err != nil && !errors.Is(err, ErrNoKey) {
		return "", err
	}
	for _, old := range from {
		if errors.Is(err, ErrNoKey) {
			moved, e := MoveKey(old, use)
			if errors.Is(e, ErrLeftover) {
				return old.Kind(), e
			}
			if e != nil {
				return "", e
			}
			if moved {
				return old.Kind(), nil
			}
			continue
		}
		if k, e := old.Load(); e == nil && bytes.Equal(k, have) {
			if e = old.Remove(); e != nil {
				return "", fmt.Errorf("%w: %v", ErrLeftover, e)
			}
		}
	}
	return "", nil
}
