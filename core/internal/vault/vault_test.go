package vault

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func newTest(t *testing.T) (*Vault, string) {
	dir := t.TempDir()
	return New(dir, PortableIn(dir)), dir
}

func TestWriteReadRoundTrip(t *testing.T) {
	v, dir := newTest(t)
	secret := []byte(`{"read_key":"example-secret"}`)
	if err := v.Write("subscription.bin", secret); err != nil {
		t.Fatal(err)
	}
	got, err := v.Read("subscription.bin")
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("read %q, %v", got, err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "subscription.bin"))
	if bytes.Contains(raw, []byte("example-secret")) || bytes.Contains(raw, []byte("read_key")) {
		t.Fatal("sealed file shows its content")
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(filepath.Join(dir, PortableName))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("portable.bin mode %v, %v", fi, err)
		}
	}
	// A new process over the same folder reads it.
	if got, err = New(dir, PortableIn(dir)).Read("subscription.bin"); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("second vault read %q, %v", got, err)
	}
}

func TestMissingFile(t *testing.T) {
	v, _ := newTest(t)
	if _, err := v.Read("subscription.bin"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("got %v", err)
	}
}

func TestSwappedFileDoesNotOpen(t *testing.T) {
	v, dir := newTest(t)
	v.Write("a.bin", []byte("one"))
	v.Write("b.bin", []byte("two"))
	raw, _ := os.ReadFile(filepath.Join(dir, "a.bin"))
	os.WriteFile(filepath.Join(dir, "b.bin"), raw, 0o600)
	if _, err := v.Read("b.bin"); !errors.Is(err, ErrKeyLost) {
		t.Fatalf("got %v", err)
	}
}

func TestLostKeyIsReportedAndNothingIsReplaced(t *testing.T) {
	v, dir := newTest(t)
	v.Write("subscription.bin", []byte("data"))
	before, _ := os.ReadFile(filepath.Join(dir, "subscription.bin"))
	os.Remove(filepath.Join(dir, PortableName))

	fresh := New(dir, PortableIn(dir))
	if _, err := fresh.Read("subscription.bin"); !errors.Is(err, ErrKeyLost) {
		t.Fatalf("read: %v", err)
	}
	// Writing must not make a new key beside sealed files nobody can open.
	if err := fresh.Write("subscription.bin", []byte("new")); !errors.Is(err, ErrKeyLost) {
		t.Fatalf("write: %v", err)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "subscription.bin"))
	if !bytes.Equal(before, after) {
		t.Fatal("sealed file changed")
	}
	if _, err := os.Stat(filepath.Join(dir, PortableName)); err == nil {
		t.Fatal("a new key was made")
	}
}

func TestWrongKeyIsLost(t *testing.T) {
	v, dir := newTest(t)
	v.Write("subscription.bin", []byte("data"))
	other := bytes.Repeat([]byte{7}, keySize)
	PortableIn(dir).Save(other)
	if _, err := New(dir, PortableIn(dir)).Read("subscription.bin"); !errors.Is(err, ErrKeyLost) {
		t.Fatalf("got %v", err)
	}
}

func TestResetKeepsLostFiles(t *testing.T) {
	v, dir := newTest(t)
	v.Write("subscription.bin", []byte("data"))
	os.Remove(filepath.Join(dir, PortableName))
	fresh := New(dir, PortableIn(dir))
	if err := fresh.Reset(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "subscription.bin.lost")); err != nil {
		t.Fatalf("lost copy: %v", err)
	}
	if err := fresh.Write("subscription.bin", []byte("again")); err != nil {
		t.Fatal(err)
	}
	if got, _ := fresh.Read("subscription.bin"); string(got) != "again" {
		t.Fatalf("got %q", got)
	}
}

func TestAdoptKeepsOldUntilNextStart(t *testing.T) {
	v, dir := newTest(t)
	plain := filepath.Join(dir, "subscriptions.json")
	os.WriteFile(plain, []byte(`{"read_key":"abc"}`), 0o644)
	moved, err := v.Adopt(plain, "subscription.bin")
	if err != nil || !moved {
		t.Fatalf("adopt: %v %v", moved, err)
	}
	if _, err := os.Stat(plain); err == nil {
		t.Fatal("plain file still in place")
	}
	if b, err := os.ReadFile(plain + ".migrated"); err != nil || !strings.Contains(string(b), "abc") {
		t.Fatalf("no rollback copy: %v", err)
	}
	if got, _ := v.Read("subscription.bin"); string(got) != `{"read_key":"abc"}` {
		t.Fatalf("got %q", got)
	}
	// The next start finds the sealed copy readable and drops the old one.
	if moved, err = v.Adopt(plain, "subscription.bin"); moved || err != nil {
		t.Fatalf("second adopt: %v %v", moved, err)
	}
	if _, err := os.Stat(plain + ".migrated"); err == nil {
		t.Fatal(".migrated kept")
	}
}

func TestAdoptKeepsRollbackWhenSealedUnreadable(t *testing.T) {
	v, dir := newTest(t)
	plain := filepath.Join(dir, "subscriptions.json")
	os.WriteFile(plain, []byte("x"), 0o644)
	v.Adopt(plain, "subscription.bin")
	os.Remove(filepath.Join(dir, PortableName))
	if _, err := New(dir, PortableIn(dir)).Adopt(plain, "subscription.bin"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(plain + ".migrated"); err != nil {
		t.Fatal("the only readable copy was deleted")
	}
}

func TestAdoptPlainWinsOverSealed(t *testing.T) {
	v, dir := newTest(t)
	v.Write("subscription.bin", []byte("old"))
	plain := filepath.Join(dir, "subscriptions.json")
	os.WriteFile(plain, []byte("newer"), 0o600)
	v.Adopt(plain, "subscription.bin")
	if got, _ := v.Read("subscription.bin"); string(got) != "newer" {
		t.Fatalf("got %q", got)
	}
}

type failingStore struct{ Portable }

func (failingStore) Load() ([]byte, error) { return nil, errors.New("cannot decrypt") }

func TestUnavailableStoreIsNeitherLostNorNew(t *testing.T) {
	v, dir := newTest(t)
	v.Write("subscription.bin", []byte("data"))
	before, _ := os.ReadFile(filepath.Join(dir, "subscription.bin"))
	bad := New(dir, failingStore{PortableIn(dir)})
	if _, err := bad.Read("subscription.bin"); !errors.Is(err, ErrKeyUnavailable) || errors.Is(err, ErrKeyLost) {
		t.Fatalf("read: %v", err)
	}
	if err := bad.Write("subscription.bin", []byte("x")); !errors.Is(err, ErrKeyUnavailable) {
		t.Fatalf("write: %v", err)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "subscription.bin"))
	if !bytes.Equal(before, after) {
		t.Fatal("sealed file changed")
	}
	// The store comes back: everything reads again.
	if got, err := v.Read("subscription.bin"); err != nil || string(got) != "data" {
		t.Fatalf("after recovery: %q %v", got, err)
	}
}

func TestMoveKey(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	from, to := PortableIn(a), PortableIn(b)
	if moved, err := MoveKey(from, to); moved || err != nil {
		t.Fatalf("empty: %v %v", moved, err)
	}
	key := bytes.Repeat([]byte{3}, keySize)
	from.Save(key)
	if moved, err := MoveKey(from, to); !moved || err != nil {
		t.Fatalf("move: %v %v", moved, err)
	}
	if got, err := to.Load(); err != nil || !bytes.Equal(got, key) {
		t.Fatalf("to: %v", err)
	}
	if _, err := from.Load(); !errors.Is(err, ErrNoKey) {
		t.Fatal("old key not removed")
	}
}

func TestPortableFileIsNotText(t *testing.T) {
	v, dir := newTest(t)
	v.Write("x.bin", []byte("x"))
	b, _ := os.ReadFile(filepath.Join(dir, PortableName))
	if len(b) != 5+keySize {
		t.Fatalf("size %d", len(b))
	}
}

func TestMigrateMovesOrCleans(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	use, old := PortableIn(b), PortableIn(a)
	// Nothing anywhere: nothing happens.
	if from, err := Migrate(use, old); from != "" || err != nil {
		t.Fatalf("empty: %q %v", from, err)
	}
	key := bytes.Repeat([]byte{5}, keySize)
	old.Save(key)
	if from, err := Migrate(use, old); from != "portable" || err != nil {
		t.Fatalf("move: %q %v", from, err)
	}
	if k, _ := use.Load(); !bytes.Equal(k, key) {
		t.Fatal("key not moved")
	}
	// The same key left behind is removed; a different one is kept.
	old.Save(key)
	Migrate(use, old)
	if _, err := old.Load(); !errors.Is(err, ErrNoKey) {
		t.Fatal("copy of the key left in the old store")
	}
	other := bytes.Repeat([]byte{6}, keySize)
	old.Save(other)
	Migrate(use, old)
	if k, _ := old.Load(); !bytes.Equal(k, other) {
		t.Fatal("a different key was deleted")
	}
	if k, _ := use.Load(); !bytes.Equal(k, key) {
		t.Fatal("the current key was replaced")
	}
}

// flaky answers "locked" until it is unlocked, then works like a file store.
type flaky struct {
	Portable
	locked bool
}

func (f *flaky) Load() ([]byte, error) {
	if f.locked {
		return nil, errors.New("locked")
	}
	return f.Portable.Load()
}

func TestRecoveredStoreDoesNotOverwriteSealedData(t *testing.T) {
	v, dir := newTest(t)
	v.Write("secrets.bin", []byte("real"))
	before, _ := os.ReadFile(filepath.Join(dir, "secrets.bin"))
	store := &flaky{Portable: PortableIn(dir), locked: true}
	fresh := New(dir, store)
	if _, err := fresh.Read("secrets.bin"); !errors.Is(err, ErrKeyUnavailable) {
		t.Fatalf("read: %v", err)
	}
	// The store is unlocked while the app still holds placeholder values.
	store.locked = false
	if err := fresh.Write("secrets.bin", []byte("throwaway")); !errors.Is(err, ErrKeyUnavailable) {
		t.Fatalf("write after recovery: %v", err)
	}
	if err := fresh.Remove("secrets.bin"); !errors.Is(err, ErrKeyUnavailable) {
		t.Fatalf("remove after recovery: %v", err)
	}
	if err := fresh.Reset(); !errors.Is(err, ErrKeyUnavailable) {
		t.Fatalf("reset after recovery: %v", err)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "secrets.bin"))
	if !bytes.Equal(before, after) {
		t.Fatal("sealed file overwritten after the store recovered")
	}
	// A restart (new vault) reads it.
	if got, err := New(dir, PortableIn(dir)).Read("secrets.bin"); err != nil || string(got) != "real" {
		t.Fatalf("after restart: %q %v", got, err)
	}
}

type noSave struct{ Portable }

func (noSave) Save([]byte) error { return errors.New("denied") }

func TestFailedKeySaveIsUnavailableNotAFatalError(t *testing.T) {
	dir := t.TempDir()
	v := New(dir, noSave{PortableIn(dir)})
	err := v.Write("subscription.bin", []byte("x"))
	if !errors.Is(err, ErrKeyUnavailable) {
		t.Fatalf("got %v", err)
	}
	if !strings.Contains(err.Error(), "denied") {
		t.Fatalf("cause dropped: %v", err)
	}
}

func TestBlockedVaultDoesNotAnswerForMissingFiles(t *testing.T) {
	v, dir := newTest(t)
	v.Block()
	// A missing file proves nothing while the key store is unknown.
	if _, err := v.Read("subscription.bin"); !errors.Is(err, ErrKeyUnavailable) {
		t.Fatalf("read: %v", err)
	}
	if err := v.Write("subscription.bin", []byte("x")); !errors.Is(err, ErrKeyUnavailable) {
		t.Fatalf("write: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, PortableName)); err == nil {
		t.Fatal("a key was made")
	}
}

type stuck struct{ Portable }

func (stuck) Remove() error { return errors.New("read only") }

func TestMigrateLeftoverCopyIsNotAFailure(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	old := stuck{PortableIn(a)}
	key := bytes.Repeat([]byte{4}, keySize)
	old.Save(key)
	from, err := Migrate(PortableIn(b), old)
	if !errors.Is(err, ErrLeftover) || from != "portable" {
		t.Fatalf("%q %v", from, err)
	}
	if k, _ := PortableIn(b).Load(); !bytes.Equal(k, key) {
		t.Fatal("key not in the store in use")
	}
}

func TestResetNeverReplacesAnEarlierLostFile(t *testing.T) {
	_, dir := newTest(t)
	lost := filepath.Join(dir, "subscription.bin.lost")
	var firstSealed []byte
	for i := 0; i < 6; i++ {
		v := New(dir, PortableIn(dir))
		if err := v.Write("subscription.bin", []byte{byte('a' + i)}); err != nil {
			t.Fatal(err)
		}
		blob, _ := os.ReadFile(filepath.Join(dir, "subscription.bin"))
		if i == 0 {
			firstSealed = blob
		}
		os.Remove(filepath.Join(dir, PortableName)) // key lost
		fresh := New(dir, PortableIn(dir))
		kept, err := fresh.ResetKept()
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := os.ReadFile(kept["subscription.bin"]); !bytes.Equal(got, blob) {
			t.Fatalf("round %d: kept copy differs", i)
		}
	}
	if got, _ := os.ReadFile(lost); !bytes.Equal(got, firstSealed) {
		t.Fatal("first .lost was replaced")
	}
	m, _ := filepath.Glob(lost + "-*")
	if len(m) != KeptCopies {
		t.Fatalf("%d extra copies, want %d", len(m), KeptCopies)
	}
}

// Glob characters in the directory name must not change which files match.
func TestPruneCopiesWithGlobCharactersInPath(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "st[1]")
	sibling := filepath.Join(root, "st1")
	for _, d := range []string{dir, sibling} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, n := range []string{"a", "b", "c"} {
		os.WriteFile(filepath.Join(dir, "x.lost-"+n), nil, 0o600)
		os.WriteFile(filepath.Join(sibling, "x.lost-"+n), nil, 0o600)
	}
	PruneCopies(filepath.Join(dir, "x.lost-"), 1)
	left, _ := os.ReadDir(dir)
	if len(left) != 1 || left[0].Name() != "x.lost-c" {
		t.Errorf("state dir has %v", left)
	}
	if other, _ := os.ReadDir(sibling); len(other) != 3 {
		t.Errorf("sibling directory was touched: %v", other)
	}
}
