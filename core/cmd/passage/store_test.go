package main

import (
	"crypto/ed25519"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mrgluek/passage/core/internal/vault"
	"github.com/mrgluek/passage/core/tunnel"
)

// plainHits lists files in dir (other than the .migrated rollback copies and
// the log) that contain any of the secrets as text.
func plainHits(t *testing.T, dir string, secrets ...string) []string {
	t.Helper()
	var hits []string
	filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasSuffix(path, ".migrated") {
			return nil
		}
		b, _ := os.ReadFile(path)
		for _, s := range secrets {
			if s != "" && strings.Contains(string(b), s) {
				hits = append(hits, filepath.Base(path)+" has "+s[:min(len(s), 12)])
			}
		}
		return nil
	})
	return hits
}

func TestStoreKeepsSecretsOutOfPlainFiles(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(nil)
	invite := desktopInvite(t, key, true)
	a := newSubscriptionTestApp(t, "en")
	if err := a.subscribe(invite, false); err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	a.settings.Pass = "dummyproxypass0123456789abcdef"
	a.saveSettings()
	read := a.linkCfg.Subscriptions[0].ReadKey
	a.mu.Unlock()
	secrets := []string{invite, a.settings.Pass, "read_key", "wss://example.org/route", string(read)}
	if hits := plainHits(t, a.dir, secrets...); len(hits) != 0 {
		t.Fatalf("secrets in plain files: %v", hits)
	}
	for _, name := range []string{subStateName, secretsName, vault.PortableName} {
		if _, err := os.Stat(a.path(name)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A restart reads everything back, including the password and the invite.
	b := newApp(a.dir, "dev", "", "en", &fakePlatform{})
	if b.settings.Pass != "dummyproxypass0123456789abcdef" || len(b.linkCfg.Subscriptions) != 1 || b.linkCfg.Subscriptions[0].Invite != invite {
		t.Fatal("state not restored")
	}
	if share, err := tunnel.ShareSubscription(b.linkCfg, b.linkCfg.Subscriptions[0].ID); err != nil || share.Invite != invite {
		t.Fatalf("share: %v", err)
	}
}

func TestStoreMigratesOldPlainFiles(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(nil)
	invite := desktopInvite(t, key, true)
	// What 0.9.15 leaves: link.txt with a route link, subscriptions.json, pass in passage.ini.
	src := newSubscriptionTestApp(t, "en")
	if err := src.subscribe(invite, false); err != nil {
		t.Fatal(err)
	}
	state, err := src.stateFile().Read()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "subscriptions.json"), state, 0600)
	os.WriteFile(filepath.Join(dir, linkName), []byte(invite+"\n"), 0600)
	os.WriteFile(filepath.Join(dir, iniName), []byte("[proxy]\nport=23456\nuser=olduser\npass=oldpassword1234\nrunning=false\n"), 0600)

	a := newApp(dir, "dev", "", "en", &fakePlatform{})
	if a.settings.Pass != "oldpassword1234" || a.settings.User != "olduser" || a.settings.Port != 23456 {
		t.Fatalf("settings changed: %+v", a.settings)
	}
	if len(a.linkCfg.Subscriptions) != 1 || a.linkCfg.Subscriptions[0].Invite != invite {
		t.Fatal("subscription lost in migration")
	}
	for _, old := range []string{"subscriptions.json", linkName} {
		if _, err := os.Stat(filepath.Join(dir, old)); err == nil {
			t.Errorf("%s still in plain form", old)
		}
	}
	if ini, _ := os.ReadFile(filepath.Join(dir, iniName)); strings.Contains(string(ini), "oldpassword1234") || strings.Contains(string(ini), "pass=") {
		t.Fatal("passage.ini still has the password")
	}
	if hits := plainHits(t, dir, invite, "oldpassword1234", "read_key"); len(hits) != 0 {
		t.Fatalf("secrets in plain files: %v", hits)
	}
	// The rollback copies exist for one start.
	for _, name := range []string{"subscriptions.json.migrated", linkName + ".migrated", iniName + ".migrated"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("no rollback copy %s", name)
		}
	}
	b := newApp(dir, "dev", "", "en", &fakePlatform{})
	if b.settings.Pass != "oldpassword1234" || len(b.linkCfg.Subscriptions) != 1 {
		t.Fatal("second start lost data")
	}
	for _, name := range []string{"subscriptions.json.migrated", linkName + ".migrated", iniName + ".migrated"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			t.Errorf("%s kept after a good second start", name)
		}
	}
}

func TestStoreLinkTxtInboxIsSealedWhenValidKeptWhenNot(t *testing.T) {
	a := newSubscriptionTestApp(t, "en")
	os.WriteFile(a.path(linkName), []byte("not a link\n"), 0600)
	a.mu.Lock()
	a.loadLink()
	a.mu.Unlock()
	if a.linkErr == "" {
		t.Fatal("bad link.txt accepted")
	}
	if _, err := os.Stat(a.path(linkName)); err != nil {
		t.Fatal("a bad link.txt was taken away")
	}
	if a.linkText() != "not a link\n" {
		t.Fatal("bad file not shown for fixing")
	}
	// A valid file dropped in while the app runs is sealed and deleted at
	// once: no plain copy is left behind until the next start.
	good := testLink("t.example.org") + "\n"
	os.WriteFile(a.path(linkName), []byte(good), 0600)
	a.mu.Lock()
	a.loadLink()
	a.mu.Unlock()
	if a.linkErr != "" || !a.hasLink() {
		t.Fatalf("valid link.txt not imported: %q", a.linkErr)
	}
	for _, name := range []string{linkName, linkName + ".migrated"} {
		if _, err := os.Stat(a.path(name)); err == nil {
			t.Errorf("%s left in the folder", name)
		}
	}
	if b, err := a.vault.Read(linkBinName); err != nil || string(b) != good {
		t.Fatalf("link.bin: %q %v", b, err)
	}
	if hits := plainHits(t, a.dir, "t.example.org"); len(hits) != 0 {
		t.Fatalf("link in plain files: %v", hits)
	}
}

func TestStoreLinkTxtFoundAtStartKeepsRollbackCopy(t *testing.T) {
	dir := t.TempDir()
	good := testLink("t.example.org") + "\n"
	os.WriteFile(filepath.Join(dir, linkName), []byte(good), 0600)
	a := newApp(dir, "dev", "", "en", &fakePlatform{})
	if !a.hasLink() {
		t.Fatal("link not imported")
	}
	if _, err := os.Stat(filepath.Join(dir, linkName+".migrated")); err != nil {
		t.Fatal("no rollback copy for the file found at start")
	}
	newApp(dir, "dev", "", "en", &fakePlatform{})
	if _, err := os.Stat(filepath.Join(dir, linkName+".migrated")); err == nil {
		t.Fatal("rollback copy kept after a good second start")
	}
}

func TestStoreLostNoticeClearedByLinkTxtImport(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(nil)
	a := newSubscriptionTestApp(t, "en")
	if err := a.subscribe(desktopInvite(t, key, true), false); err != nil {
		t.Fatal(err)
	}
	os.Remove(a.path(vault.PortableName))
	b := newApp(a.dir, "dev", "", "en", &fakePlatform{})
	if !b.storeLost {
		t.Fatal("not lost")
	}
	os.WriteFile(b.path(linkName), []byte(testLink("t.example.org")+"\n"), 0600)
	b.mu.Lock()
	b.loadLink()
	b.mu.Unlock()
	if b.storeLost || b.settings.StoreLost {
		t.Fatal("lost-key notice stays after the link was imported")
	}
	if c := newApp(a.dir, "dev", "", "en", &fakePlatform{}); c.storeLost {
		t.Fatal("notice back after restart")
	}
}

func TestStoreLostNoticeKeptWhenSubscribeCannotSave(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(nil)
	invite := desktopInvite(t, key, true)
	a := newSubscriptionTestApp(t, "en")
	if err := a.subscribe(invite, false); err != nil {
		t.Fatal(err)
	}
	os.Remove(a.path(vault.PortableName))
	b := newApp(a.dir, "dev", "", "en", &fakePlatform{})
	b.subscriptionRefreshing = true
	// A directory in the way makes saving the state fail.
	if err := os.Mkdir(b.path(subStateName), 0700); err != nil {
		t.Fatal(err)
	}
	if err := b.subscribe(invite, false); err == nil {
		t.Fatal("save failure ignored")
	}
	if !b.storeLost || !b.settings.StoreLost {
		t.Fatal("lost-key notice dropped although nothing was saved")
	}
}

func TestStoreLostKeyIsSaidPlainlyAndNothingIsDeleted(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(nil)
	invite := desktopInvite(t, key, true)
	a := newSubscriptionTestApp(t, "en")
	if err := a.subscribe(invite, false); err != nil {
		t.Fatal(err)
	}
	oldPass := a.settings.Pass
	sealed, _ := os.ReadFile(a.path(subStateName))
	// A restored backup or a moved folder: the key file is not there.
	if err := os.Remove(a.path(vault.PortableName)); err != nil {
		t.Fatal(err)
	}
	b := newApp(a.dir, "dev", "", "en", &fakePlatform{})
	if !b.storeLost || b.hasLink() {
		t.Fatalf("lost key not noticed: lost=%v has=%v", b.storeLost, b.hasLink())
	}
	if v := b.linkView(false); !strings.Contains(v.Error, "Import the link again") {
		t.Fatalf("no plain message: %q", v.Error)
	}
	if b.settings.Pass == oldPass {
		t.Fatal("password kept although its sealed copy cannot be read")
	}
	if kept, err := os.ReadFile(a.path(subStateName + ".lost")); err != nil || string(kept) != string(sealed) {
		t.Fatalf("sealed state not kept as .lost: %v", err)
	}
	// The notice survives a restart until a link is imported.
	c := newApp(a.dir, "dev", "", "en", &fakePlatform{})
	if !c.storeLost || !strings.Contains(c.linkView(false).Error, "Import the link again") {
		t.Fatal("notice gone after restart")
	}
	if err := c.subscribe(invite, false); err != nil {
		t.Fatal(err)
	}
	d := newApp(a.dir, "dev", "", "en", &fakePlatform{})
	if d.storeLost || len(d.linkCfg.Subscriptions) != 1 {
		t.Fatal("import after a lost key did not stick")
	}
}

func TestReportNeverHoldsStoreFiles(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(nil)
	invite := desktopInvite(t, key, true)
	a := newSubscriptionTestApp(t, "en")
	down := t.TempDir()
	a.downloads = func() string { return down }
	a.reveal = func(string, ...string) error { return nil }
	if err := a.subscribe(invite, false); err != nil {
		t.Fatal(err)
	}
	a.log.add("share: %s", invite)
	var secrets []string
	for _, name := range []string{vault.PortableName, subStateName, linkBinName, secretsName} {
		b, err := os.ReadFile(a.path(name))
		if err != nil {
			continue
		}
		secrets = append(secrets, string(b))
	}
	path, _, err := a.saveReport()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	text := string(b)
	for _, s := range secrets {
		if strings.Contains(text, s) {
			t.Fatal("report contains a store file")
		}
	}
	for _, bad := range []string{invite, vault.PortableName, subStateName, "read_key"} {
		if strings.Contains(text, bad) {
			t.Errorf("report mentions %q", bad)
		}
	}
}

type busyKeys struct{ vault.Portable }

func (busyKeys) Load() ([]byte, error) { return nil, errors.New("locked") }

func TestStoreUnavailableKeepsEverythingAndSaysSo(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(nil)
	invite := desktopInvite(t, key, true)
	a := newSubscriptionTestApp(t, "en")
	if err := a.subscribe(invite, false); err != nil {
		t.Fatal(err)
	}
	sealed, _ := os.ReadFile(a.path(subStateName))
	pass := a.settings.Pass
	old := keyStoresFor
	keyStoresFor = func(dir string) (vault.KeyStore, []vault.KeyStore) {
		return busyKeys{vault.PortableIn(dir)}, nil
	}
	b := newApp(a.dir, "dev", "", "en", &fakePlatform{})
	keyStoresFor = old
	if !b.storeBusy || b.storeLost {
		t.Fatalf("busy=%v lost=%v", b.storeBusy, b.storeLost)
	}
	if v := b.linkView(false); !strings.Contains(v.Error, "did not answer") {
		t.Fatalf("message %q", v.Error)
	}
	for _, name := range []string{subStateName, secretsName, vault.PortableName} {
		if _, err := os.Stat(a.path(name)); err != nil {
			t.Errorf("%s gone: %v", name, err)
		}
	}
	if kept, _ := os.ReadFile(a.path(subStateName)); string(kept) != string(sealed) {
		t.Fatal("sealed state changed")
	}
	if _, err := os.Stat(a.path(subStateName + ".lost")); err == nil {
		t.Fatal("set aside as lost on a transient error")
	}
	// The store answers again at the next start: nothing was lost.
	c := newApp(a.dir, "dev", "", "en", &fakePlatform{})
	if c.settings.Pass != pass || len(c.linkCfg.Subscriptions) != 1 {
		t.Fatal("data lost after a store that did not answer")
	}
}

type busyOnce struct {
	vault.Portable
	busy bool
}

func (b *busyOnce) Load() ([]byte, error) {
	if b.busy {
		return nil, errors.New("locked")
	}
	return b.Portable.Load()
}

func TestStoreUnavailableDuringMigrationKeepsPasswordInIni(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, iniName), []byte("[proxy]\nport=23456\nuser=u\npass=keepme1234\nrunning=false\n"), 0600)
	old := keyStoresFor
	keyStoresFor = func(dir string) (vault.KeyStore, []vault.KeyStore) {
		return &busyOnce{vault.PortableIn(dir), true}, nil
	}
	a := newApp(dir, "dev", "", "en", &fakePlatform{})
	keyStoresFor = old
	a.saveSettings()
	ini, _ := os.ReadFile(filepath.Join(dir, iniName))
	if !strings.Contains(string(ini), "pass=keepme1234") {
		t.Fatalf("password dropped from passage.ini although it was not sealed:\n%s", ini)
	}
	b := newApp(dir, "dev", "", "en", &fakePlatform{})
	if b.settings.Pass != "keepme1234" {
		t.Fatalf("got %q", b.settings.Pass)
	}
	if ini, _ = os.ReadFile(filepath.Join(dir, iniName)); strings.Contains(string(ini), "keepme1234") {
		t.Fatal("password stays in passage.ini after the store works")
	}
}

// toggle is a key store that can be locked and unlocked while the app runs.
type toggle struct {
	vault.Portable
	locked, noSave bool
}

func (b *toggle) Load() ([]byte, error) {
	if b.locked {
		return nil, errors.New("locked")
	}
	return b.Portable.Load()
}

func (b *toggle) Save(k []byte) error {
	if b.noSave {
		return errors.New("denied")
	}
	return b.Portable.Save(k)
}

func withKeys(t *testing.T, k func(dir string) vault.KeyStore) {
	t.Helper()
	old := keyStoresFor
	keyStoresFor = func(dir string) (vault.KeyStore, []vault.KeyStore) { return k(dir), nil }
	t.Cleanup(func() { keyStoresFor = old })
}

func TestStoreRecoveredKeychainDoesNotOverwriteSealedPassword(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(nil)
	a := newSubscriptionTestApp(t, "en")
	if err := a.subscribe(desktopInvite(t, key, true), false); err != nil {
		t.Fatal(err)
	}
	pass := a.settings.Pass
	secrets, _ := os.ReadFile(a.path(secretsName))
	state, _ := os.ReadFile(a.path(subStateName))
	store := &toggle{locked: true}
	withKeys(t, func(dir string) vault.KeyStore { store.Portable = vault.PortableIn(dir); return store })
	b := newApp(a.dir, "dev", "", "en", &fakePlatform{})
	if !b.storeBusy {
		t.Fatal("busy not noticed")
	}
	// The user unlocks the keychain; the running app saves its settings,
	// changes the link and so on, all with placeholder values.
	store.locked = false
	b.mu.Lock()
	b.saveSettings()
	b.mu.Unlock()
	b.saveLink(testLink("t.example.org"))
	if got, _ := os.ReadFile(a.path(secretsName)); string(got) != string(secrets) {
		t.Fatal("secrets.bin overwritten with the throwaway password")
	}
	if got, _ := os.ReadFile(a.path(subStateName)); string(got) != string(state) {
		t.Fatal("subscription.bin overwritten")
	}
	// After a restart everything is back.
	keyStoresFor = func(dir string) (vault.KeyStore, []vault.KeyStore) { return vault.PortableIn(dir), nil }
	c := newApp(a.dir, "dev", "", "en", &fakePlatform{})
	if c.settings.Pass != pass || len(c.linkCfg.Subscriptions) != 1 {
		t.Fatal("data lost")
	}
}

func TestStoreFirstStartWithKeychainDenyingNewKeyLosesNothing(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(nil)
	src := newSubscriptionTestApp(t, "en")
	if err := src.subscribe(desktopInvite(t, key, true), false); err != nil {
		t.Fatal(err)
	}
	state, _ := src.stateFile().Read()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "subscriptions.json"), state, 0600)
	os.WriteFile(filepath.Join(dir, iniName), []byte("[proxy]\nport=23456\nuser=u\npass=keepme1234\nrunning=false\n"), 0600)
	// No key yet and the store refuses to take one (locked or denied).
	store := &toggle{noSave: true}
	withKeys(t, func(d string) vault.KeyStore { store.Portable = vault.PortableIn(d); return store })
	a := newApp(dir, "dev", "", "en", &fakePlatform{})
	if !a.storeBusy {
		t.Fatal("a store that refuses a new key is not reported as busy")
	}
	if v := a.linkView(false); !strings.Contains(v.Error, "did not answer") {
		t.Fatalf("message %q", v.Error)
	}
	if v := a.view(); !strings.Contains(v.Error, "did not answer") {
		t.Fatalf("home shows %q", v.Error)
	}
	if _, err := os.Stat(filepath.Join(dir, "subscriptions.json")); err != nil {
		t.Fatal("subscriptions.json taken away")
	}
	if ini, _ := os.ReadFile(filepath.Join(dir, iniName)); !strings.Contains(string(ini), "pass=keepme1234") {
		t.Fatalf("password dropped from passage.ini: %s", ini)
	}
	// The store works at the next start: nothing was lost.
	keyStoresFor = func(d string) (vault.KeyStore, []vault.KeyStore) { return vault.PortableIn(d), nil }
	b := newApp(dir, "dev", "", "en", &fakePlatform{})
	if b.settings.Pass != "keepme1234" || len(b.linkCfg.Subscriptions) != 1 {
		t.Fatal("data lost after a denied first start")
	}
}

func TestStoreLostShownOnHome(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(nil)
	a := newSubscriptionTestApp(t, "en")
	if err := a.subscribe(desktopInvite(t, key, true), false); err != nil {
		t.Fatal(err)
	}
	os.Remove(a.path(vault.PortableName))
	b := newApp(a.dir, "dev", "", "en", &fakePlatform{})
	if v := b.view(); !strings.Contains(v.Error, "Import the link again") {
		t.Fatalf("home shows %q", v.Error)
	}
}

// Run with -race: saveLink used to touch the app state outside the lock
// (through the lost-key handling in combineLink) while other calls held it.
func TestStoreSaveLinkRacesWithViews(t *testing.T) {
	a := newSubscriptionTestApp(t, "en")
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				a.view()
				a.linkView(true)
			}
		}
	}()
	for i := 0; i < 150; i++ {
		a.mu.Lock()
		a.vault.Write(linkBinName, []byte(testLink("t.example.org")+"\n"))
		// The key goes missing behind the running app's back.
		os.Remove(a.path(vault.PortableName))
		a.vault = vault.New(a.dir, vault.PortableIn(a.dir))
		a.mu.Unlock()
		a.saveLink(testLink("v.example.org"))
	}
	close(stop)
	<-done
}

func TestStoreFailedKeyMigrationBlocksInsteadOfLosingKey(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(nil)
	a := newSubscriptionTestApp(t, "en")
	if err := a.subscribe(desktopInvite(t, key, true), false); err != nil {
		t.Fatal(err)
	}
	pass := a.settings.Pass
	// The key is still in portable.bin; the system store in use refuses it.
	denied := &toggle{noSave: true}
	old := keyStoresFor
	keyStoresFor = func(dir string) (vault.KeyStore, []vault.KeyStore) {
		denied.Portable = vault.PortableIn(filepath.Join(dir, "elsewhere"))
		return denied, []vault.KeyStore{vault.PortableIn(dir)}
	}
	b := newApp(a.dir, "dev", "", "en", &fakePlatform{})
	keyStoresFor = old
	if !b.storeBusy || b.storeLost {
		t.Fatalf("busy=%v lost=%v", b.storeBusy, b.storeLost)
	}
	for _, name := range []string{subStateName, secretsName, vault.PortableName} {
		if _, err := os.Stat(a.path(name)); err != nil {
			t.Errorf("%s gone: %v", name, err)
		}
		if _, err := os.Stat(a.path(name + ".lost")); err == nil {
			t.Errorf("%s set aside as lost on a failed key move", name)
		}
	}
	if b.settings.StoreLost {
		t.Fatal("store_lost written to passage.ini")
	}
	// The next start, with a working store, has everything.
	c := newApp(a.dir, "dev", "", "en", &fakePlatform{})
	if c.settings.Pass != pass || len(c.linkCfg.Subscriptions) != 1 {
		t.Fatal("data lost after a key move that failed")
	}
}

func TestStoreBusyShownEvenWhenLinkTxtIsLoaded(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, linkName), []byte(testLink("t.example.org")+"\n"), 0600)
	store := &toggle{noSave: true}
	withKeys(t, func(d string) vault.KeyStore { store.Portable = vault.PortableIn(d); return store })
	a := newApp(dir, "dev", "", "en", &fakePlatform{})
	if !a.hasLink() {
		t.Fatal("link.txt not loaded")
	}
	if !a.storeBusy {
		t.Fatal("not busy")
	}
	if v := a.view(); !strings.Contains(v.Error, "did not answer") {
		t.Fatalf("home shows %q", v.Error)
	}
	if v := a.linkView(false); !strings.Contains(v.Error, "did not answer") {
		t.Fatalf("settings shows %q", v.Error)
	}
	if _, err := os.Stat(filepath.Join(dir, linkName)); err != nil {
		t.Fatal("link.txt taken away although it was not sealed")
	}
}

// memKeys is a key store in memory that counts its calls.
type memKeys struct {
	kind  string
	key   []byte
	loads int
	err   error // returned by Load when set
}

func (m *memKeys) Kind() string { return m.kind }
func (m *memKeys) Load() ([]byte, error) {
	m.loads++
	if m.err != nil {
		return nil, m.err
	}
	if m.key == nil {
		return nil, vault.ErrNoKey
	}
	return m.key, nil
}
func (m *memKeys) Save(k []byte) error { m.key = k; return nil }
func (m *memKeys) Remove() error       { m.key = nil; return nil }

// sealedFolder returns a data folder with sealed files made by a normal app.
func sealedFolder(t *testing.T) (dir, pass string) {
	t.Helper()
	_, key, _ := ed25519.GenerateKey(nil)
	a := newSubscriptionTestApp(t, "en")
	if err := a.subscribe(desktopInvite(t, key, true), false); err != nil {
		t.Fatal(err)
	}
	return a.dir, a.settings.Pass
}

func TestStoreOldKeyThatCannotBeOpenedIsALostKeyNotABusyStore(t *testing.T) {
	cases := map[string]func(dir string) (*memKeys, vault.KeyStore){
		// A Scoop folder moved to another user, opened by a zip build.
		"dpapi lost into portable": func(dir string) (*memKeys, vault.KeyStore) {
			return &memKeys{kind: "portable"}, &memKeys{kind: "dpapi", err: errors.Join(vault.ErrKeyLost, errors.New("The data is invalid"))}
		},
		// A damaged portable.bin when the key store in use is empty.
		"damaged portable.bin": func(dir string) (*memKeys, vault.KeyStore) {
			os.WriteFile(filepath.Join(dir, vault.PortableName), []byte("damaged"), 0600)
			return &memKeys{kind: "keychain"}, vault.PortableIn(dir)
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			dir, _ := sealedFolder(t)
			os.Remove(filepath.Join(dir, vault.PortableName))
			use, from := setup(dir)
			old := keyStoresFor
			keyStoresFor = func(string) (vault.KeyStore, []vault.KeyStore) { return use, []vault.KeyStore{from} }
			b := newApp(dir, "dev", "", "en", &fakePlatform{})
			keyStoresFor = old
			if b.storeBusy {
				t.Fatal("a lost key was taken for a store that did not answer: the loss would repeat at every start")
			}
			if !b.storeLost || !b.settings.StoreLost {
				t.Fatal("lost key not reported")
			}
			if v := b.linkView(false); !strings.Contains(v.Error, "Import the link again") {
				t.Fatalf("message %q", v.Error)
			}
			if _, err := os.Stat(filepath.Join(dir, subStateName+".lost")); err != nil {
				t.Fatal("sealed state not kept as .lost")
			}
			// The next start is not stuck: a link can be imported again.
			if err := b.saveLink(testLink("t.example.org")); err != nil {
				t.Fatalf("cannot import again: %v", err)
			}
		})
	}
}

func TestStoreFailedKeyMoveAsksTheStoreInUseOnce(t *testing.T) {
	use := &memKeys{kind: "keychain", err: errors.New("denied")}
	old := keyStoresFor
	keyStoresFor = func(string) (vault.KeyStore, []vault.KeyStore) {
		return use, []vault.KeyStore{vault.PortableIn(t.TempDir())}
	}
	defer func() { keyStoresFor = old }()
	v, note := newVault(t.TempDir())
	if use.loads > 1 {
		t.Fatalf("the key store in use was asked %d times: the user would see a second prompt", use.loads)
	}
	if note == "" {
		t.Fatal("no note")
	}
	if _, err := v.Read("subscription.bin"); !errors.Is(err, vault.ErrKeyUnavailable) {
		t.Fatalf("vault not blocked after an unavailable store: %v", err)
	}
}
