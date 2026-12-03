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
