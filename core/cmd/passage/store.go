package main

import (
	"encoding/json"
	"errors"
	"os"
	"strings"

	"github.com/mrgluek/passage/core/internal/vault"
	"github.com/mrgluek/passage/core/tunnel"
)

// Sealed files in the data folder. The key is in portable.bin, or in the
// system store where the platform has one (see keystore_*.go).
const (
	subStateName = "subscription.bin" // subscription state, invite included
	linkBinName  = "link.bin"         // the link text (routes and invites)
	secretsName  = "secrets.bin"      // the proxy password
)

// memState lets a state that was read once be restored from.
type memState []byte

func (m memState) Read() ([]byte, error) { return m, nil }
func (memState) Write([]byte) error      { return errors.New("read only") }

func (a *App) stateFile() tunnel.StateFile { return vault.File{V: a.vault, Name: subStateName} }

type secretsFile struct {
	Pass string `json:"pass"`
}

// openStore moves what older versions kept in plain files into the sealed
// ones: subscriptions.json, the link text (see loadLink) and the proxy
// password. Each old file is kept as .migrated until the next start finds
// the sealed copy readable, then deleted. A sealed file the key does not
// open is never replaced: it is set aside as .lost and the window says the
// link must be imported again.
func (a *App) openStore(legacyPass bool) {
	if a.vault == nil {
		return
	}
	a.storeLost = a.settings.StoreLost
	if _, err := a.vault.Adopt(a.path("subscriptions.json"), subStateName); err != nil {
		a.storeFailed(err)
		a.vault.Adopt(a.path("subscriptions.json"), subStateName)
	}
	if _, ok := a.readLinkTxt(); !ok {
		if _, err := os.Stat(a.path(linkName + ".migrated")); err == nil {
			if _, err = a.vault.Read(linkBinName); err == nil || os.IsNotExist(err) {
				os.Remove(a.path(linkName + ".migrated"))
			}
		}
	}
	if legacyPass {
		// passage.ini is rewritten without the password; the old copy is the rollback.
		err := a.writeSecrets()
		if errors.Is(err, vault.ErrKeyLost) {
			a.storeFailed(err)
			err = a.writeSecrets()
		}
		if err != nil {
			// Not sealed: the password stays in passage.ini, nothing is lost.
			a.storeFailed(err)
			return
		}
		if b, err := os.ReadFile(a.path(iniName)); err == nil {
			_ = os.WriteFile(a.path(iniName)+".migrated", b, 0o600)
		}
		a.settings.legacyPass = false
		a.saveSettings()
		return
	}
	raw, err := a.vault.Read(secretsName)
	switch {
	case err == nil:
		var s secretsFile
		if json.Unmarshal(raw, &s) == nil && s.Pass != "" {
			a.settings.Pass = s.Pass
		}
		a.secretPass = a.settings.Pass
		os.Remove(a.path(iniName) + ".migrated")
	case os.IsNotExist(err):
		a.writeSecrets() // a new password from loadSettings
	default:
		a.storeFailed(err)
	}
}

// storeFailed handles an unreadable sealed file.
func (a *App) storeFailed(err error) {
	if errors.Is(err, vault.ErrKeyUnavailable) {
		// A locked or denied key store: the files are fine, nothing is moved.
		a.event("private files not opened: key store not available")
		a.storeBusy = true
		return
	}
	if !errors.Is(err, vault.ErrKeyLost) {
		a.event("private files: %v", err)
		return
	}
	a.event("private files cannot be decrypted: key missing or changed")
	if e := a.vault.Reset(); e != nil {
		a.event("private files not set aside: %v", e)
		return
	}
	a.storeLost = true
	a.settings.StoreLost = true
	a.writeSecrets() // the proxy password was sealed too: a new one
	a.saveSettings()
}

// writeSecrets seals the proxy password when it changed.
func (a *App) writeSecrets() error {
	if a.vault == nil || a.settings.Pass == a.secretPass && a.vault.Exists(secretsName) {
		return nil
	}
	raw, _ := json.Marshal(secretsFile{a.settings.Pass})
	if err := a.vault.Write(secretsName, raw); err != nil {
		return err
	}
	a.secretPass = a.settings.Pass
	return nil
}

// readLinkTxt returns link.txt (or link.txt.txt) when it exists. It is the
// way older versions kept the link, and it still works as an inbox: loadLink
// seals what it finds and takes the file away.
func (a *App) readLinkTxt() (string, bool) {
	b, err := os.ReadFile(linkFile(a.dir))
	if err != nil {
		return "", false
	}
	return string(b), true
}

// linkText is the link text: link.txt when it is there (it is newer than
// link.bin), else the sealed one.
func (a *App) linkText() string {
	if text, ok := a.readLinkTxt(); ok {
		return text
	}
	if a.vault == nil {
		return ""
	}
	b, err := a.vault.Read(linkBinName)
	if err != nil {
		if errors.Is(err, vault.ErrKeyLost) {
			a.storeFailed(err)
		}
		return ""
	}
	return string(b)
}

// writeLinkText seals the link text; empty text removes the sealed file.
func (a *App) writeLinkText(text string) error {
	if a.vault == nil {
		return errors.New("no private store")
	}
	write := func() error {
		if strings.TrimSpace(text) == "" {
			return a.vault.Remove(linkBinName)
		}
		return a.vault.Write(linkBinName, []byte(text))
	}
	err := write()
	if errors.Is(err, vault.ErrKeyLost) {
		a.storeFailed(err)
		err = write()
	}
	return err
}

// consumeLinkTxt seals link.txt and takes it out of the folder. It stays
// as link.txt.migrated until the next start, as a rollback copy.
func (a *App) consumeLinkTxt(text string) error {
	if err := a.writeLinkText(text); err != nil {
		return err
	}
	path := linkFile(a.dir)
	if err := os.Rename(path, a.path(linkName+".migrated")); err != nil {
		return err
	}
	if path == a.path(linkName) {
		os.Remove(path + ".txt")
	}
	return nil
}

// clearStoreLost drops the "import the link again" notice once the user has.
func (a *App) clearStoreLost() {
	if a.storeLost || a.settings.StoreLost {
		a.storeLost, a.settings.StoreLost = false, false
		a.saveSettings()
	}
}
