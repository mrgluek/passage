//go:build darwin

package vault

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

const (
	keychainService = "info.gluek.passage.vault"
	securityTool    = "/usr/bin/security"
	// security exits with 44 when the item does not exist.
	errNotFound = 44
)

// Keychain keeps the key in the user's login keychain as a generic
// password, through Apple's /usr/bin/security.
//
// Going through that tool is deliberate. An item made by the app itself is
// tied to the app's code signature, and an ad hoc signature changes with
// every build, so each update would ask the user to allow access again
// (measured, see the project notes). The tool is signed by Apple and stays the
// same, so the item is readable across updates without a prompt. The price
// is that any program of the same user can run the tool and read the key:
// the keychain protects against other users, copies of the folder and
// backups of it, not against malware running as this user.
//
// The item is not synced (no iCloud Keychain) and does not leave this Mac.
// The key is hex text in the item. It reaches the tool on standard input
// only, never as an argument.
type Keychain struct{ Account string }

// KeychainFor names the item of a data folder.
func KeychainFor(dir string) Keychain {
	sum := sha256.Sum256([]byte(dir))
	return Keychain{Account: "key-" + hex.EncodeToString(sum[:8])}
}

func (Keychain) Kind() string { return "keychain" }

func (k Keychain) Load() ([]byte, error) {
	out, err := exec.Command(securityTool, "find-generic-password", "-s", keychainService, "-a", k.Account, "-w").Output()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		if exit.ExitCode() == errNotFound {
			return nil, ErrNoKey
		}
		return nil, fmt.Errorf("keychain: security exit %d", exit.ExitCode())
	}
	if err != nil {
		return nil, err
	}
	key, err := hex.DecodeString(strings.TrimSpace(string(out)))
	if err != nil {
		return nil, ErrKeyLost
	}
	return key, nil
}

func (k Keychain) Save(key []byte) error {
	// Updating an item in place (-U) asks for approval; deleting and adding
	// does not. -T names the only application that may read the item without
	// a prompt: the tool itself.
	if err := k.Remove(); err != nil {
		return fmt.Errorf("keychain: %w", err)
	}
	script := fmt.Sprintf("add-generic-password -T %s -s %s -a %s -w %s\n", securityTool, keychainService, k.Account, hex.EncodeToString(key))
	cmd := exec.Command(securityTool, "-i")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("keychain: %v: %s", err, bytes.TrimSpace(out))
	}
	// Interactive mode exits 0 on a failed command: read the item back.
	back, err := k.Load()
	if err != nil {
		return fmt.Errorf("keychain: the item was not stored: %w", err)
	}
	if !bytes.Equal(back, key) {
		return errors.New("keychain: the item was not stored")
	}
	return nil
}

func (k Keychain) Remove() error {
	err := exec.Command(securityTool, "delete-generic-password", "-s", keychainService, "-a", k.Account).Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == errNotFound {
		return nil
	}
	return err
}
