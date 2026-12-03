//go:build darwin

package vault

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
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
//
// File names a keychain file other than the login keychain. Only tests set
// it (a throwaway keychain); the app never does.
type Keychain struct {
	Account string
	File    string
}

// KeychainFor names the item of a data folder.
func KeychainFor(dir string) Keychain {
	sum := sha256.Sum256([]byte(dir))
	return Keychain{Account: "key-" + hex.EncodeToString(sum[:8])}
}

func (Keychain) Kind() string { return "keychain" }

// run is the only place a process is started: always /usr/bin/security.
// Tests replace it to look at the arguments without touching any keychain.
var run = func(stdin string, args ...string) ([]byte, error) {
	cmd := exec.Command(securityTool, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		// The key is read from stdout only; the tool's complaint goes to the error.
		return stdout.Bytes(), fmt.Errorf("%w: %s", err, bytes.TrimSpace(stderr.Bytes()))
	}
	return stdout.Bytes(), nil
}

// withFile appends the keychain file, when there is one, to the arguments.
func (k Keychain) withFile(args []string) []string {
	if k.File != "" {
		args = append(args, k.File)
	}
	return args
}

func (k Keychain) findArgs() []string {
	return k.withFile([]string{"find-generic-password", "-s", keychainService, "-a", k.Account, "-w"})
}

func (k Keychain) deleteArgs() []string {
	return k.withFile([]string{"delete-generic-password", "-s", keychainService, "-a", k.Account})
}

// addScript is the command for `security -i`. -T names the only application
// that may read the item without a prompt: the tool itself.
func (k Keychain) addScript(key []byte) string {
	line := fmt.Sprintf("add-generic-password -T %s -s %s -a %s -w %s", securityTool, keychainService, k.Account, hex.EncodeToString(key))
	if k.File != "" {
		line += " " + strconv.Quote(k.File)
	}
	return line + "\n"
}

func exitCode(err error) (int, bool) {
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode(), true
	}
	return 0, false
}

func (k Keychain) Load() ([]byte, error) {
	out, err := run("", k.findArgs()...)
	if code, ok := exitCode(err); ok {
		if code == errNotFound {
			return nil, ErrNoKey
		}
		return nil, fmt.Errorf("keychain: security exit %d", code)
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
	// does not.
	if err := k.Remove(); err != nil {
		return fmt.Errorf("keychain: %w", err)
	}
	if _, err := run(k.addScript(key), "-i"); err != nil {
		return fmt.Errorf("keychain: %w", err)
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
	_, err := run("", k.deleteArgs()...)
	if code, ok := exitCode(err); ok && code == errNotFound {
		return nil
	}
	return err
}
