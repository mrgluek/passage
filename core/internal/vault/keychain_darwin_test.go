//go:build darwin

package vault

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// No test here may touch the user's login keychain. The tests that run the
// real tool use a throwaway keychain file made for the test, and run only on
// CI or when PASSAGE_KEYCHAIN_TEST=1 is set. The others replace run and never
// start a process.

// recorded replaces run for a test and returns what was asked of the tool.
func recorded(t *testing.T, answer func(stdin string, args []string) ([]byte, error)) *[][]string {
	t.Helper()
	var calls [][]string
	old := run
	run = func(stdin string, args ...string) ([]byte, error) {
		calls = append(calls, append([]string{stdin}, args...))
		return answer(stdin, args)
	}
	t.Cleanup(func() { run = old })
	return &calls
}

func TestKeychainOnlyAsksTheToolForTheItemWithItsOwnApproval(t *testing.T) {
	key := bytes.Repeat([]byte{1}, keySize)
	stored := false
	calls := recorded(t, func(stdin string, args []string) ([]byte, error) {
		if args[0] == "-i" {
			stored = true
		}
		if args[0] == "find-generic-password" {
			if !stored {
				return nil, &exec.ExitError{ProcessState: exitState(t, errNotFound)}
			}
			return []byte(hex.EncodeToString(key) + "\n"), nil
		}
		return nil, nil
	})
	k := Keychain{Account: "key-test"}
	if err := k.Save(key); err != nil {
		t.Fatal(err)
	}
	var sawAdd bool
	for _, c := range *calls {
		stdin, args := c[0], c[1:]
		if args[0] != "-i" && args[0] != "find-generic-password" && args[0] != "delete-generic-password" {
			t.Errorf("unexpected tool command %v", args)
		}
		line := stdin + " " + strings.Join(args, " ")
		for _, bad := range []string{" -U", " -A ", "set-generic-password-partition-list", "set-key-partition-list", "unlock-keychain", "login.keychain"} {
			if strings.Contains(line, bad) {
				t.Errorf("%q must not be used: %v", bad, c)
			}
		}
		if strings.Contains(stdin, "add-generic-password") {
			sawAdd = true
			if !strings.Contains(stdin, "-T "+securityTool+" ") {
				t.Errorf("add without -T %s: %q", securityTool, stdin)
			}
			if strings.Contains(stdin, hex.EncodeToString(key)) && len(args) != 1 {
				t.Errorf("the key reached the tool as an argument: %v", args)
			}
		}
		for _, a := range args {
			if strings.Contains(a, hex.EncodeToString(key)) {
				t.Errorf("the key is an argument: %v", args)
			}
		}
	}
	if !sawAdd {
		t.Fatal("nothing was added")
	}
}

func TestKeychainFileIsPassedLastAndOnlyWhenSet(t *testing.T) {
	plain := Keychain{Account: "a"}
	if got := plain.findArgs(); got[len(got)-1] != "-w" {
		t.Fatalf("login keychain asked for by name: %v", got)
	}
	if got := plain.deleteArgs(); got[len(got)-1] != "a" {
		t.Fatalf("login keychain asked for by name: %v", got)
	}
	k := Keychain{Account: "a", File: "/tmp/throwaway.keychain-db"}
	if got := k.findArgs(); got[len(got)-1] != k.File {
		t.Fatalf("%v", got)
	}
	if got := k.deleteArgs(); got[len(got)-1] != k.File {
		t.Fatalf("%v", got)
	}
	if script := k.addScript([]byte("x")); !strings.HasSuffix(script, ` "/tmp/throwaway.keychain-db"`+"\n") {
		t.Fatalf("%q", script)
	}
}

// exitState runs a process that exits with code, for an *exec.ExitError.
func exitState(t *testing.T, code int) *os.ProcessState {
	t.Helper()
	cmd := exec.Command("/bin/sh", "-c", "exit "+string(rune('0'+code/10))+string(rune('0'+code%10)))
	_ = cmd.Run()
	return cmd.ProcessState
}

// throwawayKeychain makes an unlocked keychain file used by one test and
// removes it afterwards. It never touches the login keychain.
func throwawayKeychain(t *testing.T) string {
	t.Helper()
	if os.Getenv("PASSAGE_KEYCHAIN_TEST") != "1" && os.Getenv("GITHUB_ACTIONS") != "true" {
		t.Skip("real keychain test: runs on CI or with PASSAGE_KEYCHAIN_TEST=1 (throwaway keychain only)")
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	password := hex.EncodeToString(raw)
	path := filepath.Join(t.TempDir(), "passage-test.keychain-db")
	if out, err := exec.Command(securityTool, "create-keychain", "-p", password, path).CombinedOutput(); err != nil {
		t.Skipf("cannot make a throwaway keychain here: %v: %s", err, bytes.TrimSpace(out))
	}
	t.Cleanup(func() {
		exec.Command(securityTool, "delete-keychain", path).Run()
		os.Remove(path)
	})
	if out, err := exec.Command(securityTool, "unlock-keychain", "-p", password, path).CombinedOutput(); err != nil {
		t.Skipf("cannot unlock the throwaway keychain here: %v: %s", err, bytes.TrimSpace(out))
	}
	return path
}

func TestKeychainRoundTrip(t *testing.T) {
	k := Keychain{Account: "key-roundtrip", File: throwawayKeychain(t)}
	if _, err := k.Load(); !errors.Is(err, ErrNoKey) {
		t.Fatalf("empty keychain: %v", err)
	}
	key := bytes.Repeat([]byte{0xab}, keySize)
	if err := k.Save(key); err != nil {
		t.Fatalf("save: %v", err)
	}
	if got, err := k.Load(); err != nil || !bytes.Equal(got, key) {
		t.Fatalf("load: %v", err)
	}
	other := bytes.Repeat([]byte{0xcd}, keySize)
	if err := k.Save(other); err != nil {
		t.Fatal(err)
	}
	if got, _ := k.Load(); !bytes.Equal(got, other) {
		t.Fatal("not replaced")
	}
	if err := k.Remove(); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Load(); !errors.Is(err, ErrNoKey) {
		t.Fatalf("after remove: %v", err)
	}
	if err := k.Remove(); err != nil {
		t.Fatalf("second remove: %v", err)
	}
}

func TestVaultOverKeychainAndPortableMove(t *testing.T) {
	dir := t.TempDir()
	k := Keychain{Account: "key-move", File: throwawayKeychain(t)}
	if err := New(dir, PortableIn(dir)).Write("subscription.bin", []byte("data")); err != nil {
		t.Fatal(err)
	}
	from, err := Migrate(k, PortableIn(dir))
	if err != nil || from != "portable" {
		t.Fatalf("migrate: %q %v", from, err)
	}
	got, err := New(dir, k).Read("subscription.bin")
	if err != nil || string(got) != "data" {
		t.Fatalf("read after move: %q %v", got, err)
	}
}
