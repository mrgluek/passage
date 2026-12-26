package main

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	links "github.com/mrgluek/passage-link/link"
	"github.com/mrgluek/passage/core/internal/vault"
	"github.com/mrgluek/passage/core/tunnel"
)

func cliInvite(t *testing.T, n byte) string {
	t.Helper()
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := links.EncodeInvite(links.Invite{V: 2, Kind: "sub", ID: bytes.Repeat([]byte{n}, 16), Name: "Example", Sources: []string{"https://example.org/sub"}, ReadKey: bytes.Repeat([]byte{3}, 32), Required: []string{"sub"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	uri, err := links.InviteURI(raw, "")
	if err != nil {
		t.Fatal(err)
	}
	return uri
}

func TestCLISubscriptionPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "subscriptions.json")
	cfg, exists, err := loadSubscriptions(tunnel.PlainState(path))
	if err != nil || exists {
		t.Fatal(exists, err)
	}
	first, err := tunnel.SubscribeLink(cfg, cliInvite(t, 1), false)
	if err != nil {
		t.Fatal(err)
	}
	if err = tunnel.SaveSubscriptionState(path, first.Config); err != nil {
		t.Fatal(err)
	}
	cfg, exists, err = loadSubscriptions(tunnel.PlainState(path))
	if err != nil || !exists || len(cfg.Subscriptions) != 1 {
		t.Fatal(exists, err)
	}
	second, err := tunnel.SubscribeLink(cfg, cliInvite(t, 2), false)
	if err != nil || len(second.Config.Subscriptions) != 2 {
		t.Fatal("existing subscription lost", err)
	}
	if err = tunnel.SaveSubscriptionState(path, second.Config); err != nil {
		t.Fatal(err)
	}
	cfg, _, err = loadSubscriptions(tunnel.PlainState(path))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err = tunnel.RemoveSubscription(cfg, first.Config.Subscriptions[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if err = tunnel.SaveSubscriptionState(path, cfg); err != nil {
		t.Fatal(err)
	}
	cfg, _, err = loadSubscriptions(tunnel.PlainState(path))
	if err != nil || len(cfg.Subscriptions) != 1 || cfg.Subscriptions[0].ID == first.Config.Subscriptions[0].ID {
		t.Fatal("removal not saved", err)
	}
	cfg, err = tunnel.RemoveSubscription(cfg, cfg.Subscriptions[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if err = tunnel.SaveSubscriptionState(path, cfg); err != nil {
		t.Fatal(err)
	}
	cfg, exists, err = loadSubscriptions(tunnel.PlainState(path))
	if err != nil || !exists || len(cfg.Subscriptions) != 0 {
		t.Fatal("empty state not restored", err)
	}
	if err = os.WriteFile(path, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, exists, err = loadSubscriptions(tunnel.PlainState(path))
	if err == nil || !exists || len(cfg.Subscriptions) != 0 {
		t.Fatal("invalid state accepted")
	}
}

func TestCLIStateIsSealedMigratedAndLossIsReported(t *testing.T) {
	dir := t.TempDir()
	invite := cliInvite(t, 1)
	sub, err := tunnel.SubscribeLink(tunnel.Config{}, invite, false)
	if err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(dir, "subscriptions.json")
	if err = tunnel.SaveSubscriptionState(old, sub.Config); err != nil {
		t.Fatal(err)
	}
	// An older version left plain state: it moves into the sealed file.
	state, _ := openState(dir)
	if _, err = os.Stat(old); err == nil {
		t.Fatal("plain state still in place")
	}
	cfg, exists, err := loadSubscriptions(state)
	if err != nil || !exists || len(cfg.Subscriptions) != 1 {
		t.Fatal(exists, err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, stateName))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("read_key")) || bytes.Contains(raw, []byte(cfg.Subscriptions[0].ID)) || bytes.Contains(raw, []byte(invite)) {
		t.Fatal("sealed state shows its content")
	}
	// Losing portable.bin is reported, and the sealed file is not replaced.
	if err = os.Remove(filepath.Join(dir, "portable.bin")); err != nil {
		t.Fatal(err)
	}
	if _, _, err = loadSubscriptions(mustState(t, dir)); !errors.Is(err, vault.ErrKeyLost) {
		t.Fatalf("got %v", err)
	}
	if _, err = os.Stat(filepath.Join(dir, stateName)); err != nil {
		t.Fatal("sealed state removed")
	}
}

func TestCLIAdoptsRestoredPlainStateAfterKeyLoss(t *testing.T) {
	dir := t.TempDir()
	sub, err := tunnel.SubscribeLink(tunnel.Config{}, cliInvite(t, 1), false)
	if err != nil {
		t.Fatal(err)
	}
	state, _ := openState(dir)
	if err = tunnel.SaveSubscriptionStateTo(state, sub.Config); err != nil {
		t.Fatal(err)
	}
	// The key is lost, and the plain file comes back from a .migrated copy.
	if err = os.Remove(filepath.Join(dir, "portable.bin")); err != nil {
		t.Fatal(err)
	}
	if err = tunnel.SaveSubscriptionState(filepath.Join(dir, "subscriptions.json"), sub.Config); err != nil {
		t.Fatal(err)
	}
	var warn bytes.Buffer
	_, cfg, exists, err := loadState(dir, &warn)
	if err != nil || !exists || len(cfg.Subscriptions) != 1 {
		t.Fatalf("restored state not used in the same run: %v %v %d\n%s", err, exists, len(cfg.Subscriptions), warn.String())
	}
	if _, err = os.Stat(filepath.Join(dir, "subscription.bin.lost")); err != nil {
		t.Fatal("unreadable file not kept as .lost")
	}
	if _, err = os.Stat(filepath.Join(dir, "subscriptions.json")); err == nil {
		t.Fatal("plain file not moved in")
	}
}

func mustState(t *testing.T, dir string) vault.File {
	t.Helper()
	state, err := openState(dir)
	if err != nil {
		t.Fatal(err)
	}
	return state
}

func TestCLIKeyStoreThatCannotSaveIsFatalAndChangesNothing(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a folder that cannot be written")
	}
	dir := t.TempDir()
	sub, err := tunnel.SubscribeLink(tunnel.Config{}, cliInvite(t, 1), false)
	if err != nil {
		t.Fatal(err)
	}
	plain := filepath.Join(dir, "subscriptions.json")
	if err = tunnel.SaveSubscriptionState(plain, sub.Config); err != nil {
		t.Fatal(err)
	}
	// No key yet and none can be written: not a start with no subscriptions.
	if err = os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
	var warn bytes.Buffer
	if _, _, _, err = loadState(dir, &warn); err == nil {
		t.Fatal("a key store that cannot save started with no subscriptions")
	}
	if _, e := os.Stat(plain); e != nil {
		t.Fatal("subscriptions.json taken away")
	}
}

func TestCLIDamagedKeyFileIsResetAndPlainStateAdopted(t *testing.T) {
	dir := t.TempDir()
	sub, err := tunnel.SubscribeLink(tunnel.Config{}, cliInvite(t, 1), false)
	if err != nil {
		t.Fatal(err)
	}
	if err = tunnel.SaveSubscriptionState(filepath.Join(dir, "subscriptions.json"), sub.Config); err != nil {
		t.Fatal(err)
	}
	// No subscription.bin yet and a damaged key file: said, reset, adopted.
	if err = os.WriteFile(filepath.Join(dir, "portable.bin"), []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	var warn bytes.Buffer
	_, cfg, exists, err := loadState(dir, &warn)
	if err != nil || !exists || len(cfg.Subscriptions) != 1 {
		t.Fatalf("%v %v %d\n%s", err, exists, len(cfg.Subscriptions), warn.String())
	}
	if !strings.Contains(warn.String(), "import the link again") {
		t.Fatalf("no plain message: %q", warn.String())
	}
}

func TestParseOwnSites(t *testing.T) {
	got, err := parseOwnSites(" https://www.example.org/, example.org,a.example.org,,example.net")
	if err != nil || strings.Join(got, " ") != "example.org example.net" {
		t.Fatal(got, err)
	}
	if _, err := parseOwnSites("example.org,192.0.2.1"); err == nil || !strings.Contains(err.Error(), "entry 2") {
		t.Fatal(err)
	}
}

func TestParseFullOwnSiteList(t *testing.T) {
	var entries []string
	for i := range tunnel.MaxOwnSites {
		entries = append(entries, fmt.Sprintf("site%03d.example.org", i))
	}
	got, err := parseOwnSites(strings.Join(entries, ","))
	if err != nil || !slices.Equal(got, entries) {
		t.Fatal(len(got), err)
	}
	if _, err := parseOwnSites(strings.Join(append(entries, "one-more.example.org"), ",")); err == nil || !strings.Contains(err.Error(), "entry 257") {
		t.Fatal(err)
	}
}
