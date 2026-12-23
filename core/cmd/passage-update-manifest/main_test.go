package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"

	"github.com/mrgluek/passage/core/update"
)

func TestSignDesktopTargets(t *testing.T) {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PASSAGE_UPDATE_KEY", base64.RawURLEncoding.EncodeToString(private.Seed()))
	t.Setenv("PASSAGE_UPDATE_PUBLIC_KEY", "")
	t.Setenv("PASSAGE_UPDATE_NEXT_PUBLIC_KEY", "")
	dir := t.TempDir()
	names := []string{"passage-1.0.1-arm64.apk", "passage-1.0.1-armv7.apk", "passage-1.0.1-x86_64.apk", "passage-1.0.1-windows-amd64.zip", "passage-1.0.1-darwin-arm64.zip", "passage-1.0.1-darwin-amd64.zip", "passage-1.0.1-linux-amd64.tar.gz", "passage-1.0.1-linux-arm64.tar.gz"}
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := sign("1.0.1", dir); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, update.ManifestName))
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := update.Parse(raw, public)
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"arm64", "armv7", "x86_64", "windows-amd64", "darwin-arm64", "darwin-amd64", "linux-amd64", "linux-arm64"} {
		if manifest.Files[target].Size == 0 {
			t.Fatal("missing", target)
		}
	}
	t.Setenv("PASSAGE_UPDATE_PUBLIC_KEY", base64.RawURLEncoding.EncodeToString(public))
	if err := sign("1.0.1", dir); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PASSAGE_UPDATE_PUBLIC_KEY", base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize)))
	if err := sign("1.0.1", dir); err == nil {
		t.Fatal("mismatched public key accepted")
	}
	// The next key may sign too; the current key stays valid beside it.
	t.Setenv("PASSAGE_UPDATE_PUBLIC_KEY", base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize)))
	t.Setenv("PASSAGE_UPDATE_NEXT_PUBLIC_KEY", base64.RawURLEncoding.EncodeToString(public))
	if err := sign("1.0.1", dir); err != nil {
		t.Fatal(err)
	}
	// Only the next key set: it must still match.
	t.Setenv("PASSAGE_UPDATE_PUBLIC_KEY", "")
	t.Setenv("PASSAGE_UPDATE_NEXT_PUBLIC_KEY", base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize)))
	if err := sign("1.0.1", dir); err == nil {
		t.Fatal("mismatched next key accepted")
	}
	t.Setenv("PASSAGE_UPDATE_NEXT_PUBLIC_KEY", "")
	for _, name := range names {
		file := filepath.Join(dir, name)
		os.Remove(file)
		if err := sign("1.0.1", dir); err == nil {
			t.Fatal("missing file accepted", name)
		}
		os.WriteFile(file, []byte(name), 0600)
	}
}

func signWithKeys(t *testing.T, current, next func(public ed25519.PublicKey) string) error {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	t.Setenv("PASSAGE_UPDATE_KEY", enc(private.Seed()))
	t.Setenv("PASSAGE_UPDATE_PUBLIC_KEY", current(other))
	t.Setenv("PASSAGE_UPDATE_NEXT_PUBLIC_KEY", next(public))
	dir := t.TempDir()
	for _, name := range []string{"passage-1.0.1-arm64.apk", "passage-1.0.1-armv7.apk", "passage-1.0.1-x86_64.apk", "passage-1.0.1-windows-amd64.zip", "passage-1.0.1-darwin-arm64.zip", "passage-1.0.1-darwin-amd64.zip", "passage-1.0.1-linux-amd64.tar.gz", "passage-1.0.1-linux-arm64.tar.gz"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return sign("1.0.1", dir)
}

func TestSignMatchesNextKey(t *testing.T) {
	enc := base64.RawURLEncoding.EncodeToString
	if err := signWithKeys(t, func(other ed25519.PublicKey) string { return enc(other) }, func(own ed25519.PublicKey) string { return enc(own) }); err != nil {
		t.Fatal(err)
	}
}

func TestSignMatchesNeitherKey(t *testing.T) {
	enc := base64.RawURLEncoding.EncodeToString
	if err := signWithKeys(t, func(other ed25519.PublicKey) string { return enc(other) }, func(own ed25519.PublicKey) string { return enc(make([]byte, ed25519.PublicKeySize)) }); err == nil {
		t.Fatal("key matching neither public key accepted")
	}
}

func TestSignNeedsX86File(t *testing.T) {
	_, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PASSAGE_UPDATE_KEY", base64.RawURLEncoding.EncodeToString(private.Seed()))
	t.Setenv("PASSAGE_UPDATE_PUBLIC_KEY", "")
	t.Setenv("PASSAGE_UPDATE_NEXT_PUBLIC_KEY", "")
	dir := t.TempDir()
	for _, name := range []string{"passage-1.0.1-arm64.apk", "passage-1.0.1-armv7.apk", "passage-1.0.1-windows-amd64.zip", "passage-1.0.1-darwin-arm64.zip", "passage-1.0.1-darwin-amd64.zip", "passage-1.0.1-linux-amd64.tar.gz", "passage-1.0.1-linux-arm64.tar.gz"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := sign("1.0.1", dir); err == nil {
		t.Fatal("signed without the x86_64 APK")
	}
}

func TestSignNeedsLinuxFiles(t *testing.T) {
	_, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PASSAGE_UPDATE_KEY", base64.RawURLEncoding.EncodeToString(private.Seed()))
	t.Setenv("PASSAGE_UPDATE_PUBLIC_KEY", "")
	t.Setenv("PASSAGE_UPDATE_NEXT_PUBLIC_KEY", "")
	dir := t.TempDir()
	for _, name := range []string{"passage-1.0.1-arm64.apk", "passage-1.0.1-armv7.apk", "passage-1.0.1-x86_64.apk", "passage-1.0.1-windows-amd64.zip", "passage-1.0.1-darwin-arm64.zip", "passage-1.0.1-darwin-amd64.zip", "passage-1.0.1-linux-amd64.tar.gz"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := sign("1.0.1", dir); err == nil {
		t.Fatal("signed without the arm64 Linux archive")
	}
}
