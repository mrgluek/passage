package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

// A kept file is used only while it matches the manifest.
func TestDownloadKeptFile(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "p.zip")
	if err := os.WriteFile(dest, []byte("zip"), 0600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("zip"))
	offer := &Offer{Version: "2.0.0", File: File{Name: "p.zip", Size: 3, SHA256: hex.EncodeToString(sum[:])},
		Sources: []string{"http://127.0.0.1:1"}}
	c := &Client{}
	if err := c.Download(context.Background(), offer, dest, nil); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(dest, []byte("bad"), 0600)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if c.Download(ctx, offer, dest, nil) == nil {
		t.Fatal("a damaged file was accepted")
	}
}
