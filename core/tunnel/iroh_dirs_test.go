package tunnel

import (
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func mkIrohDir(t *testing.T, root, name string, age time.Duration) string {
	t.Helper()
	dir := filepath.Join(root, name)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "iroh-secret.txt"), []byte("x\n"), 0600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-age)
	if err := os.Chtimes(dir, old, old); err != nil {
		t.Fatal(err)
	}
	return dir
}

func exists(p string) bool { _, err := os.Lstat(p); return err == nil }

func TestSweepIrohDirs(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix sockets")
	}
	root, err := os.MkdirTemp("/tmp", "sw")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	root, _ = filepath.EvalSymlinks(root)
	outside := t.TempDir()
	keepFile := filepath.Join(outside, "keep")
	os.WriteFile(keepFile, []byte("x"), 0600)

	live := mkIrohDir(t, root, "iroh-live", time.Hour)
	ln, err := net.Listen("unix", filepath.Join(live, "proxy.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	dead := mkIrohDir(t, root, "iroh-dead", time.Hour)
	dl, _ := net.Listen("unix", filepath.Join(dead, "proxy.sock"))
	dl.(*net.UnixListener).SetUnlinkOnClose(false)
	dl.Close()

	deadNew := mkIrohDir(t, root, "iroh-deadnew", 0)
	dn, _ := net.Listen("unix", filepath.Join(deadNew, "proxy.sock"))
	dn.(*net.UnixListener).SetUnlinkOnClose(false)
	dn.Close()

	noSockOld := mkIrohDir(t, root, "iroh-nosock-old", time.Hour)
	noSockNew := mkIrohDir(t, root, "iroh-nosock-new", time.Second)
	ours := mkIrohDir(t, root, "iroh-ours", time.Hour)
	irohActive.Store(ours, true)
	defer irohActive.Delete(ours)
	other := mkIrohDir(t, root, "other-old", time.Hour)

	link := filepath.Join(root, "iroh-link")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	os.Chtimes(outside, time.Now().Add(-time.Hour), time.Now().Add(-time.Hour))
	inner := mkIrohDir(t, root, "iroh-inner", time.Hour)
	os.Symlink(outside, filepath.Join(inner, "escape"))

	// Creating the socket and the link touched these folders: age them again.
	for _, d := range []string{live, dead, inner} {
		old := time.Now().Add(-time.Hour)
		os.Chtimes(d, old, old)
	}
	if n := sweepIrohDirs(root, time.Now()); n != 3 {
		t.Fatalf("removed %d, want 3", n)
	}
	for _, p := range []string{live, deadNew, noSockNew, ours, other, link, keepFile} {
		if !exists(p) {
			t.Errorf("%s was removed", p)
		}
	}
	for _, p := range []string{dead, noSockOld, inner} {
		if exists(p) {
			t.Errorf("%s was kept", p)
		}
	}
}

func TestSweepIrohDirsRefuses(t *testing.T) {
	outside := t.TempDir()
	d := mkIrohDir(t, outside, "iroh-x", time.Hour)
	root := t.TempDir()
	link := filepath.Join(root, "private")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"", "relative/dir", link, filepath.Join(root, "missing")} {
		if n := sweepIrohDirs(p, time.Now()); n != 0 {
			t.Errorf("%q: removed %d", p, n)
		}
	}
	if !exists(d) {
		t.Error("folder outside was removed")
	}
}
