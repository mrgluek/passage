package tunnel

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	links "github.com/mrgluek/passage-link/link"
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

	dead := mkIrohDir(t, root, "iroh-dead", 2*time.Minute)
	dl, _ := net.Listen("unix", filepath.Join(dead, "proxy.sock"))
	dl.(*net.UnixListener).SetUnlinkOnClose(false)
	dl.Close()

	deadNew := mkIrohDir(t, root, "iroh-deadnew", 0)
	dn, _ := net.Listen("unix", filepath.Join(deadNew, "proxy.sock"))
	dn.(*net.UnixListener).SetUnlinkOnClose(false)
	dn.Close()

	noSockOld := mkIrohDir(t, root, "iroh-nosock-old", time.Hour)
	noSockNew := mkIrohDir(t, root, "iroh-nosock-new", time.Second)
	noSockMid := mkIrohDir(t, root, "iroh-nosock-mid", 2*time.Minute)
	ours := mkIrohDir(t, root, "iroh-ours", time.Hour)
	irohActive.Store(ours, true)
	defer irohActive.Delete(ours)
	other := mkIrohDir(t, root, "other-old", time.Hour)

	link := filepath.Join(root, "iroh-link")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlinks are not available: %v", err)
	}
	os.Chtimes(outside, time.Now().Add(-time.Hour), time.Now().Add(-time.Hour))
	inner := mkIrohDir(t, root, "iroh-inner", time.Hour)
	os.Symlink(outside, filepath.Join(inner, "escape"))

	// Creating the socket and the link touched these folders: age them again.
	for _, d := range []string{live, inner} {
		old := time.Now().Add(-time.Hour)
		os.Chtimes(d, old, old)
	}
	ageDir(dead, 2*time.Minute)
	if n := sweepIrohDirs(context.Background(), root, time.Now()); n != 3 {
		t.Fatalf("removed %d, want 3", n)
	}
	for _, p := range []string{live, deadNew, noSockNew, noSockMid, ours, other, link, keepFile} {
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
		t.Skipf("symlinks are not available: %v", err)
	}
	sep := string(filepath.Separator)
	for _, p := range []string{"", "relative/dir", link, link + sep, link + sep + ".", filepath.Join(root, "missing")} {
		if n := sweepIrohDirs(context.Background(), p, time.Now()); n != 0 {
			t.Errorf("%q: removed %d", p, n)
		}
	}
	if !exists(d) {
		t.Error("folder outside was removed")
	}
}

// Creating the socket touched the folder: age it again.
func ageDir(dir string, age time.Duration) {
	old := time.Now().Add(-age)
	os.Chtimes(dir, old, old)
}

func TestIrohDialDead(t *testing.T) {
	for err, want := range map[error]bool{
		syscall.ECONNREFUSED:      true,
		syscall.ENOENT:            true,
		syscall.EACCES:            false,
		syscall.EPERM:             false,
		syscall.EMFILE:            false,
		syscall.EAGAIN:            false,
		syscall.ENAMETOOLONG:      false,
		context.DeadlineExceeded:  false,
		errors.New("i/o timeout"): false,
	} {
		wrapped := &net.OpError{Op: "dial", Net: "unix", Err: &os.SyscallError{Syscall: "connect", Err: err}}
		if got := irohDialDead(wrapped); got != want {
			t.Errorf("%v: dead=%v, want %v", err, got, want)
		}
	}
}

func TestSweepIrohDirsKeepsOnUnclearProbe(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix sockets")
	}
	root, err := os.MkdirTemp("/tmp", "pi")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	root, _ = filepath.EvalSymlinks(root)
	d := mkIrohDir(t, root, "iroh-a", time.Hour)
	sock := filepath.Join(d, "proxy.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	l.Close()
	ageDir(d, time.Hour)
	old := irohSocketDead
	defer func() { irohSocketDead = old }()
	irohSocketDead = func(ctx context.Context, s string) (bool, bool) {
		return false, irohDialDead(syscall.EACCES)
	}
	if n := sweepIrohDirs(context.Background(), root, time.Now()); n != 0 || !exists(d) {
		t.Fatalf("removed %d, folder kept %v", n, exists(d))
	}
	irohSocketDead = old
	if n := sweepIrohDirs(context.Background(), root, time.Now()); n != 1 || exists(d) {
		t.Fatalf("a refused socket must go: removed %d", n)
	}
}

func TestSweepIrohDirsCleansPath(t *testing.T) {
	outside := t.TempDir()
	d := mkIrohDir(t, outside, "iroh-x", time.Hour)
	link := filepath.Join(t.TempDir(), "private")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlinks are not available: %v", err)
	}
	// A trailing separator makes Lstat follow the link unless the path is cleaned.
	for _, p := range []string{link + string(filepath.Separator), link + string(filepath.Separator) + "."} {
		if n := sweepIrohDirs(context.Background(), p, time.Now()); n != 0 || !exists(d) {
			t.Fatalf("%q: swept through a symlink (%d)", p, n)
		}
	}
}

func TestSweepIrohDirsStopsOnContext(t *testing.T) {
	root := t.TempDir()
	d := mkIrohDir(t, root, "iroh-a", time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if n := sweepIrohDirs(ctx, root, time.Now()); n != 0 || !exists(d) {
		t.Fatalf("removed %d after cancel", n)
	}
}

func TestSweepIrohDirsKeepsFolderInUse(t *testing.T) {
	root := t.TempDir()
	d := mkIrohDir(t, root, "iroh-a", time.Hour)
	old := irohDirInUse
	defer func() { irohDirInUse = old }()
	irohDirInUse = func(string) bool { return true }
	if n := sweepIrohDirs(context.Background(), root, time.Now()); n != 0 || !exists(filepath.Join(d, "iroh-secret.txt")) {
		t.Fatalf("removed %d from a folder in use", n)
	}
	irohDirInUse = old
	if n := sweepIrohDirs(context.Background(), root, time.Now()); n != 1 {
		t.Fatalf("removed %d, want 1", n)
	}
}

func TestStartIrohSweepsAndRegisters(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell helper")
	}
	work, _ := filepath.EvalSymlinks(t.TempDir())
	stale := mkIrohDir(t, work, "iroh-stale", time.Hour)
	helper := fakeHelper(t, "exec sleep 30")
	sep := string(filepath.Separator)
	_, cleanup, err := startIroh(context.Background(), links.Route{}, helper, work+sep+"."+sep, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if exists(stale) {
		t.Error("stale folder was kept")
	}
	var dirs []string
	irohActive.Range(func(k, _ any) bool {
		if strings.HasPrefix(k.(string), work) {
			dirs = append(dirs, k.(string))
		}
		return true
	})
	if len(dirs) != 1 || !exists(dirs[0]) {
		t.Fatalf("active folders %v", dirs)
	}
	if dirs[0] != filepath.Clean(dirs[0]) {
		t.Fatalf("active folder %q is not clean: the sweep would not find it", dirs[0])
	}
	ageDir(dirs[0], time.Hour)
	if n := sweepIrohDirs(context.Background(), work, time.Now()); n != 0 || !exists(dirs[0]) {
		t.Error("a running helper's folder was swept")
	}
	cleanup()
	if _, ok := irohActive.Load(dirs[0]); ok || exists(dirs[0]) {
		t.Error("folder not released")
	}
}

func TestStartIrohCancelled(t *testing.T) {
	// The folder does not exist, so any attempt to create the helper's folder
	// fails with a different error than the cancellation.
	work := filepath.Join(t.TempDir(), "missing")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err := startIroh(ctx, links.Route{}, os.Args[0], work, nil, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context.Canceled", err)
	}
}

func TestSweepIrohDirsDoesNotProbeYoungFolders(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix sockets")
	}
	root, err := os.MkdirTemp("/tmp", "pi")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	root, _ = filepath.EvalSymlinks(root)
	dir := mkIrohDir(t, root, "iroh-young", 10*time.Second)
	l, err := net.Listen("unix", filepath.Join(dir, "proxy.sock"))
	if err != nil {
		t.Fatal(err)
	}
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	l.Close()
	ageDir(dir, 10*time.Second)
	old := irohSocketDead
	defer func() { irohSocketDead = old }()
	probes := 0
	irohSocketDead = func(context.Context, string) (bool, bool) { probes++; return false, true }
	sweepIrohDirs(context.Background(), root, time.Now())
	if probes != 0 {
		t.Fatalf("%d probes of a young folder", probes)
	}
}
