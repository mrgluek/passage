package tunnel

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Timings for sweepIrohDirs: a folder whose socket refuses connections is
// stale after irohDeadAge; one with no socket (a helper that has not bound
// yet, or never will, or a TCP-mode helper) after irohNoSocketAge.
var (
	irohDeadAge     = time.Minute
	irohNoSocketAge = 5 * time.Minute
	// irohSweepBudget bounds one sweep: it runs while a helper is starting.
	irohSweepBudget = 5 * time.Second
)

// irohSocketDead dials a helper's socket. Only a refusal or a missing socket
// proves nobody listens; any other error (timeout, permission, descriptor
// limit, full queue) proves nothing and the folder stays.
var irohSocketDead = func(ctx context.Context, sock string) (alive, dead bool) {
	d := net.Dialer{Timeout: time.Second}
	conn, err := d.DialContext(ctx, "unix", sock)
	if err == nil {
		conn.Close()
		return true, false
	}
	return false, irohDialDead(err)
}

func irohDialDead(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ENOENT)
}

// irohDirInUse reports whether another process holds files or the working
// directory of dir. Windows refuses to rename such a folder; TCP-mode helpers
// there have no socket to probe, so this is the liveness check.
var irohDirInUse = func(dir string) bool {
	if runtime.GOOS != "windows" {
		return false
	}
	moved := dir + ".sweep"
	if err := os.Rename(dir, moved); err != nil {
		return true
	}
	return os.Rename(moved, dir) != nil
}

// irohActive holds the folders of helpers this process runs.
var irohActive sync.Map

// sweepIrohDirs removes iroh-* folders under privateDir that nothing uses:
// not ours, no live socket, old enough. It never follows symlinks and
// touches nothing outside privateDir. It returns how many it removed.
func sweepIrohDirs(ctx context.Context, privateDir string, now time.Time) int {
	if privateDir == "" || !filepath.IsAbs(privateDir) {
		return 0
	}
	privateDir = filepath.Clean(privateDir)
	ctx, cancel := context.WithTimeout(ctx, irohSweepBudget)
	defer cancel()
	if fi, err := os.Lstat(privateDir); err != nil || !fi.IsDir() {
		return 0
	}
	entries, err := os.ReadDir(privateDir)
	if err != nil {
		return 0
	}
	removed := 0
	for _, e := range entries {
		if ctx.Err() != nil {
			break
		}
		name := e.Name()
		if !strings.HasPrefix(name, "iroh-") || strings.ContainsAny(name, `/\`) {
			continue
		}
		dir := filepath.Join(privateDir, name)
		fi, err := os.Lstat(dir)
		if err != nil || !fi.IsDir() {
			continue
		}
		if _, ours := irohActive.Load(dir); ours {
			continue
		}
		age := now.Sub(fi.ModTime())
		if age < irohDeadAge {
			continue
		}
		sock := filepath.Join(dir, "proxy.sock")
		if si, err := os.Lstat(sock); err == nil && si.Mode()&os.ModeSocket != 0 {
			if alive, dead := irohSocketDead(ctx, sock); alive || !dead {
				continue
			}
		} else if age < irohNoSocketAge {
			continue
		}
		if irohDirInUse(dir) {
			continue
		}
		if os.RemoveAll(dir) == nil {
			removed++
		}
	}
	return removed
}
