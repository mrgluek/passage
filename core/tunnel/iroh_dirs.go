package tunnel

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Timings for sweepIrohDirs: a folder whose socket refuses connections is
// stale after irohDeadAge; one with no socket (a helper that has not bound
// yet, or never will, or a TCP-mode helper) after irohNoSocketAge.
var (
	irohDeadAge     = time.Minute
	irohNoSocketAge = 5 * time.Minute
)

// irohActive holds the folders of helpers this process runs.
var irohActive sync.Map

// sweepIrohDirs removes iroh-* folders under privateDir that nothing uses:
// not ours, no live socket, old enough. It never follows symlinks and
// touches nothing outside privateDir. It returns how many it removed.
func sweepIrohDirs(privateDir string, now time.Time) int {
	if privateDir == "" || !filepath.IsAbs(privateDir) {
		return 0
	}
	if fi, err := os.Lstat(privateDir); err != nil || !fi.IsDir() {
		return 0
	}
	entries, err := os.ReadDir(privateDir)
	if err != nil {
		return 0
	}
	removed := 0
	for _, e := range entries {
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
		sock := filepath.Join(dir, "proxy.sock")
		if si, err := os.Lstat(sock); err == nil && si.Mode()&os.ModeSocket != 0 {
			if conn, err := net.DialTimeout("unix", sock, time.Second); err == nil {
				conn.Close()
				continue
			}
			if age < irohDeadAge {
				continue
			}
		} else if age < irohNoSocketAge {
			continue
		}
		if os.RemoveAll(dir) == nil {
			removed++
		}
	}
	return removed
}
