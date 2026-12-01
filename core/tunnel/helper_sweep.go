//go:build !windows && !android && !ios

package tunnel

import (
	"bytes"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// SweepStaleHelpers kills helpers left by an earlier run that died without
// stopping them: processes started as path, with a socket in a directory
// Passage made under privateDir, whose parent is init. A helper that someone
// else started from the same executable does not match. It returns how many
// it killed.
func SweepStaleHelpers(path, privateDir string) int {
	out, err := exec.Command("ps", "-axww", "-o", "pid=,ppid=,args=").Output()
	if err != nil {
		return 0
	}
	return sweepStale(out, path, privateDir)
}

// ownedHelperArgs reports whether args (the command line after the
// executable) carry a socket Passage made: privateDir/iroh-*/proxy.sock.
func ownedHelperArgs(args, privateDir string) bool {
	const flag = " --socket-path "
	i := strings.Index(args, flag)
	if i < 0 || privateDir == "" {
		return false
	}
	sock := args[i+len(flag):]
	if j := strings.Index(sock, " --"); j >= 0 {
		sock = sock[:j]
	}
	rest, ok := strings.CutPrefix(sock, filepath.Clean(privateDir)+"/iroh-")
	return ok && strings.HasSuffix(rest, "/proxy.sock") && !strings.Contains(strings.TrimSuffix(rest, "/proxy.sock"), "/")
}

// sweepStale parses `ps -axww -o pid=,ppid=,args=` output.
func sweepStale(out []byte, path, privateDir string) int {
	killed := 0
	for _, line := range strings.Split(string(bytes.TrimSpace(out)), "\n") {
		f := strings.Fields(line)
		if len(f) < 3 {
			continue
		}
		pid, err1 := strconv.Atoi(f[0])
		ppid, err2 := strconv.Atoi(f[1])
		if err1 != nil || err2 != nil || ppid != 1 || pid <= 1 {
			continue
		}
		rest := strings.TrimSpace(line)
		rest = strings.TrimSpace(strings.TrimPrefix(rest, f[0]))
		args, ok := strings.CutPrefix(strings.TrimSpace(strings.TrimPrefix(rest, f[1])), path+" ")
		if !ok || !ownedHelperArgs(args, privateDir) {
			continue
		}
		if syscall.Kill(-pid, syscall.SIGKILL) != nil && syscall.Kill(pid, syscall.SIGKILL) != nil {
			continue
		}
		killed++
	}
	return killed
}
