//go:build !windows && !android

package tunnel

import (
	"bytes"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
)

// SweepStaleHelpers kills helpers left by an earlier run that died without
// stopping them: processes whose executable is exactly path and whose parent
// is init. It returns how many it killed.
func SweepStaleHelpers(path string) int {
	out, err := exec.Command("ps", "-axo", "pid=,ppid=,comm=").Output()
	if err != nil {
		return 0
	}
	return sweepStale(out, path)
}

// sweepStale parses `ps -axo pid=,ppid=,comm=` output; comm is the full
// executable path on macOS and may contain spaces.
func sweepStale(out []byte, path string) int {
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
		comm := strings.TrimSpace(strings.TrimPrefix(rest, f[1]))
		if exe, err := os.Readlink("/proc/" + f[0] + "/exe"); err == nil {
			comm = exe // Linux truncates comm to 15 characters
		}
		if comm != path {
			continue
		}
		if syscall.Kill(-pid, syscall.SIGKILL) != nil && syscall.Kill(pid, syscall.SIGKILL) != nil {
			continue
		}
		killed++
	}
	return killed
}
