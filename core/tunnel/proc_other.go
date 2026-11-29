//go:build !windows && !android

package tunnel

import (
	"os/exec"
	"syscall"
)

// prepareHelper puts the helper in its own process group, so that killing the
// group also ends anything it started.
func prepareHelper(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { killHelper(cmd); return nil }
}

func adoptHelper(*exec.Cmd) {}

func killHelper(cmd *exec.Cmd) {
	if cmd.Process == nil {
		return
	}
	if syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) != nil {
		cmd.Process.Kill()
	}
}
