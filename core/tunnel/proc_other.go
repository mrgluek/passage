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
	cmd.Cancel = func() error { stopHelper(cmd); return nil }
}

func adoptHelper(*exec.Cmd) {}

// termHelper sends SIGTERM to the helper's group.
func termHelper(cmd *exec.Cmd) {
	if cmd.Process == nil {
		return
	}
	if syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM) != nil {
		cmd.Process.Signal(syscall.SIGTERM)
	}
}

func killHelper(cmd *exec.Cmd) {
	if cmd.Process == nil {
		return
	}
	if syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) != nil {
		cmd.Process.Kill()
	}
}
