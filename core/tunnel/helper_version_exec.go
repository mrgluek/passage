//go:build !android && !ios

package tunnel

import (
	"context"
	"os/exec"
	"time"
)

// runHelperVersion returns the output of `<path> --version`.
func runHelperVersion(parent context.Context, path string, timeout time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "--version")
	cmd.WaitDelay = helperWaitDelay
	prepareHelper(cmd)
	out, err := cmd.Output()
	return string(out), err
}
