//go:build !android

package tunnel

import (
	"context"
	"errors"
	"os/exec"
	"syscall"
	"time"
)

// runHelperVersion returns the output of `<path> --version`.
func runHelperVersion(parent context.Context, path string, timeout time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "--version")
	cmd.WaitDelay = helperWaitDelay
	prepareHelper(cmd)
	// A version check needs no goodbye: end its whole group at once.
	cmd.Cancel = func() error { killHelper(cmd); return nil }
	out, err := cmd.Output()
	var exit *exec.ExitError
	switch {
	case err == nil, errors.Is(err, exec.ErrWaitDelay): // exit 0; a child kept the pipe
		return string(out), nil
	case ctx.Err() != nil:
		return string(out), ctx.Err()
	case errors.As(err, &exit):
		if status, ok := exit.Sys().(syscall.WaitStatus); ok {
			return string(out), &helperExitError{exitClass(status)}
		}
	}
	return string(out), err
}
