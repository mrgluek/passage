//go:build !android && !ios

package tunnel

import (
	"context"
	"io"
	"os/exec"
	"sync"
	"time"
)

var (
	helpersMu sync.Mutex
	helpers   = map[*exec.Cmd]struct{}{}
)

// startHelper runs a helper until ctx ends; the channel closes when it exits.
func startHelper(ctx context.Context, path string, args, env []string, dir string) (<-chan struct{}, error) {
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = env
	cmd.Dir = dir
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	cmd.WaitDelay = helperWaitDelay // a child holding the pipes must not hang Wait
	prepareHelper(cmd)
	helpersMu.Lock()
	defer helpersMu.Unlock()
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	adoptHelper(cmd)
	helpers[cmd] = struct{}{}
	done := make(chan struct{})
	go func() {
		cmd.Wait()
		helpersMu.Lock()
		delete(helpers, cmd)
		helpersMu.Unlock()
		close(done)
	}()
	return done, nil
}

// KillHelpers kills every helper still running, without waiting for the
// owners to stop them. A program that is about to exit calls it so that no
// helper outlives it.
func KillHelpers() {
	helpersMu.Lock()
	defer helpersMu.Unlock()
	for cmd := range helpers {
		killHelper(cmd)
	}
}

// helperWaitDelay bounds how long Wait lingers on the helper's pipes after it is killed.
const helperWaitDelay = 2 * time.Second
