//go:build !android

package tunnel

import (
	"context"
	"io"
	"os/exec"
	"sync"
	"syscall"
	"time"
)

var (
	helpersMu sync.Mutex
	helpers   = map[*exec.Cmd]struct{}{}
)

// startHelper runs a helper until ctx ends; the channel closes when it exits.
// stderr, if not nil, gets the helper's error output. status, valid once the
// channel is closed, is how the helper ended (see exitClass).
func startHelper(ctx context.Context, path string, args, env []string, dir string, stderr io.Writer) (done <-chan struct{}, status func() string, err error) {
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = env
	cmd.Dir = dir
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if stderr != nil {
		cmd.Stderr = stderr
	}
	cmd.WaitDelay = helperTermGrace + helperWaitDelay // the group kill at the end of the grace comes first; a child holding the pipes must not hang Wait
	prepareHelper(cmd)
	helpersMu.Lock()
	defer helpersMu.Unlock()
	if err := cmd.Start(); err != nil {
		return nil, nil, err
	}
	adoptHelper(cmd)
	helpers[cmd] = struct{}{}
	exited := make(chan struct{})
	go func() {
		cmd.Wait()
		helpersMu.Lock()
		delete(helpers, cmd)
		helpersMu.Unlock()
		close(exited)
	}()
	status = func() string {
		if cmd.ProcessState == nil {
			return ""
		}
		ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus)
		if !ok {
			return ""
		}
		return exitClass(ws)
	}
	return exited, status, nil
}

// KillHelpers stops every helper still running: SIGTERM first (the helper
// closes its connection), SIGKILL for any that is still there after
// helperTermGrace. A program that is about to exit calls it so that no helper
// outlives it.
func KillHelpers() {
	helpersMu.Lock()
	var stopping []*exec.Cmd
	for cmd := range helpers {
		stopping = append(stopping, cmd)
	}
	helpersMu.Unlock()
	for _, cmd := range stopping {
		termHelper(cmd)
	}
	for end := time.Now().Add(helperTermGrace); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		running := false
		for _, cmd := range stopping {
			running = running || helperRunning(cmd)
		}
		if !running {
			return
		}
	}
	for _, cmd := range stopping {
		if helperRunning(cmd) {
			killHelper(cmd)
		}
	}
}

// helperRunning is whether the helper has not been reaped yet.
func helperRunning(cmd *exec.Cmd) bool {
	helpersMu.Lock()
	defer helpersMu.Unlock()
	_, ok := helpers[cmd]
	return ok
}

// stopHelper asks the helper to end and kills it if it is still running after
// helperTermGrace.
func stopHelper(cmd *exec.Cmd) {
	termHelper(cmd)
	time.AfterFunc(helperTermGrace, func() {
		if helperRunning(cmd) {
			killHelper(cmd)
		}
	})
}

// helperTermGrace is how long a helper gets to exit after SIGTERM (a variable for tests).
var helperTermGrace = 2 * time.Second

// helperWaitDelay bounds how long Wait lingers on the helper's pipes after it is killed (a variable for tests).
var helperWaitDelay = 2 * time.Second
