package tunnel

import (
	"context"
	"io"
	"os"
	"syscall"
	"time"
)

// helperTermGrace is how long a helper gets to exit after SIGTERM.
const helperTermGrace = 2 * time.Second

// startHelper runs a helper until ctx ends; the channel closes when it exits.
//
// It avoids os/exec, which first probes pidfd system calls. Before Android 12
// seccomp answers those with SIGSYS, and a Go shared library has no handler
// for that signal, so the probe would kill the app.
//
// stderr, if not nil, gets the helper's error output; done then also waits
// until that output has been read. status, valid once done is closed, is how
// the helper ended (see exitClass).
func startHelper(ctx context.Context, path string, args, env []string, dir string, stderr io.Writer) (<-chan struct{}, func() string, error) {
	null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return nil, nil, err
	}
	defer null.Close()
	fd := null.Fd()
	errFd := fd
	var read, write *os.File
	if stderr != nil {
		if read, write, err = os.Pipe(); err != nil {
			return nil, nil, err
		}
		errFd = write.Fd()
	}
	pid, err := syscall.ForkExec(path, append([]string{path}, args...), &syscall.ProcAttr{
		Dir:   dir,
		Env:   env,
		Files: []uintptr{fd, fd, errFd},
	})
	if write != nil {
		write.Close()
	}
	if err != nil {
		if read != nil {
			read.Close()
		}
		return nil, nil, err
	}
	copied := make(chan struct{})
	if read != nil {
		go func() {
			defer close(copied)
			io.Copy(stderr, read)
			read.Close()
		}()
	} else {
		close(copied)
	}
	exited := make(chan struct{})
	done := make(chan struct{})
	var status syscall.WaitStatus
	var waited bool
	go func() {
		defer close(exited)
		for {
			if _, err := syscall.Wait4(pid, &status, 0, nil); err != syscall.EINTR {
				waited = err == nil
				return
			}
		}
	}()
	go func() {
		<-exited
		// A child of the helper could keep the pipe open: do not wait for it long.
		select {
		case <-copied:
		case <-time.After(helperTermGrace):
		}
		close(done)
	}()
	go func() {
		select {
		case <-ctx.Done():
			// SIGTERM lets the helper close its connection; SIGKILL if it is still there.
			syscall.Kill(pid, syscall.SIGTERM)
			select {
			case <-exited:
			case <-time.After(helperTermGrace):
				syscall.Kill(pid, syscall.SIGKILL)
			}
		case <-exited:
		}
	}()
	return done, func() string {
		if !waited {
			return ""
		}
		return exitClass(status)
	}, nil
}

// KillHelpers does nothing on Android: the helper dies with the app process.
func KillHelpers() {}
