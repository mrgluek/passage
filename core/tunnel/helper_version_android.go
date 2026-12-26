package tunnel

import (
	"context"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// runHelperVersion returns the output of `<path> --version`. Like startHelper
// it avoids os/exec, whose pidfd probe kills the app before Android 12.
// The child leads its own process group, which the timeout or ctx kills; the
// kill and the reaping exclude each other, so a reused pid is never signalled.
func runHelperVersion(ctx context.Context, path string, timeout time.Duration) (string, error) {
	var p [2]int
	syscall.ForkLock.RLock()
	err := syscall.Pipe(p[:])
	if err == nil {
		syscall.CloseOnExec(p[0])
		syscall.CloseOnExec(p[1])
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return "", err
	}
	syscall.SetNonblock(p[0], true) // so that Close wakes a blocked read
	reader := os.NewFile(uintptr(p[0]), "helper-version")
	defer reader.Close()
	null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		syscall.Close(p[1])
		return "", err
	}
	defer null.Close()
	pid, err := syscall.ForkExec(path, []string{path, "--version"}, &syscall.ProcAttr{
		Files: []uintptr{null.Fd(), uintptr(p[1]), null.Fd()},
		Sys:   &syscall.SysProcAttr{Setpgid: true},
	})
	syscall.Close(p[1])
	if err != nil {
		return "", err
	}
	var mu sync.Mutex
	var timedOut atomic.Bool
	reaped := false
	kill := func() {
		mu.Lock()
		if !reaped {
			syscall.Kill(-pid, syscall.SIGKILL)
		}
		mu.Unlock()
		reader.Close()
	}
	timer := time.AfterFunc(timeout, func() {
		timedOut.Store(true)
		kill()
	})
	defer timer.Stop()
	stop := context.AfterFunc(ctx, kill)
	defer stop()
	out, err := io.ReadAll(io.LimitReader(reader, 4096))
	reader.Close() // a child that keeps writing gets SIGPIPE, not a full pipe
	var status syscall.WaitStatus
	for {
		mu.Lock()
		wpid, e := syscall.Wait4(pid, &status, syscall.WNOHANG, nil)
		if wpid == pid || (e != nil && e != syscall.EINTR) {
			reaped = true
		}
		mu.Unlock()
		if reaped {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	switch {
	case timedOut.Load():
		return string(out), context.DeadlineExceeded
	case ctx.Err() != nil:
		return string(out), ctx.Err()
	case status.Signaled() || status.ExitStatus() != 0:
		return string(out), &helperExitError{exitClass(status)}
	}
	return string(out), err
}
