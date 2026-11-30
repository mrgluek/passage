package tunnel

import (
	"io"
	"os"
	"syscall"
	"time"
)

// runHelperVersion returns the output of `<path> --version`. Like startHelper
// it avoids os/exec, whose pidfd probe kills the app before Android 12.
func runHelperVersion(path string, timeout time.Duration) (string, error) {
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
	})
	syscall.Close(p[1])
	if err != nil {
		return "", err
	}
	timer := time.AfterFunc(timeout, func() { syscall.Kill(pid, syscall.SIGKILL) })
	defer timer.Stop()
	out, err := io.ReadAll(io.LimitReader(reader, 4096))
	var status syscall.WaitStatus
	for {
		if _, e := syscall.Wait4(pid, &status, 0, nil); e != syscall.EINTR {
			break
		}
	}
	return string(out), err
}
