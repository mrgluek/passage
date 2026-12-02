package tunnel

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// sockUnsent reads the send queue with TIOCOUTQ.
func sockUnsent(c syscall.Conn) (int, bool) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, false
	}
	n, ok := 0, false
	if raw.Control(func(fd uintptr) {
		v, err := unix.IoctlGetInt(int(fd), unix.TIOCOUTQ)
		n, ok = v, err == nil
	}) != nil {
		return 0, false
	}
	return n, ok
}
