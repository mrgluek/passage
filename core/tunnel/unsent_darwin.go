package tunnel

import (
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// sockUnsent reads the send queue with SO_NWRITE.
func sockUnsent(c syscall.Conn) (int, bool) {
	// SO_NWRITE reads 0 on a Unix stream socket here: its data sits in the
	// peer's receive buffer. Better unknown than a false empty queue.
	if _, ok := c.(*net.TCPConn); !ok {
		return 0, false
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, false
	}
	n, ok := 0, false
	if raw.Control(func(fd uintptr) {
		v, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_NWRITE)
		n, ok = v, err == nil
	}) != nil {
		return 0, false
	}
	return n, ok
}
