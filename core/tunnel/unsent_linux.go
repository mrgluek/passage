package tunnel

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// sockAcked reads the acknowledged byte count from TCP_INFO.
func sockAcked(c syscall.Conn) (uint64, bool) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, false
	}
	n, ok := uint64(0), false
	if raw.Control(func(fd uintptr) {
		info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		if err == nil {
			// An old kernel leaves the field zero; a connected socket counts at least 1.
			n, ok = info.Bytes_acked, info.Bytes_acked > 0
		}
	}) != nil {
		return 0, false
	}
	return n, ok
}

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
