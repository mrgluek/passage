package tunnel

import (
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// sockAcked reads the bytes sent without retransmissions: this system gives no
// acknowledged count, and new data goes out only as the peer acknowledges.
func sockAcked(c syscall.Conn) (uint64, bool) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, false
	}
	n, ok := uint64(0), false
	if raw.Control(func(fd uintptr) {
		info, err := unix.GetsockoptTCPConnectionInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_CONNECTION_INFO)
		if err == nil {
			n, ok = info.Txbytes-info.Txretransmitbytes, true
		}
	}) != nil {
		return 0, false
	}
	return n, ok
}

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
