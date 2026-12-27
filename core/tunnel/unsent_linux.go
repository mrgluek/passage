package tunnel

import (
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// sockTCPState reads TCP_INFO.
func sockTCPState(c syscall.Conn) (s tcpState) {
	raw, err := c.SyscallConn()
	if err != nil {
		return s
	}
	if raw.Control(func(fd uintptr) {
		info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		if err != nil {
			return
		}
		// An old kernel leaves Bytes_acked zero; a connected socket counts at least 1.
		s.progress, s.progressOK = info.Bytes_acked, info.Bytes_acked > 0
		s.acked = s.progressOK
		s.retrans, s.retransOK = uint64(info.Total_retrans), true
		s.lastAck, s.lastAckOK = time.Duration(info.Last_ack_recv)*time.Millisecond, true
	}) != nil {
		return tcpState{}
	}
	return s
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
