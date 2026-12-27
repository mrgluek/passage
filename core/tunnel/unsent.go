package tunnel

import (
	"net"
	"time"
)

// unsentBytes reports the bytes written to c that the system still holds in
// the socket send queue; ok is false when c is not a TCP or Unix socket or
// this system cannot tell.
func unsentBytes(c net.Conn) (n int, ok bool) {
	switch v := socketOf(c).(type) {
	case *net.TCPConn:
		return sockUnsent(v)
	case *net.UnixConn:
		return sockUnsent(v)
	}
	return 0, false
}

// tcpState is what the system tells about the sending side of a TCP
// connection. A value is known only when its OK field, or acked, is set.
type tcpState struct {
	// progress grows as the peer takes data: the acknowledged bytes, or where
	// the system has no such count (acked false) a stand-in for the write watch.
	progress   uint64
	progressOK bool
	acked      bool
	// retrans counts segments sent again since the connection opened.
	retrans   uint64
	retransOK bool
	// lastAck is the time since the peer's last acknowledgement arrived.
	lastAck   time.Duration
	lastAckOK bool
}

// tcpStateOf reads the state of c with one getsockopt; nothing is known when
// c is not a TCP socket or this system cannot tell.
func tcpStateOf(c net.Conn) tcpState {
	if v, ok := socketOf(c).(*net.TCPConn); ok {
		return sockTCPState(v)
	}
	return tcpState{}
}

// socketOf unwraps c to the connection that holds the socket.
func socketOf(c net.Conn) net.Conn {
	for {
		switch v := c.(type) {
		case viaConn:
			c = v.Conn
		case *poolConn:
			c = v.Conn
		case *countingConn:
			c = v.Conn
		case *partConn:
			return v.TCPConn
		case *irohStream:
			c = v.Conn
		default:
			return c
		}
	}
}
