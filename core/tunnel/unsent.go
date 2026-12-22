package tunnel

import "net"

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

// ackedBytes reports how many bytes written to c the peer has taken; ok is
// false when c is not a TCP socket or this system cannot tell.
func ackedBytes(c net.Conn) (uint64, bool) {
	if v, ok := socketOf(c).(*net.TCPConn); ok {
		return sockAcked(v)
	}
	return 0, false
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
