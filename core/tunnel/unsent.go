package tunnel

import "net"

// unsentBytes reports the bytes written to c that the system still holds in
// the socket send queue; ok is false when c is not a TCP or Unix socket or
// this system cannot tell.
func unsentBytes(c net.Conn) (n int, ok bool) {
	for {
		switch v := c.(type) {
		case *net.TCPConn:
			return sockUnsent(v)
		case *net.UnixConn:
			return sockUnsent(v)
		case viaConn:
			c = v.Conn
		case *poolConn:
			c = v.Conn
		case *countingConn:
			c = v.Conn
		case *partConn:
			return sockUnsent(v.TCPConn)
		case *irohStream:
			c = v.Conn
		default:
			return 0, false
		}
	}
}
