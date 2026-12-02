//go:build !linux && !darwin

package tunnel

import "net"

// sockUnsent: this system gives no send queue length.
func sockUnsent(*net.TCPConn) (int, bool) { return 0, false }
