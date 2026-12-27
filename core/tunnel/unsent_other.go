//go:build !linux && !darwin

package tunnel

import "syscall"

// sockTCPState: this system tells nothing.
func sockTCPState(syscall.Conn) tcpState { return tcpState{} }

// sockUnsent: this system gives no send queue length.
func sockUnsent(syscall.Conn) (int, bool) { return 0, false }
