//go:build !linux && !darwin

package tunnel

import "syscall"

// sockUnsent: this system gives no send queue length.
func sockUnsent(syscall.Conn) (int, bool) { return 0, false }
