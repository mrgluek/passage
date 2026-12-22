//go:build !linux && !darwin

package tunnel

import "syscall"

// sockAcked: this system gives no acknowledged count.
func sockAcked(syscall.Conn) (uint64, bool) { return 0, false }

// sockUnsent: this system gives no send queue length.
func sockUnsent(syscall.Conn) (int, bool) { return 0, false }
