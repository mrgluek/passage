//go:build windows

package tunnel

import (
	"errors"
	"syscall"
)

const wsaConnRefused = syscall.Errno(10061)

func isConnRefused(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, wsaConnRefused)
}
