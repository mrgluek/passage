//go:build !windows

package main

import (
	"os"

	"golang.org/x/sys/unix"
)

// isTTY reports whether f is a terminal. /dev/null is a character device
// too, so the window-size ioctl is the test.
var isTTY = func(f *os.File) bool {
	_, err := unix.IoctlGetWinsize(int(f.Fd()), unix.TIOCGWINSZ)
	return err == nil
}

// termWidth is the terminal's width in columns, 0 when unknown.
var termWidth = func(f *os.File) int {
	ws, err := unix.IoctlGetWinsize(int(f.Fd()), unix.TIOCGWINSZ)
	if err != nil {
		return 0
	}
	return int(ws.Col)
}

// enableVT is true: unix terminals take escape codes as they are.
var enableVT = func(*os.File) bool { return true }
