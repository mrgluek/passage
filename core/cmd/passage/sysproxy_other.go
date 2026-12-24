//go:build !windows && !darwin && !linux

package main

// newSystemProxy: no system switch here; the window shows the address to
// paste.
func newSystemProxy() systemProxy { return nil }
