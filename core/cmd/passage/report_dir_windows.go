//go:build windows

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/windows"
)

func downloadsDir() string {
	if p, err := windows.KnownFolderPath(windows.FOLDERID_Downloads, windows.KF_FLAG_DEFAULT); err == nil && p != "" {
		return p
	}
	if home := os.Getenv("USERPROFILE"); home != "" {
		return filepath.Join(home, "Downloads")
	}
	return ""
}

// prepareReveal quotes the path the way Explorer reads it.
func prepareReveal(cmd *exec.Cmd, args []string) {
	if len(args) == 1 && len(args[0]) > len("/select,") {
		cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: `explorer.exe /select,"` + args[0][len("/select,"):] + `"`}
	}
}
