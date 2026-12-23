//go:build !windows

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
)

func downloadsDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	if runtime.GOOS == "linux" {
		return linuxDownloadsDir(home)
	}
	return filepath.Join(home, "Downloads")
}

// linuxDownloadsDir is the desktop's download folder, Downloads, or home on
// a system that has neither.
func linuxDownloadsDir(home string) string {
	config, err := xdgHome("XDG_CONFIG_HOME", ".config")
	if err == nil {
		if b, err := os.ReadFile(filepath.Join(config, "user-dirs.dirs")); err == nil {
			if dir := userDownloadDir(b, home); dir != "" {
				return dir
			}
		}
	}
	dir := filepath.Join(home, "Downloads")
	if fi, err := os.Stat(dir); err == nil && fi.IsDir() {
		return dir
	}
	return home
}

func prepareReveal(*exec.Cmd, []string) {}
