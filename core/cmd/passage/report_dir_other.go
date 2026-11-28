//go:build !windows

package main

import (
	"os"
	"os/exec"
	"path/filepath"
)

func downloadsDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, "Downloads")
}

func prepareReveal(*exec.Cmd, []string) {}
