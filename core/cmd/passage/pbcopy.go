//go:build darwin || (!windows && !linux)

package main

import (
	"os"
	"os/exec"
	"slices"
	"strings"
)

var pbcopyPath = "/usr/bin/pbcopy"

// pbcopy puts UTF-8 text on the macOS clipboard. Without a locale, as in an
// app started from Finder, the tool reads its input as Mac Roman.
func pbcopy(text string) error {
	cmd := exec.Command(pbcopyPath)
	// LC_ALL would override LC_CTYPE.
	env := slices.DeleteFunc(os.Environ(), func(v string) bool { return strings.HasPrefix(v, "LC_ALL=") })
	cmd.Env = append(env, "LC_CTYPE=UTF-8")
	cmd.Stdin = strings.NewReader(text)
	return cmd.Run()
}
