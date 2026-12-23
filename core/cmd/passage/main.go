// Command passage runs Passage in the Windows notification area, the macOS
// menu bar or in the background on Linux, with a window like the Android
// app's. On Windows, settings and link.txt (one link per line) live next to
// the program; on macOS in Application Support; on Linux in the user's config
// folder, or next to the program when passage.ini is there. Changes to
// link.txt are picked up while it runs.
//
//	passage.exe              # the window opens
//	passage.exe -autostart   # started at sign-in: tray only
//
// Linux shows the window in the default browser (see desktop_linux.go).
// Other platforms, and macOS without cgo, serve it on loopback for
// development.
package main

import (
	_ "embed"
	"flag"
	"fmt"
	"os"
	"path/filepath"
)

// version is set by scripts/build-cli.sh.
var version = "dev"

//go:embed ui/index.html
var indexHTML string

func main() {
	dir := flag.String("dir", "", "settings folder (default: Application Support on macOS, ~/.config/Passage on Linux, next to the program on Windows)")
	autostart := flag.Bool("autostart", false, "started at sign-in: no window")
	flag.Parse()
	startupLink = launchImport(flag.Args())
	d, err := portableDir(*dir)
	if err != nil {
		fatal(err)
	}
	runDesktop(d, *autostart)
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "passage:", err)
	showError(err.Error())
	os.Exit(1)
}

// irohHelper is passage-iroh next to this program, or "" if there is none.
func irohHelper() string {
	exe, err := programExe()
	if err != nil {
		return ""
	}
	path := filepath.Join(filepath.Dir(exe), "passage-iroh"+exeSuffix)
	if fi, err := os.Stat(path); err != nil || fi.IsDir() {
		return ""
	}
	return path
}
