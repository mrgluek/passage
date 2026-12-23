//go:build !windows && !linux && (!darwin || !cgo)

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
)

const exeSuffix = ""

// runDesktop serves the window on loopback, for development: the tray and
// the native window are Windows and macOS only.
func runDesktop(dir string, _ bool) {
	a := newApp(dir, version, irohHelper(), language(os.Getenv("LANG")), devPlatform{})
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	go a.run(ctx)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fatal(err)
	}
	ui := newWebUI(a, stop)
	if startupLink != "" {
		ui.addImport(startupLink)
	}
	fmt.Fprintf(os.Stderr, "Passage %s: settings in %s\nwindow: %s\n", version, dir, ui.url(ln.Addr()))
	srv := &http.Server{Handler: ui.handler()}
	go func() { <-ctx.Done(); srv.Close() }()
	srv.Serve(ln)
}

func showError(string) {}

type devPlatform struct{}

func (devPlatform) copyText(text string) error {
	if runtime.GOOS != "darwin" {
		return errors.New("copy is not supported here")
	}
	cmd := exec.Command("pbcopy")
	cmd.Stdin = strings.NewReader(text)
	return cmd.Run()
}

func (devPlatform) open(target string) error {
	name := "xdg-open"
	if runtime.GOOS == "darwin" {
		name = "open"
	}
	return exec.Command(name, target).Start()
}

func (devPlatform) canOpen(string) bool { return false }

func (devPlatform) device() map[string]any {
	return map[string]any{"os": runtime.GOOS, "arch": runtime.GOARCH, "go": runtime.Version()}
}

func (devPlatform) autostart() bool { return false }
func (devPlatform) setAutostart(bool) error {
	return errors.New("start at sign-in is not available here")
}

func (devPlatform) updateTarget() string             { return "" }
func (devPlatform) applyUpdate(string, string) error { return nil }
