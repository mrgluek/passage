package main

import (
	"context"
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/mrgluek/passage/core/tunnel"
)

const exeSuffix = ""

// linkEnv carries a passage:// link over the restart that takes it off the
// command line: other users can read that, not the environment.
const linkEnv = "PASSAGE_LAUNCH_LINK"

var (
	urlFlag       = flag.Bool("url", false, "print the address of the running window")
	quitFlag      = flag.Bool("quit", false, "stop the running Passage")
	uninstallFlag = flag.Bool("uninstall", false, "stop Passage and remove its menu, sign-in and icon files; settings stay")
)

//go:embed icons/passage.svg
var iconSVG []byte

// runDesktop runs the Linux app: the proxy, with the window in a browser.
// There is no tray; starting Passage again opens the window.
func runDesktop(dir string, autostart bool) {
	hideLink()
	override := ""
	if flag.Lookup("dir").Value.String() != "" {
		override = dir
	}
	if *uninstallFlag {
		uninstall(dir)
		return
	}
	// These two only talk to a running Passage: they never take its place.
	if *quitFlag || *urlFlag {
		err := talkToRunning(dir, autostart)
		if errors.Is(err, errNotRunning) && *quitFlag {
			fmt.Fprintln(os.Stderr, err)
		} else if err != nil {
			fatal(err)
		}
		return
	}
	var inst *instance
	for inst == nil {
		var err error
		if inst, err = claimInstance(dir, os.Getenv("XDG_RUNTIME_DIR")); err != nil {
			fatal(err)
		}
		if inst != nil {
			break
		}
		// The holder may have stopped meanwhile: then take its place.
		if err = talkToRunning(dir, autostart); errors.Is(err, errNotRunning) {
			continue
		} else if err != nil {
			fatal(err)
		}
		return
	}
	defer inst.close()

	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	if !signal.Ignored(syscall.SIGHUP) { // nohup stays in force
		signal.Notify(signals, syscall.SIGHUP)
	}
	go func() {
		select {
		case <-signals:
			signal.Stop(signals) // a second signal ends the process
			stop()
		case <-ctx.Done():
		}
	}()

	a := newApp(dir, version, irohHelper(), language(posixLocale(os.Getenv)), linuxPlatform{dir: override})
	if n := tunnel.SweepStaleHelpers(irohHelper(), filepath.Join(a.path(dataName), "iroh")); n > 0 {
		a.event("stopped %d helper(s) left by an earlier run", n)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fatal(err)
	}
	ui := newWebUI(a, stop)
	if startupLink != "" {
		ui.addImport(startupLink)
	}
	srv := &http.Server{Handler: ui.handler(), ReadHeaderTimeout: 10 * time.Second}
	go srv.Serve(ownerListener{ln})
	done := make(chan struct{})
	go func() { a.run(ctx); close(done) }()
	window := ui.url(ln.Addr())
	inst.serve(func(req instanceRequest) instanceReply {
		switch req.Cmd {
		case "open":
			if req.Link != "" {
				ui.addImport(launchImport([]string{req.Link}))
			}
		case "url", "quit":
		default:
			return instanceReply{Error: "unknown request"}
		}
		return instanceReply{URL: window}
	}, stop)
	// A copy tried with -dir leaves the menu alone.
	if override == "" && graphical() {
		go func() {
			if err := installDesktopFiles(); err != nil {
				a.event("menu entry not written: %v", err)
			}
		}()
	}
	if !autostart || startupLink != "" {
		fmt.Fprintf(os.Stderr, "Passage %s is running, settings in %s\nTo stop it: the Quit button in the window, Ctrl+C here, or passage -quit\n", version, dir)
		openWindow(window)
	}

	<-ctx.Done()
	shutdown, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if srv.Shutdown(shutdown) != nil {
		srv.Close()
	}
	if !waitDone(done, quitWaitLimit) {
		tunnel.KillHelpers() // no helper may outlive the app
		a.event("app quit: stop did not finish in %s", quitWaitLimit)
	}
}

// hideLink restarts Passage with a launch link moved from the command line
// to the environment, and takes it back from there.
func hideLink() {
	if link, ok := os.LookupEnv(linkEnv); ok {
		os.Unsetenv(linkEnv) // no child gets it
		startupLink = launchImport([]string{link})
		return
	}
	if startupLink == "" || flag.NArg() == 0 {
		return
	}
	exe, err := programExe()
	if err != nil {
		return
	}
	args := os.Args[:len(os.Args)-flag.NArg()]
	// On failure Passage goes on with the link it has.
	_ = syscall.Exec(exe, args, append(os.Environ(), linkEnv+"="+startupLink))
}

// talkToRunning hands this start over to the Passage that is running.
func talkToRunning(dir string, autostart bool) error {
	req := instanceRequest{Cmd: "open", Link: startupLink}
	switch {
	case *quitFlag:
		req = instanceRequest{Cmd: "quit"}
	case *urlFlag:
		req = instanceRequest{Cmd: "url"}
	case autostart && startupLink == "":
		return nil
	}
	reply, err := askInstance(dir, req, 15*time.Second)
	if err != nil {
		return err
	}
	switch req.Cmd {
	case "quit":
		if !instanceGone(dir, quitWaitLimit+5*time.Second) {
			return errors.New("Passage did not stop in time")
		}
	case "url":
		fmt.Println(reply.URL)
	default:
		openWindow(reply.URL)
	}
	return nil
}

func graphical() bool { return os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "" }

// openWindow opens the window in the default browser, or prints its address
// when there is no desktop session or no browser to open it.
func openWindow(url string) {
	if graphical() {
		err := runDetached("xdg-open", url)
		if err == nil {
			return
		}
		fmt.Fprintln(os.Stderr, "passage: could not open a browser:", err)
	}
	fmt.Fprintf(os.Stderr, "Open this address in a browser on this computer:\n%s\n", url)
}

// runDetached starts a program in its own session, so that it outlives
// Passage, and reports a failure that shows at once.
func runDetached(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return err
	case <-time.After(3 * time.Second):
		return nil // it is the browser itself, still running
	}
}

// showError reaches a user who started Passage from the menu.
func showError(message string) {
	if graphical() {
		if path, err := exec.LookPath("notify-send"); err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = exec.CommandContext(ctx, path, "Passage", message).Run()
		}
	}
}

// ownerListener accepts only this user's connections (see peerAllowed).
type ownerListener struct{ net.Listener }

func (l ownerListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if ownPeer(c) {
			return c, nil
		}
		c.Close()
	}
}

func ownPeer(c net.Conn) bool {
	client, err1 := netip.ParseAddrPort(c.RemoteAddr().String())
	server, err2 := netip.ParseAddrPort(c.LocalAddr().String())
	if err1 != nil || err2 != nil {
		return false
	}
	// The kernel's table can miss a socket while others come and go.
	for range 3 {
		var tables [][]byte
		// A client's socket is in tcp6 when it is a v6 socket with a v4 address.
		for _, name := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
			if b, err := os.ReadFile(name); err == nil {
				tables = append(tables, b)
			}
		}
		if peerAllowed(tables, client, server, os.Getuid()) {
			return true
		}
	}
	return false
}

type linuxPlatform struct{ dir string } // dir: the -dir given, or ""

// linuxTexts: the window shows the Linux wording.
func (linuxPlatform) linuxTexts() {}

// copiesInPage: the window copies by itself when there is no clipboard tool.
func (linuxPlatform) copiesInPage() {}

func (linuxPlatform) copyText(text string) error {
	for _, c := range clipboardCommands(os.Getenv("WAYLAND_DISPLAY") != "", os.Getenv("DISPLAY") != "") {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		cmd := exec.CommandContext(ctx, c[0], c[1:]...)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} // it stays to serve the clipboard
		cmd.Stdin = strings.NewReader(text)
		cmd.WaitDelay = time.Second
		err := cmd.Run()
		cancel()
		if err == nil {
			return nil
		}
	}
	return errors.New("no clipboard tool")
}

func (linuxPlatform) open(target string) error { return runDetached("xdg-open", target) }

// canOpen reports whether a program is registered for the scheme.
func (linuxPlatform) canOpen(scheme string) bool {
	return defaultHandler(scheme) != ""
}

func defaultHandler(scheme string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "xdg-mime", "query", "default", "x-scheme-handler/"+scheme).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func (linuxPlatform) device() map[string]any {
	out := map[string]any{"os": "linux", "arch": runtime.GOARCH, "go": runtime.Version()}
	b, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
			out["distribution"] = strings.Trim(v, `"'`)
		}
	}
	return out
}

func autostartPath() (string, error) {
	config, err := xdgHome("XDG_CONFIG_HOME", ".config")
	return filepath.Join(config, "autostart", appID+".desktop"), err
}

func (p linuxPlatform) autostartParts() (exe, command string, err error) {
	if exe, err = programExe(); err != nil {
		return "", "", err
	}
	command, err = autostartCommand(exe, p.dir)
	return exe, command, err
}

// autostart reports whether sign-in starts this copy: a moved program
// leaves the old entry, which then shows as off.
func (p linuxPlatform) autostart() bool {
	path, err := autostartPath()
	if err != nil {
		return false
	}
	entry, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	_, command, err := p.autostartParts()
	return err == nil && autostartEnabled(string(entry), command)
}

func (p linuxPlatform) setAutostart(on bool) error {
	path, err := autostartPath()
	if err != nil {
		return err
	}
	if !on {
		if err = os.Remove(path); errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	exe, command, err := p.autostartParts()
	if err != nil {
		return err
	}
	// The entry names the icon, so it is there even without the menu entry.
	if err = installIcon(); err != nil {
		return err
	}
	return writeShared(path, []byte(autostartEntry(exe, command)))
}

func (linuxPlatform) updateTarget() string { return "" }
func (linuxPlatform) applyUpdate(string, string) error {
	return errors.New("updates are not supported here")
}

// writeShared writes a file the desktop reads, unless it already has data.
func writeShared(path string, data []byte) error {
	if old, err := os.ReadFile(path); err == nil && slices.Equal(old, data) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func desktopPaths() (entry, icon string, err error) {
	data, err := xdgHome("XDG_DATA_HOME", ".local/share")
	return filepath.Join(data, "applications", appID+".desktop"),
		filepath.Join(data, "icons", "hicolor", "scalable", "apps", appID+".svg"), err
}

func installIcon() error {
	_, icon, err := desktopPaths()
	if err != nil {
		return err
	}
	return writeShared(icon, iconSVG)
}

// installDesktopFiles puts Passage in the applications menu and makes it open
// passage:// links, as Passage does on Windows at every start.
func installDesktopFiles() error {
	// A distribution package brings its own entry.
	if _, err := os.Stat("/usr/share/applications/" + appID + ".desktop"); err == nil {
		return nil
	}
	exe, err := programExe()
	if err != nil {
		return err
	}
	content, err := desktopEntry(exe)
	if err != nil {
		return err
	}
	entry, _, err := desktopPaths()
	if err != nil {
		return err
	}
	if err := installIcon(); err != nil {
		return err
	}
	old, _ := os.ReadFile(entry)
	if err := writeShared(entry, []byte(content)); err != nil {
		return err
	}
	if string(old) != content {
		runQuiet("update-desktop-database", filepath.Dir(entry))
	}
	// Another program the user chose for the links is left in place.
	if defaultHandler("passage") == "" {
		runQuiet("xdg-mime", "default", appID+".desktop", "x-scheme-handler/passage")
	}
	return nil
}

// runQuiet runs an optional desktop tool.
func runQuiet(name string, args ...string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = exec.CommandContext(ctx, name, args...).Run()
}

func uninstall(dir string) {
	*quitFlag = true
	if err := talkToRunning(dir, false); err != nil && !errors.Is(err, errNotRunning) {
		fatal(err)
	}
	entry, icon, err := desktopPaths()
	if err != nil {
		fatal(err)
	}
	auto, err := autostartPath()
	if err != nil {
		fatal(err)
	}
	for _, path := range []string{entry, icon, auto} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			fatal(err)
		}
	}
	runQuiet("update-desktop-database", filepath.Dir(entry))
	fmt.Fprintf(os.Stderr, "Removed the menu entry, the sign-in entry and the icon.\nSettings are kept in %s; delete that folder and the program's files to remove Passage completely.\n", dir)
}
