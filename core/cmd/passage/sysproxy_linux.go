package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
)

// toolTimeout bounds one call of a settings tool. A write waits for the disk
// to sync, which can take many seconds on a busy one.
const toolTimeout = 20 * time.Second

func runTool(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), toolTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && len(exit.Stderr) > 0 {
			err = errors.New(strings.TrimSpace(string(exit.Stderr)))
		}
		return "", errors.New(filepath.Base(name) + ": " + err.Error())
	}
	return string(out), nil
}

// newSystemProxy has the desktops whose tools are installed, or is nil when
// none are. The switch shows on GNOME and KDE.
func newSystemProxy() systemProxy {
	p := &desktopProxy{current: linuxDesktop(os.Getenv("XDG_CURRENT_DESKTOP")), backends: map[string]desktopBackend{}}
	if _, err := exec.LookPath("gsettings"); err == nil {
		// Without GNOME's schema there is nothing to set.
		if _, err := runTool("gsettings", "get", gnomeSchema, "mode"); err == nil {
			p.backends["gnome"] = gnomeProxy{runTool}
		}
	}
	for _, version := range []string{"6", "5"} {
		writer, err := exec.LookPath("kwriteconfig" + version)
		if err != nil {
			continue
		}
		reader, err := exec.LookPath("kreadconfig" + version)
		if err != nil {
			continue
		}
		config, err := xdgHome("XDG_CONFIG_HOME", ".config")
		if err != nil {
			break
		}
		var system []string
		dirs := os.Getenv("XDG_CONFIG_DIRS")
		if dirs == "" {
			dirs = "/etc/xdg"
		}
		for _, dir := range filepath.SplitList(dirs) {
			system = append(system, filepath.Join(dir, kdeFile))
		}
		p.backends["kde"] = kdeProxy{run: runTool, reader: reader, writer: writer, userFile: filepath.Join(config, kdeFile),
			systemFiles: system, readFile: os.ReadFile, settingsChanged: notifyKDE}
		break
	}
	if len(p.backends) == 0 {
		return nil
	}
	return p
}

// notifyKDE asks running KDE programs to read the proxy settings again.
func notifyKDE() {
	if !hasSessionBus() {
		return
	}
	if conn, err := dbus.SessionBus(); err == nil {
		_ = conn.Emit("/KIO/Scheduler", "org.kde.KIO.Scheduler.reparseSlaveConfiguration", "")
	}
}
