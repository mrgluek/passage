package main

import (
	_ "embed"
	"fmt"
	"io"
	"log"
	"os"
	"slices"
	"strings"
	"sync"

	"fyne.io/systray"
	"github.com/godbus/dbus/v5"

	"github.com/mrgluek/passage/core/tunnel"
)

var (
	//go:embed icons/tray-on.png
	trayIconOn []byte
	//go:embed icons/tray-off.png
	trayIconOff []byte
)

// linuxTray is the tray icon and its menu, like the Windows one. Desktops
// without a tray host (plain GNOME) show nothing; the icon appears if one
// starts later.
type linuxTray struct {
	app        *App
	open, quit func()
	end        func()

	mu       sync.Mutex
	stopped  bool
	menuDone chan struct{}
	shown    *trayState // what the menu was built for
	toggle   *systray.MenuItem
	routes   map[string]*systray.MenuItem
	tooltip  lastText
}

// trayLog keeps the tray library's messages in passage.log: a desktop
// without a tray is not an error to print.
type trayLog struct {
	app    *App
	others io.Writer
}

func (l trayLog) Write(p []byte) (int, error) {
	if !strings.Contains(string(p), "systray") {
		return l.others.Write(p)
	}
	l.app.event("tray: %s", strings.TrimSpace(string(p[strings.Index(string(p), "systray"):])))
	return len(p), nil
}

// hasSessionBus: without one the D-Bus library would start a bus of its own.
func hasSessionBus() bool {
	if v := os.Getenv("DBUS_SESSION_BUS_ADDRESS"); v != "" && v != "autolaunch:" {
		return true
	}
	_, err := os.Stat(fmt.Sprintf("/run/user/%d/bus", os.Getuid()))
	return err == nil
}

// startTray returns nil when there is no session bus. A process starts it once.
func startTray(a *App, open, quit func()) *linuxTray {
	if !hasSessionBus() {
		return nil
	}
	if _, err := dbus.SessionBus(); err != nil {
		a.event("tray: %v", err)
		return nil
	}
	t := &linuxTray{app: a, open: open, quit: quit}
	log.SetOutput(trayLog{a, os.Stderr})
	systray.SetTitle("Passage")
	systray.SetOnTapped(open) // a left click, where the host sends one
	start, end := systray.RunWithExternalLoop(t.update, nil)
	t.end = end
	start()
	return t
}

func (t *linuxTray) stop() {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.stopped = true
	t.mu.Unlock()
	t.end()
}

// update redraws the icon and tooltip, and rebuilds the menu when the route
// choices changed.
func (t *linuxTray) update() {
	if t == nil {
		return
	}
	st := t.app.trayState()
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.stopped {
		return
	}
	if t.shown == nil || t.shown.Running != st.Running {
		if st.Running {
			systray.SetIcon(trayIconOn)
		} else {
			systray.SetIcon(trayIconOff)
		}
	}
	t.tooltip.apply(st.Tooltip, systray.SetTooltip)
	if t.shown == nil || t.shown.Lang != st.Lang || t.shown.My != st.My || t.shown.Update != st.Update || !slices.Equal(t.shown.Routes, st.Routes) {
		t.buildMenu(st)
	}
	// Each change is sent to the desktop, so only changes are made.
	key := "action_start"
	if st.Running {
		key = "action_stop"
	}
	if t.shown == nil || t.shown.Running != st.Running || t.shown.Lang != st.Lang {
		t.toggle.SetTitle(st.Text.F(key))
	}
	for mode, item := range t.routes {
		if checked := mode == st.Mode; checked != item.Checked() {
			if checked {
				item.Check()
			} else {
				item.Uncheck()
			}
		}
	}
	t.shown = &st
}

func (t *linuxTray) buildMenu(st trayState) {
	tr := st.Text
	if t.menuDone != nil {
		close(t.menuDone)
	}
	t.menuDone = make(chan struct{})
	done := t.menuDone
	onClick := func(item *systray.MenuItem, f func()) { go listenMenu(done, item.ClickedCh, f) }
	systray.ResetMenu()
	onClick(systray.AddMenuItem(tr.F("tray_open"), ""), t.open)
	if st.Update != "" {
		onClick(systray.AddMenuItem(tr.F("update_available", st.Update), ""), t.open)
	}
	systray.AddSeparator()
	key := "action_start"
	if st.Running {
		key = "action_stop"
	}
	t.toggle = systray.AddMenuItem(tr.F(key), "")
	onClick(t.toggle, func() { t.app.setRunning(!t.app.trayState().Running) })
	route := systray.AddMenuItem(tr.F("route_label"), "")
	t.routes = map[string]*systray.MenuItem{}
	add := func(mode, label string) {
		item := route.AddSubMenuItemCheckbox(label, "", mode == st.Mode)
		t.routes[mode] = item
		onClick(item, func() { t.app.setMode(mode) })
	}
	add(tunnel.ModeAuto, tr.F("mode_auto"))
	if st.My {
		add("my", tr.F("route_my"))
	}
	for _, r := range st.Routes {
		add(r.Mode, r.Label)
	}
	add(tunnel.ModeOff, tr.F("mode_off"))
	systray.AddSeparator()
	onClick(systray.AddMenuItem(tr.F("tray_quit"), ""), t.quit)
}
