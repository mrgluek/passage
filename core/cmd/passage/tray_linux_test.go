//go:build !race

// The tray library reads its menu version without a lock, which the race
// detector reports; CI runs this test without it.

package main

import (
	"bufio"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

// watcher stands in for a desktop's tray host.
type watcher struct{ items chan string }

func (w watcher) RegisterStatusNotifierItem(_ string, from dbus.Sender) *dbus.Error {
	w.items <- string(from)
	return nil
}

type menuNode struct {
	ID       int32
	Props    map[string]dbus.Variant
	Children []dbus.Variant
}

type menuItem struct {
	id      int32
	label   string
	checked bool
}

// menuItems lists the menu, submenu entries after their parent.
func menuItems(n menuNode) []menuItem {
	var out []menuItem
	label, _ := n.Props["label"].Value().(string)
	if label != "" {
		state, _ := n.Props["toggle-state"].Value().(int32)
		out = append(out, menuItem{n.ID, label, state == 1})
	}
	for _, c := range n.Children {
		var child menuNode
		if dbus.Store([]any{c.Value()}, &child) == nil {
			out = append(out, menuItems(child)...)
		}
	}
	return out
}

// The only test that starts the tray: a process can do so once.
func TestTray(t *testing.T) {
	daemon := exec.Command("dbus-daemon", "--session", "--nofork", "--print-address=1")
	out, err := daemon.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := daemon.Start(); err != nil {
		t.Skip("no dbus-daemon:", err)
	}
	t.Cleanup(func() { daemon.Process.Kill(); daemon.Wait() })
	address, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", strings.TrimSpace(address))

	a := newApp(t.TempDir(), "test", "", "en", &fakePlatform{})
	a.settings.Running = false
	opened, quit := make(chan struct{}, 4), make(chan struct{}, 4)
	// No tray host yet, as on plain GNOME: the tray starts all the same.
	tray := startTray(a, func() { opened <- struct{}{} }, func() { quit <- struct{}{} })
	if tray == nil {
		t.Fatal("no tray with a session bus")
	}
	t.Cleanup(tray.stop)
	a.changed = tray.update

	host, err := dbus.Connect(strings.TrimSpace(address))
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	w := watcher{make(chan string, 4)}
	if err := host.Export(w, "/StatusNotifierWatcher", "org.kde.StatusNotifierWatcher"); err != nil {
		t.Fatal(err)
	}
	// A host that starts later gets the icon.
	time.Sleep(500 * time.Millisecond)
	if _, err := host.RequestName("org.kde.StatusNotifierWatcher", 0); err != nil {
		t.Fatal(err)
	}
	var name string
	select {
	case name = <-w.items:
	case <-time.After(10 * time.Second):
		t.Fatal("the tray did not register with a later host")
	}

	item := host.Object(name, "/StatusNotifierItem")
	menu := host.Object(name, "/StatusNotifierItem/menu")
	layout := func() []menuItem {
		t.Helper()
		var revision uint32
		var root menuNode
		// The first answer after a change may leave submenus for the next one.
		for range 2 {
			if err := menu.Call("com.canonical.dbusmenu.GetLayout", 0, int32(0), int32(-1), []string{}).Store(&revision, &root); err != nil {
				t.Fatal(err)
			}
			time.Sleep(300 * time.Millisecond)
		}
		return menuItems(root)
	}
	labels := func(items []menuItem) []string {
		var out []string
		for _, i := range items {
			if i.checked {
				out = append(out, "*"+i.label)
			} else {
				out = append(out, i.label)
			}
		}
		return out
	}
	click := func(label string) {
		t.Helper()
		items := layout()
		i := slices.IndexFunc(items, func(i menuItem) bool { return i.label == label })
		if i < 0 {
			t.Fatal("no menu item", label, labels(items))
		}
		if err := menu.Call("com.canonical.dbusmenu.Event", 0, items[i].id, "clicked", dbus.MakeVariant(0), uint32(0)).Err; err != nil {
			t.Fatal(err)
		}
	}
	wait := func(c chan struct{}, what string) {
		t.Helper()
		select {
		case <-c:
		case <-time.After(5 * time.Second):
			t.Fatal("no", what)
		}
	}
	text := tr(table("en"))
	want := []string{"Open Passage", text.F("action_start"), text.F("route_label"), "*" + text.F("mode_auto"), text.F("mode_off"), "Quit"}
	if got := labels(layout()); !slices.Equal(got, want) {
		t.Fatalf("menu %q, want %q", got, want)
	}

	click("Open Passage")
	wait(opened, "window from the menu")
	if err := item.Call("org.kde.StatusNotifierItem.Activate", 0, int32(0), int32(0)).Err; err != nil {
		t.Fatal(err)
	}
	wait(opened, "window from a click")
	click(text.F("mode_off"))
	click(text.F("action_start"))
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		st := a.trayState()
		if st.Running && st.Mode == "off" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the menu did not act:", st.Running, st.Mode)
		}
	}
	a.changed()
	got := labels(layout())
	if !slices.Contains(got, text.F("action_stop")) || !slices.Contains(got, "*"+text.F("mode_off")) {
		t.Fatal("menu not redrawn:", got)
	}
	if v, err := item.GetProperty("org.kde.StatusNotifierItem.ToolTip"); err != nil || !strings.Contains(v.String(), "Passage") {
		t.Fatal("tooltip:", v, err)
	}
	click("Quit")
	wait(quit, "quit")
	a.setRunning(false)
	tray.stop()
	tray.update() // after the stop it does nothing
}
