package main

import (
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLinuxDesktopFiles(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("PATH", t.TempDir()) // no desktop tools

	p := linuxPlatform{}
	if p.autostart() {
		t.Fatal("on before it was set")
	}
	if err := p.setAutostart(false); err != nil {
		t.Fatal(err)
	}
	if err := p.setAutostart(true); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, ".config/autostart", appID+".desktop")
	entry, err := os.ReadFile(path)
	if err != nil || !p.autostart() {
		t.Fatal(string(entry), err)
	}
	exe, _ := programExe()
	if !strings.Contains(string(entry), "Exec="+exe+" -autostart") {
		t.Fatal(string(entry))
	}
	if err := p.setAutostart(false); err != nil || p.autostart() {
		t.Fatal("still on", err)
	}

	if err := installDesktopFiles(); err != nil {
		t.Fatal(err)
	}
	menu := filepath.Join(home, ".local/share/applications", appID+".desktop")
	icon := filepath.Join(home, ".local/share/icons/hicolor/scalable/apps", appID+".svg")
	for _, f := range []string{menu, icon} {
		if fi, err := os.Stat(f); err != nil || fi.Size() == 0 {
			t.Fatal(f, err)
		}
	}
	if err := p.setAutostart(true); err != nil {
		t.Fatal(err)
	}
	uninstall(t.TempDir(), "")
	for _, f := range []string{menu, icon, path} {
		if _, err := os.Stat(f); !os.IsNotExist(err) {
			t.Fatal("left behind:", f)
		}
	}
}

// Our own connection is accepted by the /proc check.
func TestOwnerListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") })}
	go srv.Serve(ownerListener{ln})
	defer srv.Close()
	if _, err := os.ReadFile("/proc/net/tcp"); err != nil {
		t.Skip("no /proc/net/tcp")
	}
	res, err := http.Get("http://" + ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if b, _ := io.ReadAll(res.Body); string(b) != "ok" {
		t.Fatal(string(b))
	}
}
