//go:build !windows

// The rules are Linux's: paths mean something else on Windows.

package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestLinuxSettingsDir(t *testing.T) {
	program, config := t.TempDir(), t.TempDir()
	installed := filepath.Join(config, "Passage")
	if got := linuxSettingsDir(program, config); got != installed {
		t.Fatalf("empty program folder: %s", got)
	}
	// A link.txt beside the program (passage-cli's) does not make it portable.
	os.WriteFile(filepath.Join(program, linkName), []byte("x"), 0600)
	if got := linuxSettingsDir(program, config); got != installed {
		t.Fatalf("link.txt only: %s", got)
	}
	os.WriteFile(filepath.Join(program, iniName), nil, 0600)
	if got := linuxSettingsDir(program, config); got != program {
		t.Fatalf("passage.ini beside the program: %s", got)
	}
	if got := linuxSettingsDir("", config); got != installed {
		t.Fatalf("unknown program folder: %s", got)
	}
}

func TestExecArg(t *testing.T) {
	for in, want := range map[string]string{
		"/opt/passage":    "/opt/passage",
		"/home/a b/p":     `"/home/a b/p"`,
		`/x/a"b`:          `"/x/a\\"b"`,
		"/x/a$b`c":        "\"/x/a\\\\$b\\\\`c\"",
		`/x/a\b`:          `"/x/a\\\\b"`,
		"/x/100%/passage": "/x/100%%/passage",
	} {
		if got, err := execArg(in); err != nil || got != want {
			t.Errorf("%q: got %s (%v), want %s", in, got, err, want)
		}
	}
	for _, bad := range []string{"/a\nExec=x", "/a\tb", "/a\x00"} {
		if _, err := execArg(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
		if _, err := desktopEntry(bad); err == nil {
			t.Errorf("entry for %q", bad)
		}
	}
}

func TestDesktopEntry(t *testing.T) {
	entry, err := desktopEntry("/home/u/My Apps/passage")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{
		"[Desktop Entry]\n", `Exec="/home/u/My Apps/passage" %u` + "\n", "TryExec=/home/u/My Apps/passage\n",
		"Icon=info.gluek.passage\n", "MimeType=x-scheme-handler/passage;\n", "Terminal=false\n",
	} {
		if !strings.Contains(entry, line) {
			t.Errorf("entry misses %q:\n%s", line, entry)
		}
	}
}

func TestAutostart(t *testing.T) {
	command, err := autostartCommand("/opt/p/passage", "")
	if err != nil || command != "/opt/p/passage -autostart" {
		t.Fatal(command, err)
	}
	if c, err := autostartCommand("/opt/p/passage", "/tmp/d d"); err != nil || c != `/opt/p/passage -dir "/tmp/d d" -autostart` {
		t.Fatal(c, err)
	}
	entry := autostartEntry("/opt/p/passage", command)
	if !autostartEnabled(entry, command) {
		t.Fatal("own entry off:", entry)
	}
	for name, changed := range map[string]string{
		"hidden":      entry + "Hidden=true\n",
		"gnome off":   strings.Replace(entry, "X-GNOME-Autostart-enabled=true", "X-GNOME-Autostart-enabled=false", 1),
		"moved":       strings.ReplaceAll(entry, "/opt/p/", "/opt/q/"),
		"empty":       "",
		"other group": "[Other]\nExec=" + command + "\n",
	} {
		if autostartEnabled(changed, command) {
			t.Errorf("%s: shown as on", name)
		}
	}
}

func TestUserDownloadDir(t *testing.T) {
	for in, want := range map[string]string{
		"# c\nXDG_DOWNLOAD_DIR=\"$HOME/Загрузки\"\n": "/home/u/Загрузки",
		`XDG_DOWNLOAD_DIR="/data/dl"`:                "/data/dl",
		`XDG_DOWNLOAD_DIR="$HOME/"`:                  "",
		`XDG_DOWNLOAD_DIR="/home/u"`:                 "",
		`XDG_DOWNLOAD_DIR="relative"`:                "",
		`XDG_MUSIC_DIR="$HOME/Music"`:                "",
	} {
		if got := userDownloadDir([]byte(in), "/home/u"); got != filepath.FromSlash(want) {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

// Rows as Linux prints them on a little-endian machine.
const (
	procTCP = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:9C40 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 5001 1
   1: 0100007F:C001 0100007F:9C40 01 00000000:00000000 00:00000000 00000000  1000        0 5002 1
   2: 0100007F:C002 0100007F:9C40 01 00000000:00000000 00:00000000 00000000  1001        0 5003 1
   3: 0100007F:C003 0100007F:9C40 04 00000000:00000000 00:00000000 00000000     0        0 0 1
   4: 0100007F:C004 0100007F:9C40 01 00000000:00000000 00:00000000 00000000     0        0 5004 1
`
	procTCP6 = `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0000000000000000FFFF00000100007F:C005 0000000000000000FFFF00000100007F:9C40 01 00000000:00000000 00:00000000 00000000  1000        0 6001 1
`
)

func TestPeerAllowed(t *testing.T) {
	server := netip.MustParseAddrPort("127.0.0.1:40000")
	tables := [][]byte{[]byte(procTCP), []byte(procTCP6)}
	for port, want := range map[uint16]bool{
		0xC001: true,  // ours
		0xC002: false, // another user's
		0xC003: false, // closed: shows as root's
		0xC004: true,  // root
		0xC005: true,  // a v6 socket with a v4 address
		0xC006: false, // not in the table
	} {
		client := netip.AddrPortFrom(server.Addr(), port)
		if got := peerAllowed(tables, client, server, 1000); got != want {
			t.Errorf("port %#x: %v, want %v", port, got, want)
		}
	}
	if !peerAllowed(nil, server, server, 1000) {
		t.Error("without /proc the token is the protection")
	}
}

func TestClipboardCommands(t *testing.T) {
	names := func(c [][]string) []string {
		var out []string
		for _, x := range c {
			out = append(out, x[0])
		}
		return out
	}
	if got := names(clipboardCommands(true, true)); !slices.Equal(got, []string{"wl-copy", "xclip", "xsel"}) {
		t.Error(got)
	}
	if got := names(clipboardCommands(false, false)); len(got) != 0 {
		t.Error("without a session:", got)
	}
}

func TestPosixLocale(t *testing.T) {
	env := map[string]string{"LANG": "en_US.UTF-8", "LC_MESSAGES": "ru_RU.UTF-8"}
	get := func(k string) string { return env[k] }
	if got := language(posixLocale(get)); got != "ru" {
		t.Error(got)
	}
	env["LC_ALL"] = "C"
	if got := language(posixLocale(get)); got != "en" {
		t.Error(got)
	}
}
