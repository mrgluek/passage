package main

// The Linux app's files and rules, after the freedesktop.org specifications.
// Nothing here is Linux only, so the tests run everywhere.

import (
	"bufio"
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
)

// appID names the menu entry, the sign-in entry and the icon.
const appID = "info.gluek.passage"

// xdgHome is $variable when it is an absolute path, else fallback in home.
func xdgHome(variable, fallback string) (string, error) {
	if dir := os.Getenv(variable); filepath.IsAbs(dir) {
		return dir, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, fallback), nil
}

// linuxSettingsDir is the program's folder when passage.ini is already there
// (a portable copy), else Passage in the user's config folder.
func linuxSettingsDir(programDir, configDir string) string {
	if programDir != "" {
		if fi, err := os.Stat(filepath.Join(programDir, iniName)); err == nil && fi.Mode().IsRegular() && writable(programDir) {
			return programDir
		}
	}
	return filepath.Join(configDir, "Passage")
}

// desktopString escapes a value of type string.
func desktopString(s string) string { return strings.ReplaceAll(s, `\`, `\\`) }

// execReserved are the characters that need an argument of an Exec line quoted.
const execReserved = " \"'\\><~|&;$*?#()`"

// execArg is one argument of an Exec line, quoted only when it has to be:
// xdg-open, which window managers use for links, does not undo quotes.
func execArg(s string) (string, error) {
	if strings.IndexFunc(s, unicode.IsControl) >= 0 {
		return "", errors.New("the path has control characters")
	}
	if strings.ContainsAny(s, execReserved) {
		quoted := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "`", "\\`", `$`, `\$`).Replace(s)
		s = desktopString(`"` + quoted + `"`)
	}
	return strings.ReplaceAll(s, "%", "%%"), nil
}

// desktopEntry is the applications menu entry, which also opens passage:// links.
func desktopEntry(exe string) (string, error) {
	cmd, err := execArg(exe)
	if err != nil {
		return "", err
	}
	return `[Desktop Entry]
Type=Application
Name=Passage
GenericName=Local proxy
GenericName[ru]=Локальный прокси
Comment=A local SOCKS5 proxy for messaging apps
Comment[ru]=Локальный SOCKS5-прокси для мессенджеров
Exec=` + cmd + ` %u
TryExec=` + desktopString(exe) + `
Icon=` + appID + `
Terminal=false
Categories=Network;
Keywords=proxy;socks5;
MimeType=x-scheme-handler/passage;
StartupNotify=false
`, nil
}

// autostartCommand is the Exec line of the sign-in entry; dir is the -dir
// this copy was started with, or "".
func autostartCommand(exe, dir string) (string, error) {
	cmd, err := execArg(exe)
	if err != nil || dir == "" {
		return cmd + " -autostart", err
	}
	quoted, err := execArg(dir)
	return cmd + " -dir " + quoted + " -autostart", err
}

func autostartEntry(exe, command string) string {
	return `[Desktop Entry]
Type=Application
Name=Passage
Exec=` + command + `
TryExec=` + desktopString(exe) + `
Icon=` + appID + `
Terminal=false
X-GNOME-Autostart-enabled=true
`
}

// restoreCommand is the Exec line of the entry that restores the system
// proxy settings at sign-in.
func restoreCommand(exe, dir string) (string, error) {
	cmd, err := autostartCommand(exe, dir)
	return strings.TrimSuffix(cmd, "-autostart") + "-restore-proxy", err
}

// autostartEnabled reports whether a sign-in entry runs command. Desktop
// settings turn an entry off with Hidden or their own key.
func autostartEnabled(entry, command string) bool {
	keys := map[string]string{}
	group := ""
	for _, line := range strings.Split(entry, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			group = line
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok && group == "[Desktop Entry]" {
			keys[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return keys["Exec"] == command && keys["Hidden"] != "true" && keys["X-GNOME-Autostart-enabled"] != "false"
}

// userDownloadDir reads XDG_DOWNLOAD_DIR from user-dirs.dirs, where a
// translated desktop names the folder. "" when it is not set.
func userDownloadDir(userDirs []byte, home string) string {
	s := bufio.NewScanner(strings.NewReader(string(userDirs)))
	dir := ""
	for s.Scan() {
		v, ok := strings.CutPrefix(strings.TrimSpace(s.Text()), "XDG_DOWNLOAD_DIR=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"`)
		if rest, ok := strings.CutPrefix(v, "$HOME/"); ok && rest != "" {
			dir = filepath.Join(home, rest)
		} else if filepath.IsAbs(v) {
			dir = filepath.Clean(v)
		}
	}
	if dir == home {
		return "" // the way to say there is none
	}
	return dir
}

// procAddr reads an address of /proc/net/tcp or tcp6: the address in 32-bit
// words of this machine's byte order, then the port.
func procAddr(s string) (netip.AddrPort, bool) {
	host, port, ok := strings.Cut(s, ":")
	if !ok || len(host) != 8 && len(host) != 32 {
		return netip.AddrPort{}, false
	}
	raw := make([]byte, len(host)/2)
	for i := 0; i < len(host); i += 8 {
		word, err := strconv.ParseUint(host[i:i+8], 16, 32)
		if err != nil {
			return netip.AddrPort{}, false
		}
		binary.NativeEndian.PutUint32(raw[i/2:], uint32(word))
	}
	p, err := strconv.ParseUint(port, 16, 16)
	addr, ok := netip.AddrFromSlice(raw)
	if err != nil || !ok {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(addr.Unmap(), uint16(p)), true
}

// socketOwner finds the socket from local to remote in a /proc/net/tcp
// table and returns its user. A socket its process has closed (inode 0)
// shows as root's and does not count.
func socketOwner(table []byte, local, remote netip.AddrPort) (int, bool) {
	s := bufio.NewScanner(strings.NewReader(string(table)))
	for s.Scan() {
		f := strings.Fields(s.Text())
		if len(f) < 10 || f[9] == "0" {
			continue
		}
		l, ok1 := procAddr(f[1])
		r, ok2 := procAddr(f[2])
		if !ok1 || !ok2 || l != local || r != remote {
			continue
		}
		uid, err := strconv.Atoi(f[7])
		return uid, err == nil
	}
	return 0, false
}

// peerAllowed decides whether a loopback client may talk to the window: only
// this user's processes and root's. The token is in the browser's command
// line, which other users can read. Without any table (no /proc) the token
// alone protects the window.
func peerAllowed(tables [][]byte, client, server netip.AddrPort, uid int) bool {
	if len(tables) == 0 {
		return true
	}
	for _, t := range tables {
		if owner, ok := socketOwner(t, client, server); ok {
			return owner == uid || owner == 0
		}
	}
	return false
}

// clipboardCommands are the programs that can set the clipboard of this
// session, if they are installed.
func clipboardCommands(wayland, x11 bool) [][]string {
	var out [][]string
	if wayland {
		out = append(out, []string{"wl-copy"})
	}
	if x11 {
		out = append(out, []string{"xclip", "-selection", "clipboard"}, []string{"xsel", "--clipboard", "--input"})
	}
	return out
}

// posixLocale is the language of messages, by the variables' precedence.
func posixLocale(getenv func(string) string) string {
	for _, name := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
		if v := getenv(name); v != "" {
			return v
		}
	}
	return ""
}
