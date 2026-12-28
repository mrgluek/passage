//go:build !windows

package main

// The system proxy settings of GNOME (gsettings) and KDE (kioslaverc), used
// by the Linux app. On KDE both are set: Firefox reads gsettings there too. Only the automatic configuration is changed, as on
// Windows and macOS. Nothing here is Linux only, so the tests run on macOS too.

import (
	"bufio"
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// toolRunner runs a desktop's settings tool and returns what it prints.
type toolRunner func(name string, args ...string) (string, error)

// desktopBackend is one desktop's proxy settings.
type desktopBackend interface {
	// read returns the settings, and why they are locked, or "".
	read() (proxyService, string, error)
	// use turns automatic configuration on with url.
	use(url string) error
	// off turns automatic configuration off and removes url.
	off() error
	restore(sb serviceBackup) error
	// clearResidue puts back the previous address where ours is left unused.
	clearResidue(sb serviceBackup) error
}

// desktopProxy is the system proxy of a Linux desktop. A backup names the
// desktop it was made on, so it is restored there, whatever runs now.
type desktopProxy struct {
	current  string // "gnome", "kde", or "" for a desktop without the switch
	backends map[string]desktopBackend
}

func (p *desktopProxy) Available() bool { return p.backends[p.current] != nil }

// KDE: the settings are two copies of one, kioslaverc and gsettings.
func (p *desktopProxy) KDE() bool { return p.current == "kde" }

func (p *desktopProxy) backend(name string) (desktopBackend, error) {
	if b := p.backends[name]; b != nil {
		return b, nil
	}
	return nil, fmt.Errorf("the %s settings tools are not installed", name)
}

func (p *desktopProxy) Read() (proxyState, error) {
	var st proxyState
	if !p.Available() {
		return st, errSysUnsupported
	}
	s, locked, err := p.backends[p.current].read()
	if err != nil {
		return st, err
	}
	s.Name = p.current
	st.Services, st.Policy = []proxyService{s}, locked
	if g := p.backends["gnome"]; p.KDE() && g != nil {
		s, locked, err := g.read()
		switch {
		case err != nil:
			st.Unread++
		// Locked and unused: nothing to set, and no reason to refuse KDE's.
		case locked == "" || s.AutoConfigOn || s.ProxyEnable:
			s.Name = "gnome"
			st.Services = append(st.Services, s)
		}
	}
	return st, nil
}

// ReadServices reads the desktops of a backup.
func (p *desktopProxy) ReadServices(names []string) (found []proxyService, missing []string, err error) {
	for _, name := range names {
		b := p.backends[name]
		if b == nil {
			missing = append(missing, name)
			continue
		}
		s, _, e := b.read()
		if e != nil {
			err = cmp.Or(err, e)
			continue
		}
		s.Name = name
		found = append(found, s)
	}
	return found, missing, err
}

func (p *desktopProxy) SetAutoConfig(service, url string, on bool) error {
	b, err := p.backend(service)
	if err != nil {
		return err
	}
	if on {
		return b.use(url)
	}
	return b.off()
}

func (p *desktopProxy) Restore(sb serviceBackup) error {
	b, err := p.backend(sb.Name)
	if err != nil {
		return err
	}
	return b.restore(sb)
}

func (p *desktopProxy) ClearResidue(_ string, sb serviceBackup) error {
	b, err := p.backend(sb.Name)
	if err != nil {
		return err
	}
	return b.clearResidue(sb)
}

// HasPAC reads the desktops Passage set.
func (p *desktopProxy) HasPAC(url string, services []string) (bool, error) {
	found, _, err := p.ReadServices(services)
	if err != nil {
		return false, err
	}
	return !slices.ContainsFunc(found, func(s proxyService) bool { return !s.ours(url) }), nil
}

// gnomeProxy is org.gnome.system.proxy, which GNOME's programs and browsers
// follow.
type gnomeProxy struct{ run toolRunner }

const gnomeSchema = "org.gnome.system.proxy"

func (g gnomeProxy) get(key string) (string, error) {
	out, err := g.run("gsettings", "get", gnomeSchema, key)
	if err != nil {
		return "", err
	}
	return gvariantString(out)
}

func (g gnomeProxy) set(key, value string) error {
	_, err := g.run("gsettings", "set", gnomeSchema, key, gvariantQuote(value))
	return err
}

func (g gnomeProxy) read() (proxyService, string, error) {
	var s proxyService
	mode, err := g.get("mode")
	if err != nil {
		return s, "", err
	}
	url, err := g.get("autoconfig-url")
	if err != nil {
		return s, "", err
	}
	// "auto" without an address is automatic detection: someone's setting too.
	s.AutoConfigURL, s.AutoConfigOn, s.ProxyEnable = url, mode == "auto", mode == "manual"
	for _, key := range []string{"mode", "autoconfig-url"} {
		out, err := g.run("gsettings", "writable", gnomeSchema, key)
		if err != nil {
			return s, "", err
		}
		if strings.TrimSpace(out) != "true" {
			return s, "locked by the administrator: " + gnomeSchema + " " + key, nil
		}
	}
	return s, "", nil
}

// The address is written before the mode that uses it, and removed after.
func (g gnomeProxy) use(url string) error {
	if err := g.set("autoconfig-url", url); err != nil {
		return err
	}
	return g.set("mode", "auto")
}

func (g gnomeProxy) off() error {
	if err := g.set("mode", "none"); err != nil {
		return err
	}
	return g.set("autoconfig-url", "")
}

// restore: Passage only turns the switch on where the mode was "none".
func (g gnomeProxy) restore(sb serviceBackup) error {
	if err := g.set("mode", "none"); err != nil {
		return err
	}
	return g.set("autoconfig-url", sb.PrevURL)
}

func (g gnomeProxy) clearResidue(sb serviceBackup) error { return g.set("autoconfig-url", sb.PrevURL) }

// gvariantString reads a string as gsettings prints it: in single or double
// quotes, with backslash escapes.
func gvariantString(out string) (string, error) {
	s := strings.TrimSpace(out)
	if len(s) < 2 || s[0] != '\'' && s[0] != '"' || s[len(s)-1] != s[0] {
		return "", errors.New("unexpected gsettings output")
	}
	var b strings.Builder
	for i := 1; i < len(s)-1; i++ {
		if s[i] == '\\' && i+1 < len(s)-1 {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String(), nil
}

func gvariantQuote(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'"
}

// kdeProxy is the [Proxy Settings] group of kioslaverc, which KDE's programs
// and browsers on KDE follow.
type kdeProxy struct {
	run             toolRunner
	reader, writer  string // kreadconfig and kwriteconfig of this Plasma
	userFile        string
	systemFiles     []string
	readFile        func(string) ([]byte, error)
	settingsChanged func() // tells running programs to read them again
}

const (
	kdeFile     = "kioslaverc"
	kdeGroup    = "Proxy Settings"
	kdeType     = "ProxyType" // 0 none, 1 manual, 2 PAC, 3 auto-detect, 4 environment
	kdeScript   = "Proxy Config Script"
	kdeTypeNone = "0"
	kdeTypePAC  = "2"
	kdeTypeWPAD = "3"
)

func (k kdeProxy) get(key string) (string, error) {
	out, err := k.run(k.reader, "--file", kdeFile, "--group", kdeGroup, "--key", key)
	return strings.TrimRight(out, "\r\n"), err
}

// set writes key in the user's file, or removes it for an empty value.
func (k kdeProxy) set(key, value string) error {
	args := []string{"--file", kdeFile, "--group", kdeGroup, "--key", key}
	if value == "" {
		args = append(args, "--delete")
	} else {
		args = append(args, "--", value)
	}
	_, err := k.run(k.writer, args...)
	return err
}

// userValue is what the user's own file has for key, and locked whether an
// administrator or the file itself forbids changing the group or key.
func (k kdeProxy) userValue(key string) (value string, locked bool) {
	for _, file := range append(slices.Clone(k.systemFiles), k.userFile) {
		data, err := k.readFile(file)
		if err != nil {
			continue
		}
		group := ""
		s := bufio.NewScanner(strings.NewReader(string(data)))
		for s.Scan() {
			line := strings.TrimSpace(s.Text())
			if strings.HasPrefix(line, "[") {
				group = line
				// A locked file, or a locked proxy group.
				if line == "[$i]" || line == "["+kdeGroup+"][$i]" {
					locked = true
				}
				continue
			}
			name, v, ok := strings.Cut(line, "=")
			if !ok || group != "["+kdeGroup+"]" && group != "["+kdeGroup+"][$i]" {
				continue
			}
			name = strings.TrimSpace(name)
			if base, isLocked := strings.CutSuffix(name, "[$i]"); isLocked && (base == kdeType || base == kdeScript) {
				name, locked = base, true
			}
			if file == k.userFile && name == key {
				value = strings.TrimSpace(v)
			}
		}
	}
	return value, locked
}

func (k kdeProxy) read() (proxyService, string, error) {
	var s proxyService
	kind, err := k.get(kdeType)
	if err != nil {
		return s, "", err
	}
	script, err := k.get(kdeScript)
	if err != nil {
		return s, "", err
	}
	kind = cmp.Or(kind, kdeTypeNone)
	s.AutoConfigOn = kind == kdeTypePAC || kind == kdeTypeWPAD
	if kind != kdeTypeWPAD { // auto-detection is not our address, whatever the script says
		s.AutoConfigURL = script
	}
	s.ProxyEnable = kind != kdeTypeNone && !s.AutoConfigOn
	mode, locked := k.userValue(kdeType)
	s.Mode = mode
	if locked {
		return s, "locked by the administrator: " + kdeFile, nil
	}
	return s, "", nil
}

// apply writes both keys, tells running programs and checks that it took.
func (k kdeProxy) apply(kind, script string) error {
	if err := errors.Join(k.set(kdeScript, script), k.set(kdeType, kind)); err != nil {
		return err
	}
	k.settingsChanged()
	got, err := k.get(kdeType)
	if err != nil {
		return err
	}
	if cmp.Or(got, kdeTypeNone) != cmp.Or(kind, kdeTypeNone) {
		return errors.New("KDE did not take the new proxy setting")
	}
	return nil
}

func (k kdeProxy) use(url string) error { return k.apply(kdeTypePAC, url) }

func (k kdeProxy) off() error { return k.apply(kdeTypeNone, "") }

// restore puts back the user's own two keys, removing those that were not
// there. Passage only turns the switch on where no proxy was in force.
func (k kdeProxy) restore(sb serviceBackup) error {
	if err := errors.Join(k.set(kdeScript, sb.PrevURL), k.set(kdeType, sb.Mode)); err != nil {
		return err
	}
	k.settingsChanged()
	return nil
}

func (k kdeProxy) clearResidue(sb serviceBackup) error {
	if err := k.set(kdeScript, sb.PrevURL); err != nil {
		return err
	}
	k.settingsChanged()
	return nil
}

// linuxDesktop is the desktop whose settings the switch changes, from
// XDG_CURRENT_DESKTOP, or "".
func linuxDesktop(current string) string {
	for _, name := range strings.Split(current, ":") {
		switch strings.ToUpper(name) {
		case "GNOME":
			return "gnome"
		case "KDE":
			return "kde"
		}
	}
	return ""
}
