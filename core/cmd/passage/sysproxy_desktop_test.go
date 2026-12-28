//go:build !windows

package main

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// fakeGsettings keeps org.gnome.system.proxy in memory.
type fakeGsettings struct {
	values   map[string]string
	readonly bool
	fail     string // the key whose writes fail
}

func (f *fakeGsettings) run(name string, args ...string) (string, error) {
	if name != "gsettings" || args[1] != gnomeSchema {
		return "", fmt.Errorf("unexpected %s %v", name, args)
	}
	switch args[0] {
	case "get":
		return gvariantQuote(f.values[args[2]]) + "\n", nil
	case "writable":
		return fmt.Sprintln(!f.readonly), nil
	case "set":
		if f.fail == args[2] {
			return "", errors.New("gsettings: failed")
		}
		v, err := gvariantString(args[3])
		f.values[args[2]] = v
		return "", err
	}
	return "", errors.New("unexpected")
}

func gnomeDesktop(mode, url string) (*desktopProxy, *fakeGsettings) {
	f := &fakeGsettings{values: map[string]string{"mode": mode, "autoconfig-url": url}}
	return &desktopProxy{current: "gnome", backends: map[string]desktopBackend{"gnome": gnomeProxy{f.run}}}, f
}

// fakeKDE is kreadconfig and kwriteconfig over a user file on disk and the
// system's defaults.
type fakeKDE struct {
	t            *testing.T
	file         string
	system       map[string]string
	user         map[string]string
	notified     int
	ignoreWrites bool
	fail         string // the key whose writes fail
	late         bool   // a failing write is applied all the same
}

func (f *fakeKDE) write() {
	text := "[Other]\nProxyType=9\n\n[Proxy Settings]\n"
	for _, k := range slices.Sorted(maps.Keys(f.user)) {
		text += k + "=" + f.user[k] + "\n"
	}
	if err := os.WriteFile(f.file, []byte(text), 0o600); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fakeKDE) run(name string, args ...string) (string, error) {
	key := args[5]
	if name == "kreadconfig6" {
		if v, ok := f.user[key]; ok {
			return v + "\n", nil
		}
		return f.system[key] + "\n", nil
	}
	if name != "kwriteconfig6" {
		return "", fmt.Errorf("unexpected %s", name)
	}
	if f.ignoreWrites {
		return "", nil
	}
	var err error
	if f.fail == key && args[len(args)-1] == kdeTypePAC {
		if err = errors.New("kwriteconfig6: signal: killed"); !f.late {
			return "", err
		}
	}
	switch args[len(args)-1] {
	case "--delete":
		delete(f.user, key)
	default:
		f.user[key] = args[len(args)-1]
	}
	f.write()
	return "", err
}

func kdeDesktop(t *testing.T, user map[string]string) (*desktopProxy, *fakeKDE, kdeProxy) {
	dir := t.TempDir()
	f := &fakeKDE{t: t, file: filepath.Join(dir, kdeFile), system: map[string]string{}, user: maps.Clone(user)}
	if f.user == nil {
		f.user = map[string]string{}
	}
	f.write()
	k := kdeProxy{run: f.run, reader: "kreadconfig6", writer: "kwriteconfig6", userFile: f.file,
		systemFiles: []string{filepath.Join(dir, "system")}, readFile: os.ReadFile, settingsChanged: func() { f.notified++ }}
	return &desktopProxy{current: "kde", backends: map[string]desktopBackend{"kde": k}}, f, k
}

const testPAC = "http://127.0.0.1:40000/proxy.pac"

func TestGnomeSwitch(t *testing.T) {
	for _, previous := range []string{"", "http://office.example.org/p.pac", `it's "odd" \ here`} {
		sp, f := gnomeDesktop("none", previous)
		b, err := enableSystemPAC(sp, testPAC)
		if err != nil {
			t.Fatal(err)
		}
		if f.values["mode"] != "auto" || f.values["autoconfig-url"] != testPAC {
			t.Fatal(f.values)
		}
		if ok, err := sp.HasPAC(testPAC, []string{"gnome"}); !ok || err != nil {
			t.Fatal(ok, err)
		}
		if changed, err := restoreSystemPAC(sp, b); !changed || err != nil {
			t.Fatal(changed, err)
		}
		if f.values["mode"] != "none" || f.values["autoconfig-url"] != previous {
			t.Fatal("not as before:", f.values)
		}
	}
}

func TestGnomeRefusals(t *testing.T) {
	for _, c := range []struct {
		mode, url string
		readonly  bool
		want      error
	}{
		{"manual", "", false, errSysManualProxy},
		{"auto", "http://other.example.org/p.pac", false, errSysForeignPAC},
		{"auto", "", false, errSysForeignPAC}, // automatic detection
		{"none", "", true, errSysPolicy},
	} {
		sp, f := gnomeDesktop(c.mode, c.url)
		f.readonly = c.readonly
		before := maps.Clone(f.values)
		if _, err := enableSystemPAC(sp, testPAC); !errors.Is(err, c.want) {
			t.Errorf("%+v: %v", c, err)
		}
		if !maps.Equal(before, f.values) {
			t.Errorf("%+v changed the settings: %v", c, f.values)
		}
	}
	// A write that fails leaves the settings as they were.
	sp, f := gnomeDesktop("none", "kept")
	f.fail = "mode"
	if _, err := enableSystemPAC(sp, testPAC); err == nil {
		t.Fatal("enabled")
	}
	if f.values["mode"] != "none" {
		t.Fatal(f.values)
	}
}

// Settings the user changed after Passage set them are not overwritten.
func TestGnomeChangedByUser(t *testing.T) {
	for _, c := range []struct {
		mode, url         string // what the user left
		wantMode, wantURL string
	}{
		{"manual", "http://mine.example.org/p.pac", "manual", "http://mine.example.org/p.pac"},
		{"auto", "http://mine.example.org/p.pac", "auto", "http://mine.example.org/p.pac"},
		{"auto", "", "auto", ""},
		// Turned off with our address left behind: only the address goes back.
		{"none", testPAC, "none", "before"},
		{"manual", testPAC, "manual", "before"},
	} {
		sp, f := gnomeDesktop("none", "before")
		b, err := enableSystemPAC(sp, testPAC)
		if err != nil {
			t.Fatal(err)
		}
		f.values["mode"], f.values["autoconfig-url"] = c.mode, c.url
		if ok, _ := sp.HasPAC(testPAC, []string{"gnome"}); ok != (c.mode == "auto" && c.url == testPAC) {
			t.Errorf("%+v: watcher says %v", c, ok)
		}
		if _, err := restoreSystemPAC(sp, b); err != nil {
			t.Fatal(err)
		}
		if f.values["mode"] != c.wantMode || f.values["autoconfig-url"] != c.wantURL {
			t.Errorf("%+v: %v", c, f.values)
		}
	}
}

func TestKDESwitch(t *testing.T) {
	for _, user := range []map[string]string{
		nil,
		{"ProxyType": "0"},
		{"ProxyType": "0", "Proxy Config Script": "http://old.example.org/p.pac", "NoProxyFor": "x"},
		{"Proxy Config Script": "http://old.example.org/p.pac"},
	} {
		sp, f, _ := kdeDesktop(t, user)
		b, err := enableSystemPAC(sp, testPAC)
		if err != nil {
			t.Fatal(user, err)
		}
		if f.user["ProxyType"] != "2" || f.user["Proxy Config Script"] != testPAC || f.notified == 0 {
			t.Fatal(user, f.user, f.notified)
		}
		if changed, err := restoreSystemPAC(sp, b); !changed || err != nil {
			t.Fatal(user, changed, err)
		}
		if !maps.Equal(f.user, user) && (len(user) != 0 || len(f.user) != 0) {
			t.Fatalf("not as before: %v, was %v", f.user, user)
		}
	}
}

func TestKDERefusals(t *testing.T) {
	for _, c := range []struct {
		user map[string]string
		want error
	}{
		{map[string]string{"ProxyType": "1"}, errSysManualProxy},
		{map[string]string{"ProxyType": "4"}, errSysManualProxy},
		{map[string]string{"ProxyType": "2", "Proxy Config Script": "http://other.example.org/p.pac"}, errSysForeignPAC},
		{map[string]string{"ProxyType": "3"}, errSysForeignPAC},
		{map[string]string{"ProxyType": "3", "Proxy Config Script": testPAC}, errSysForeignPAC},
		{map[string]string{"ProxyType[$i]": "0"}, errSysPolicy},
	} {
		sp, f, _ := kdeDesktop(t, c.user)
		if _, err := enableSystemPAC(sp, testPAC); !errors.Is(err, c.want) {
			t.Errorf("%v: %v", c.user, err)
		}
		if !maps.Equal(f.user, c.user) {
			t.Errorf("%v changed: %v", c.user, f.user)
		}
	}
	// A locked group in the system's file, and a write KDE does not take.
	sp, _, k := kdeDesktop(t, nil)
	os.WriteFile(k.systemFiles[0], []byte("[Proxy Settings][$i]\nProxyType=0\n"), 0o600)
	if _, err := enableSystemPAC(sp, testPAC); !errors.Is(err, errSysPolicy) {
		t.Error("locked group:", err)
	}
	sp, f, _ := kdeDesktop(t, nil)
	f.ignoreWrites = true
	if _, err := enableSystemPAC(sp, testPAC); err == nil {
		t.Error("an ignored write passed")
	}
}

// kdeBoth is a KDE session with gsettings installed.
func kdeBoth(t *testing.T, user map[string]string, mode, url string) (*desktopProxy, *fakeKDE, *fakeGsettings) {
	sp, k, _ := kdeDesktop(t, user)
	g := &fakeGsettings{values: map[string]string{"mode": mode, "autoconfig-url": url}}
	sp.backends["gnome"] = gnomeProxy{g.run}
	return sp, k, g
}

func TestKDEBothSwitch(t *testing.T) {
	user := map[string]string{kdeType: "0", kdeScript: "http://kde.example.org/p.pac"}
	sp, k, g := kdeBoth(t, user, "none", "http://gtk.example.org/p.pac")
	b, err := enableSystemPAC(sp, testPAC)
	if err != nil {
		t.Fatal(err)
	}
	if k.user[kdeType] != "2" || k.user[kdeScript] != testPAC || g.values["mode"] != "auto" || g.values["autoconfig-url"] != testPAC {
		t.Fatal(k.user, g.values)
	}
	if ok, err := sp.HasPAC(testPAC, []string{"kde", "gnome"}); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if _, err := restoreSystemPAC(sp, b); err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(k.user, user) || g.values["mode"] != "none" || g.values["autoconfig-url"] != "http://gtk.example.org/p.pac" {
		t.Fatal("not as before:", k.user, g.values)
	}
}

func TestKDEBothRefusals(t *testing.T) {
	for _, c := range []struct {
		user      map[string]string
		mode, url string
		want      error
	}{
		{map[string]string{kdeType: "1"}, "none", "", errSysManualProxy},
		{nil, "manual", "", errSysManualProxy},
		{nil, "auto", "http://other.example.org/p.pac", errSysForeignPAC},
		{map[string]string{kdeType: "3"}, "none", "", errSysForeignPAC},
	} {
		sp, k, g := kdeBoth(t, c.user, c.mode, c.url)
		before, gbefore := maps.Clone(k.user), maps.Clone(g.values)
		if _, err := enableSystemPAC(sp, testPAC); !errors.Is(err, c.want) {
			t.Errorf("%+v: %v", c, err)
		}
		if !maps.Equal(before, k.user) || !maps.Equal(gbefore, g.values) {
			t.Errorf("%+v changed: %v %v", c, k.user, g.values)
		}
	}
	// A write to the second copy that fails puts the first back.
	sp, k, g := kdeBoth(t, nil, "none", "")
	g.fail = "mode"
	if _, err := enableSystemPAC(sp, testPAC); err == nil || len(k.user) != 0 || g.values["mode"] != "none" {
		t.Fatal(err, k.user, g.values)
	}
}

// A setting only gsettings has on KDE is named as GNOME's: KDE's own settings
// do not show it.
func TestKDERefusalNamesTheGNOMESettings(t *testing.T) {
	for _, c := range []struct {
		user      map[string]string
		mode, url string
		want      string
	}{
		{nil, "manual", "", "browser_gnome_manual"},
		{nil, "auto", "http://other.example.org/p.pac", "browser_gnome_pac"},
		{map[string]string{kdeType: "1"}, "manual", "", "browser_refuse_manual"},
		{map[string]string{kdeType: "3"}, "none", "", "browser_refuse_pac"},
	} {
		sp, _, _ := kdeBoth(t, c.user, c.mode, c.url)
		_, err := enableSystemPAC(sp, testPAC)
		if got := noticeKey(err); got != c.want {
			t.Errorf("%+v: %s (%v)", c, got, err)
		}
		// The same at a start, over a backup of an earlier run.
		b := sysBackup{Active: true, Ours: testPAC}
		_, _, refusal, err := reapplySystemPAC(sp, &b)
		if got := noticeKey(refusal); err != nil || got != c.want {
			t.Errorf("%+v at start: %s (%v %v)", c, got, refusal, err)
		}
	}
	// In a GNOME session these are the system settings.
	sp, _ := gnomeDesktop("manual", "")
	if _, err := enableSystemPAC(sp, testPAC); noticeKey(err) != "browser_refuse_manual" {
		t.Error("GNOME:", err)
	}
}

// Our address already there, as a failed switch can leave it: restoring must
// not leave automatic configuration on without an address.
func TestRestoreWhenOursWasAlreadySet(t *testing.T) {
	for _, kind := range []string{kdeTypePAC, kdeTypeNone} {
		mode := map[string]string{kdeTypePAC: "auto", kdeTypeNone: "none"}[kind]
		sp, k, g := kdeBoth(t, map[string]string{kdeType: kind, kdeScript: testPAC}, mode, testPAC)
		b, err := enableSystemPAC(sp, testPAC)
		if err != nil {
			t.Fatal(kind, err)
		}
		if _, err := restoreSystemPAC(sp, b); err != nil {
			t.Fatal(kind, err)
		}
		if len(k.user) != 0 || g.values["mode"] != "none" || g.values["autoconfig-url"] != "" {
			t.Fatal(kind, k.user, g.values)
		}
	}
}

// Locked gsettings nobody uses are left out; one that holds a proxy refuses.
func TestKDEWithLockedGsettings(t *testing.T) {
	sp, k, g := kdeBoth(t, nil, "none", "")
	g.readonly = true
	b, err := enableSystemPAC(sp, testPAC)
	if err != nil || len(b.Services) != 1 || k.user[kdeType] != "2" || g.values["mode"] != "none" {
		t.Fatal(err, b.Services, k.user, g.values)
	}
	sp, k, g = kdeBoth(t, nil, "manual", "")
	g.readonly = true
	if _, err := enableSystemPAC(sp, testPAC); !errors.Is(err, errSysManualProxy) || len(k.user) != 0 {
		t.Fatal(err, k.user)
	}
}

// One copy changed by hand: the watcher sees it, and only the other goes back.
func TestKDEOneCopyChanged(t *testing.T) {
	for _, changeKDE := range []bool{true, false} {
		sp, k, g := kdeBoth(t, nil, "none", "before")
		b, err := enableSystemPAC(sp, testPAC)
		if err != nil {
			t.Fatal(err)
		}
		if changeKDE {
			k.user[kdeType] = "1"
			k.write()
		} else {
			g.values["mode"] = "manual"
		}
		if ok, err := sp.HasPAC(testPAC, []string{"kde", "gnome"}); ok || err != nil {
			t.Fatal(changeKDE, ok, err)
		}
		if _, err := restoreSystemPAC(sp, b); err != nil {
			t.Fatal(err)
		}
		// The changed one keeps the user's mode; our address is taken out of it.
		wantKDE, wantMode := "1", "none"
		if !changeKDE {
			wantKDE, wantMode = "", "manual"
		}
		if k.user[kdeType] != wantKDE || k.user[kdeScript] != "" || g.values["mode"] != wantMode || g.values["autoconfig-url"] != "before" {
			t.Fatal(changeKDE, k.user, g.values)
		}
	}
}

// The app over both: kill and restart, a change made while it was stopped,
// and a backup of a build that set KDE only.
func TestAppKDEBoth(t *testing.T) {
	dir := t.TempDir()
	sp, k, g := kdeBoth(t, nil, "none", "before")
	start := func() *App {
		a := newApp(dir, "test", "", "en", &fakePlatform{})
		a.sysProxy, a.portFree = sp, func(int) bool { return true }
		return a
	}
	ours := func() bool { return k.user[kdeType] == "2" && g.values["mode"] == "auto" }
	before := func() bool {
		return len(k.user) == 0 && g.values["mode"] == "none" && g.values["autoconfig-url"] == "before"
	}

	a := start()
	if err := a.setSystemPAC(true); err != nil || !ours() {
		t.Fatal(err, k.user, g.values)
	}
	if v := a.view().Browser; !v.On || !v.KDE {
		t.Fatalf("%+v", v)
	}
	a = start() // killed
	a.applySystemPACAtStart()
	if !ours() {
		t.Fatal(k.user, g.values)
	}
	a.restoreOnQuit(quitRestoreLimit)
	if !before() {
		t.Fatal("after a kill and a quit:", k.user, g.values)
	}

	// Killed, then one copy changed by hand: the next start sets neither.
	a = start()
	a.applySystemPACAtStart()
	g.values["mode"] = "manual"
	a = start()
	a.applySystemPACAtStart()
	if a.settings.SystemPAC || a.settings.SysBackup.Active || len(k.user) != 0 || g.values["mode"] != "manual" || g.values["autoconfig-url"] != "before" {
		t.Fatal(a.settings.SysBackup, k.user, g.values)
	}
	g.values["mode"] = "none"

	// A backup with KDE only gains gsettings at the next start.
	kde := sp.backends["gnome"]
	delete(sp.backends, "gnome")
	a = start()
	if err := a.setSystemPAC(true); err != nil || len(a.settings.SysBackup.Services) != 1 {
		t.Fatal(err, a.settings.SysBackup)
	}
	sp.backends["gnome"] = kde
	a = start()
	a.applySystemPACAtStart()
	if !ours() || len(a.settings.SysBackup.Services) != 2 {
		t.Fatal(a.settings.SysBackup, k.user, g.values)
	}
	if err := a.setSystemPAC(false); err != nil || !before() {
		t.Fatal(err, k.user, g.values)
	}
}

// A backup is restored on the desktop it was made on, whatever runs now.
// A write that fails, or is given up on after it went through, leaves the
// settings as they were.
func TestFailedSwitchOnLeavesTheSettings(t *testing.T) {
	const previous = "http://old.example.org/p.pac"
	sp, g := gnomeDesktop("none", previous)
	g.fail = "mode"
	if _, err := enableSystemPAC(sp, testPAC); err == nil {
		t.Fatal("GNOME: no error")
	}
	if g.values["mode"] != "none" || g.values["autoconfig-url"] != previous {
		t.Fatal("GNOME:", g.values)
	}
	for _, late := range []bool{false, true} {
		sp, k, _ := kdeDesktop(t, map[string]string{kdeType: kdeTypeNone, kdeScript: previous})
		k.fail, k.late = kdeType, late
		if _, err := enableSystemPAC(sp, testPAC); err == nil {
			t.Fatal("KDE: no error, late =", late)
		}
		if k.user[kdeType] != kdeTypeNone || k.user[kdeScript] != previous {
			t.Fatal("KDE:", k.user, "late =", late)
		}
	}
}

func TestRestoreFromAnotherSession(t *testing.T) {
	sp, f := gnomeDesktop("none", "")
	b, err := enableSystemPAC(sp, testPAC)
	if err != nil {
		t.Fatal(err)
	}
	for _, current := range []string{"", "kde"} {
		f.values["mode"], f.values["autoconfig-url"] = "auto", testPAC
		sp.current = current
		if _, err := restoreSystemPAC(sp, b); err != nil || f.values["mode"] != "none" {
			t.Fatal(current, err, f.values)
		}
	}
	if sp.Available() {
		t.Error("the switch shows on a desktop without it")
	}
	if _, err := enableSystemPAC(sp, testPAC); !errors.Is(err, errSysUnsupported) {
		t.Error(err)
	}
}

func TestLinuxDesktopName(t *testing.T) {
	for in, want := range map[string]string{
		"GNOME": "gnome", "ubuntu:GNOME": "gnome", "Budgie:GNOME": "gnome", "KDE": "kde",
		"": "", "Hyprland": "", "XFCE": "", "X-Cinnamon": "", "MATE": "",
	} {
		if got := linuxDesktop(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

// The app's switch over the GNOME settings: quit, a crash and the next start.
func TestAppGnomeProxy(t *testing.T) {
	dir := t.TempDir()
	sp, f := gnomeDesktop("none", "before")
	start := func() *App {
		a := newApp(dir, "test", "", "en", &fakePlatform{})
		a.sysProxy, a.portFree = sp, func(int) bool { return true }
		return a
	}
	ours := func(a *App) bool {
		a.mu.Lock()
		defer a.mu.Unlock()
		return f.values["mode"] == "auto" && f.values["autoconfig-url"] == a.pacURLLocked()
	}
	before := func() bool { return f.values["mode"] == "none" && f.values["autoconfig-url"] == "before" }

	a := start()
	a.settings.Running = false
	if err := a.setSystemPAC(true); err != nil || !ours(a) {
		t.Fatal(err, f.values)
	}
	if v := a.view().Browser; !v.System || !v.On || !v.Show {
		t.Fatalf("%+v", v)
	}
	a.restoreOnQuit(quitRestoreLimit)
	if !before() {
		t.Fatal("after quit:", f.values)
	}
	// The next start sets it again: the switch is still on.
	a = start()
	a.applySystemPACAtStart()
	if !ours(a) || !a.settings.SysBackup.Active {
		t.Fatal("not set at start:", f.values)
	}
	// Killed: the settings stay until the next start, which keeps one backup.
	a = start()
	a.applySystemPACAtStart()
	if !ours(a) {
		t.Fatal(f.values)
	}
	a.restoreOnQuit(quitRestoreLimit)
	if !before() {
		t.Fatal("after a crash and a quit:", f.values)
	}
	// Killed with the switch then found off: the next start restores.
	a = start()
	a.applySystemPACAtStart()
	a.settings.SystemPAC = false
	a.saveSettings()
	a = start()
	a.recoverSystemPAC()
	if !before() || a.settings.SysBackup.Active {
		t.Fatal("not recovered:", f.values)
	}
	// On, then off with the checkbox.
	if err := a.setSystemPAC(true); err != nil || a.setSystemPAC(false) != nil || !before() {
		t.Fatal(err, f.values)
	}
}

func TestBackupModeSaved(t *testing.T) {
	path := filepath.Join(t.TempDir(), iniName)
	s := defaultSettings()
	s.SysBackup = sysBackup{Active: true, Ours: testPAC, Services: []serviceBackup{
		{Name: "kde", PrevURL: "http://old.example.org/p.pac", Mode: "0"}, {Name: "gnome"},
	}}
	if err := s.save(path); err != nil {
		t.Fatal(err)
	}
	got, _, err := loadSettings(path)
	if err != nil || !slices.Equal(got.SysBackup.Services, s.SysBackup.Services) {
		t.Fatal(got.SysBackup.Services, err)
	}
	text, _ := os.ReadFile(path)
	if !strings.Contains(string(text), `sys_backup_service="gnome" ""`+"\n") {
		t.Fatal("a backup without a mode changed its form:", string(text))
	}
}
