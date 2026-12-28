package main

import (
	"cmp"
	"errors"
	"slices"
	"strings"
)

// systemProxy is the part of the system's proxy settings Passage may touch:
// the auto-config address of each network service. Windows has one, kept in
// the registry; macOS has one per network service. The state machine below
// is tested on every platform through a fake.
type systemProxy interface {
	// Read returns the current settings.
	Read() (proxyState, error)
	// SetAutoConfig sets one service's auto-config address. With on it is
	// turned on; without, url is the address to leave behind unused, and an
	// empty url removes it where the system can (Windows), else only turns
	// auto-config off (macOS keeps the address). It tells running programs
	// that the settings changed.
	SetAutoConfig(service, url string, on bool) error
	// HasPAC says whether url is still the auto-config address in use. It is
	// called every few seconds, so it reads no more than that; services are
	// the ones Passage set. An error means unknown.
	HasPAC(url string, services []string) (bool, error)
}

// proxyState is what a read finds.
type proxyState struct {
	Services []proxyService
	// Policy names the policy value that manages the proxy settings; empty when none does.
	Policy string
	// Unread counts services that could not be read; they are left alone.
	Unread int
}

// serviceReader reads named services only. missing lists names the system
// no longer knows; any other error means the read should be tried again.
type serviceReader interface {
	ReadServices(names []string) (found []proxyService, missing []string, err error)
}

// errServiceGone is a read of a service the system no longer knows.
var errServiceGone = errors.New("not a known network service")

// proxyService is one service's settings. Only the auto-config address is
// ever written; the other fields are read to decide and kept for diagnosis.
type proxyService struct {
	Name          string // empty on Windows
	AutoConfigURL string
	AutoConfigOn  bool
	ProxyEnable   bool // a manual proxy is on
	ProxyServer   string
	AutoDetect    bool
	Mode          string // the desktop's own setting, where it has one (KDE)
}

// The parts of a systemProxy only some platforms need.
type (
	// backupRestorer puts a backup back as a whole, not only its address.
	backupRestorer interface{ Restore(sb serviceBackup) error }
	// residueClearer removes our address where the user turned it off but
	// left it in place.
	residueClearer interface {
		ClearResidue(ours string, sb serviceBackup) error
	}
	// switchable says whether this desktop has a setting Passage may change.
	switchable interface{ Available() bool }
	// kdeSession says whether the services are two copies of KDE's one
	// setting, which are set together or not at all.
	kdeSession interface{ KDE() bool }
)

// systemSwitch: the window offers the system proxy switch.
func systemSwitch(sp systemProxy) bool {
	s, ok := sp.(switchable)
	return sp != nil && (!ok || s.Available())
}

func isKDE(sp systemProxy) bool {
	k, ok := sp.(kdeSession)
	return ok && k.KDE()
}

// ours: the service uses url now.
func (s proxyService) ours(url string) bool { return s.AutoConfigOn && s.AutoConfigURL == url }

// refusal says why Passage must leave this service alone, or nil.
func (s proxyService) refusal(url string) error {
	switch {
	case s.AutoConfigOn && s.AutoConfigURL != url:
		return errSysForeignPAC
	case s.ProxyEnable:
		return errSysManualProxy
	}
	return nil
}

// refusalOf is s.refusal that also tells where the setting is when the
// desktop's own settings do not show it: on KDE, gsettings is a second copy.
func refusalOf(sp systemProxy, s proxyService, url string) error {
	err := s.refusal(url)
	if err != nil && s.Name == "gnome" && isKDE(sp) {
		return &gnomeSettingError{err}
	}
	return err
}

// gnomeSettingError is a refusal for a setting of GNOME in a KDE session.
type gnomeSettingError struct{ err error }

func (e *gnomeSettingError) Error() string { return e.err.Error() + " (in the GNOME settings)" }
func (e *gnomeSettingError) Unwrap() error { return e.err }

// sysBackup is saved in passage.ini while the address is ours, so a crash
// can be undone at the next start.
type sysBackup struct {
	Active   bool
	Ours     string // the address Passage set
	Services []serviceBackup
}

// serviceBackup is one service Passage changed.
type serviceBackup struct {
	Name        string
	PrevURL     string // the address before; empty when there was none
	ProxyEnable bool
	ProxyServer string
	AutoDetect  bool
	Mode        string
}

func (b sysBackup) has(name string) bool {
	for _, s := range b.Services {
		if s.Name == name {
			return true
		}
	}
	return false
}

var (
	errSysForeignPAC  = errors.New("another auto-config address is set")
	errSysManualProxy = errors.New("a manual proxy is on")
	errSysPolicy      = errors.New("the proxy settings are managed by a policy")
	errSysUnsupported = errors.New("not supported on this system")
	errSysUnreadable  = errors.New("the network services could not be read")
)

// enableSystemPAC points every service at url. It refuses, without changing
// anything, when a service has another address or a manual proxy, or a
// policy manages the settings.
func enableSystemPAC(sp systemProxy, url string) (sysBackup, error) {
	if sp == nil {
		return sysBackup{}, errSysUnsupported
	}
	st, err := sp.Read()
	if err != nil {
		return sysBackup{}, err
	}
	if st.Policy != "" {
		return sysBackup{}, &policyError{st.Policy}
	}
	if len(st.Services) == 0 && st.Unread > 0 {
		return sysBackup{}, errSysUnreadable
	}
	for _, s := range st.Services {
		if err := refusalOf(sp, s, url); err != nil {
			return sysBackup{}, err
		}
	}
	b := sysBackup{Active: true, Ours: url}
	if err := addServices(sp, st, &b); err != nil {
		restoreSystemPAC(sp, b)
		return sysBackup{}, err
	}
	return b, nil
}

// extendSystemPAC points services that appeared since b was made at its
// address, skipping those Passage must leave alone. It reports how many it
// added and how many it skipped.
func extendSystemPAC(sp systemProxy, b *sysBackup) (added, skipped int, err error) {
	if sp == nil || !b.Active {
		return 0, 0, nil
	}
	st, err := sp.Read()
	if err != nil || st.Policy != "" {
		return 0, 0, err
	}
	var fresh []proxyService
	for _, s := range st.Services {
		switch {
		case b.has(s.Name):
		case s.refusal(b.Ours) != nil:
			skipped++
		default:
			fresh = append(fresh, s)
		}
	}
	if isKDE(sp) && slices.ContainsFunc(st.Services, func(s proxyService) bool { return s.refusal(b.Ours) != nil }) {
		return 0, skipped, nil
	}
	n := len(b.Services)
	err = addServices(sp, proxyState{Services: fresh}, b)
	return len(b.Services) - n, skipped, err
}

// backupOf is what s had before Passage. Our own address there is left by an
// earlier run: the state before it had neither it nor the mode that used it.
func backupOf(s proxyService, ours string) serviceBackup {
	sb := serviceBackup{Name: s.Name, PrevURL: s.AutoConfigURL, ProxyEnable: s.ProxyEnable, ProxyServer: s.ProxyServer, AutoDetect: s.AutoDetect, Mode: s.Mode}
	if sb.PrevURL == ours {
		sb.PrevURL, sb.Mode = "", ""
	}
	return sb
}

// addServices sets url on each service in st that does not use it yet and
// records the previous state in b, also for services already pointing at it.
// A service whose write fails is put back and not recorded.
func addServices(sp systemProxy, st proxyState, b *sysBackup) error {
	for _, s := range st.Services {
		sb := backupOf(s, b.Ours)
		if !s.ours(b.Ours) {
			if err := sp.SetAutoConfig(s.Name, b.Ours, true); err != nil {
				// The write may have gone through in part, or in full.
				restoreSystemPAC(sp, sysBackup{Active: true, Ours: b.Ours, Services: []serviceBackup{sb}})
				return err
			}
		}
		b.Services = append(b.Services, sb)
	}
	return nil
}

// restoreSystemPAC puts the old address back on each service that still
// uses ours. It reports whether it changed anything; after an error the
// rest is still tried, and a later call finishes the job.
func restoreSystemPAC(sp systemProxy, b sysBackup) (bool, error) {
	r, err := restoreServices(sp, b)
	return r.changed, err
}

// restoreResult says what a restore did.
type restoreResult struct {
	changed bool
	missing int             // backed-up services the system no longer knows
	left    []serviceBackup // not restored yet (unreadable or a failed write)
}

func restoreServices(sp systemProxy, b sysBackup) (restoreResult, error) {
	var res restoreResult
	var readErr error
	if sp == nil || !b.Active {
		return res, nil
	}
	var services []proxyService
	if sr, ok := sp.(serviceReader); ok {
		names := make([]string, 0, len(b.Services))
		for _, sb := range b.Services {
			names = append(names, sb.Name)
		}
		found, missing, err := sr.ReadServices(names)
		if err != nil && len(found) == 0 {
			return res, err
		}
		services, res.missing = found, len(missing)
		// One service that cannot be read does not hold up the others: they
		// are restored, it stays in the backup.
		for _, sb := range b.Services {
			if !slices.ContainsFunc(found, func(s proxyService) bool { return s.Name == sb.Name }) && !slices.Contains(missing, sb.Name) {
				res.left = append(res.left, sb)
			}
		}
		readErr = err
	} else {
		st, err := sp.Read()
		if err != nil {
			return res, err
		}
		services = st.Services
	}
	var first error
	for _, sb := range b.Services {
		for _, s := range services {
			if s.Name != sb.Name {
				continue
			}
			if !s.ours(b.Ours) {
				c, ok := sp.(residueClearer)
				if !ok || s.AutoConfigOn || s.AutoConfigURL != b.Ours {
					continue
				}
				if err := c.ClearResidue(b.Ours, sb); err != nil {
					first = cmp.Or(first, err)
					res.left = append(res.left, sb)
				}
				continue
			}
			var err error
			if r, ok := sp.(backupRestorer); ok {
				err = r.Restore(sb)
			} else {
				err = sp.SetAutoConfig(s.Name, sb.PrevURL, false)
			}
			if err != nil {
				if first == nil {
					first = err
				}
				res.left = append(res.left, sb)
				continue
			}
			res.changed = true
		}
	}
	return res, cmp.Or(first, readErr)
}

// sweepLeftovers turns off url on services that use it but are not in b: a
// crash between setting a service and saving the backup leaves such a
// service behind. What it had before is unknown, so it gets none.
func sweepLeftovers(sp systemProxy, url string, b sysBackup) (int, error) {
	if sp == nil || url == "" {
		return 0, nil
	}
	st, err := sp.Read()
	if err != nil {
		return 0, err
	}
	n := 0
	var first error
	for _, s := range st.Services {
		if !s.ours(url) || b.Active && b.Ours == url && b.has(s.Name) {
			continue
		}
		if err := sp.SetAutoConfig(s.Name, "", false); err != nil {
			if first == nil {
				first = err
			}
			continue
		}
		n++
	}
	return n, first
}

// reapplySystemPAC points every readable service at b.Ours again: ours are
// counted as already set, free ones are set (and added to b if new), and
// services with their own settings are left alone and dropped from b.
// refusal is the first such reason.
func reapplySystemPAC(sp systemProxy, b *sysBackup) (set, already int, refusal, err error) {
	st, err := sp.Read()
	if err != nil {
		return 0, 0, nil, err
	}
	if st.Policy != "" {
		return 0, 0, &policyError{st.Policy}, nil
	}
	if len(st.Services) == 0 && st.Unread > 0 {
		return 0, 0, nil, errSysUnreadable
	}
	if isKDE(sp) {
		for _, s := range st.Services {
			if r := refusalOf(sp, s, b.Ours); r != nil {
				// The other copy goes back too.
				if _, err := restoreSystemPAC(sp, *b); err != nil {
					return 0, 0, nil, err
				}
				b.Services = nil
				return 0, 0, r, nil
			}
		}
	}
	refused := map[string]bool{}
	for _, s := range st.Services {
		switch r := s.refusal(b.Ours); {
		case s.ours(b.Ours):
			already++
		case r != nil:
			refused[s.Name] = true
			if refusal == nil {
				refusal = r
			}
		default:
			if err := sp.SetAutoConfig(s.Name, b.Ours, true); err != nil {
				return set, already, refusal, err
			}
			if !b.has(s.Name) {
				b.Services = append(b.Services, backupOf(s, b.Ours))
			}
			set++
		}
	}
	b.Services = slices.DeleteFunc(b.Services, func(sb serviceBackup) bool { return refused[sb.Name] })
	return set, already, refusal, nil
}

// reclaimSystemPAC sets b.Ours on the services of b again, over whatever
// address another program put there, and on free services that have appeared
// since. Only the user asks for this.
func reclaimSystemPAC(sp systemProxy, b *sysBackup) error {
	st, err := sp.Read()
	if err != nil {
		return err
	}
	if st.Policy != "" {
		return &policyError{st.Policy}
	}
	if len(st.Services) == 0 && st.Unread > 0 {
		return errSysUnreadable
	}
	var fresh []proxyService
	for _, s := range st.Services {
		switch {
		case !b.has(s.Name):
			if s.refusal(b.Ours) == nil {
				fresh = append(fresh, s)
			}
		case !s.ours(b.Ours):
			if err := sp.SetAutoConfig(s.Name, b.Ours, true); err != nil {
				return err
			}
		}
	}
	if err := addServices(sp, proxyState{Services: fresh}, b); err != nil {
		return err
	}
	// A service of the backup that could not be read got nothing written.
	unread := func(sb serviceBackup) bool {
		return !slices.ContainsFunc(st.Services, func(s proxyService) bool { return s.Name == sb.Name })
	}
	if st.Unread > 0 && slices.ContainsFunc(b.Services, unread) {
		return errSysUnreadable
	}
	return nil
}

// anyOurs: some service uses url now.
func (st proxyState) anyOurs(url string) bool {
	for _, s := range st.Services {
		if s.ours(url) {
			return true
		}
	}
	return false
}

// policyError is errSysPolicy with the name of the value that blocks.
type policyError struct{ Name string }

func (e *policyError) Error() string { return errSysPolicy.Error() + " (" + e.Name + ")" }
func (e *policyError) Unwrap() error { return errSysPolicy }

// Policy keys, below HKCU and HKLM.
const (
	policyInternetSettings = `Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings`
	policyControlPanel     = `Software\Policies\Microsoft\Internet Explorer\Control Panel`
)

// policyBlocks decides whether one policy value takes the proxy settings away
// from the user. root is "HKCU" or "HKLM"; dword is meaningful when isDWORD.
// Everything not listed here (CallLegacyWCMPolicies, SecureProtocols, ...)
// has nothing to do with proxies.
func policyBlocks(root, path, name string, dword uint32, isDWORD bool) bool {
	switch {
	case strings.EqualFold(path, policyInternetSettings):
		switch strings.ToLower(name) {
		case "autoconfigurl", "proxyenable", "proxyserver", "proxyoverride", "autodetect":
			return true
		case "proxysettingsperuser":
			// 0 makes the proxy machine-wide; 1 is the normal per-user setting.
			return root == "HKLM" && isDWORD && dword == 0
		}
	case strings.EqualFold(path, policyControlPanel):
		switch strings.ToLower(name) {
		case "proxy", "autoconfig":
			return isDWORD && dword != 0 // locks the proxy settings page
		}
	}
	return false
}
