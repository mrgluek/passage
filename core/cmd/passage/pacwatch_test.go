package main

import (
	"errors"
	"strings"
	"testing"
	"time"
)

const otherPAC = "http://example.org/other.pac"

func pacApp(t *testing.T, f *fakeProxy) (*App, string, string) {
	t.Helper()
	a, dir := browserApp(t, f, true)
	if err := a.setSystemPAC(true); err != nil {
		t.Fatal(err)
	}
	return a, dir, f.url()
}

func TestPACNoticeFollowsTheSystem(t *testing.T) {
	for name, now := range map[string]string{"replaced": otherPAC, "erased": ""} {
		f := winFake(proxyService{})
		a, _, ours := pacApp(t, f)
		a.checkSystemPAC()
		if a.view().PACNotice != nil {
			t.Fatalf("%s: notice while the address is ours", name)
		}
		f.setURL(now)
		reads, checks, writes := f.reads, f.checks, len(f.writes)
		a.checkSystemPAC()
		if a.view().PACNotice == nil {
			t.Fatalf("%s: no notice", name)
		}
		// One pass is one cheap check: no full read and no write.
		if f.reads != reads || f.checks != checks+1 || len(f.writes) != writes || f.url() != now {
			t.Fatalf("%s: reads %d, checks %d, writes %v", name, f.reads-reads, f.checks-checks, f.writes[writes:])
		}
		f.setURL(ours)
		a.checkSystemPAC()
		if a.view().PACNotice != nil {
			t.Fatalf("%s: notice stays after the address is back", name)
		}
	}
}

func TestPACReadErrorChangesNothing(t *testing.T) {
	f := winFake(proxyService{})
	a, _, ours := pacApp(t, f)
	f.readErr = errors.New("busy")
	a.checkSystemPAC()
	if a.view().PACNotice != nil {
		t.Fatal("a failed read raised the notice")
	}
	f.readErr = nil
	f.setURL(otherPAC)
	a.checkSystemPAC()
	f.setURL(ours)
	f.readErr = errors.New("busy")
	a.checkSystemPAC()
	if a.view().PACNotice == nil {
		t.Fatal("a failed read removed the notice")
	}
}

func TestPACNoNoticeWhenOffOrNotSetYet(t *testing.T) {
	f := winFake(proxyService{})
	a, _, _ := pacApp(t, f)
	f.setURL(otherPAC)
	a.checkSystemPAC()
	if err := a.setSystemPAC(false); err != nil {
		t.Fatal(err)
	}
	checks := f.checks
	a.checkSystemPAC()
	if a.view().PACNotice != nil || f.checks != checks {
		t.Fatal("notice or check with the switch off")
	}

	// The switch is wanted but nothing has been set yet, as before the start applies it.
	a.mu.Lock()
	a.settings.SystemPAC = true
	a.mu.Unlock()
	a.checkSystemPAC()
	if a.view().PACNotice != nil || f.checks != checks {
		t.Fatal("notice or check before the address was set")
	}
}

func TestPACRestoreButton(t *testing.T) {
	f := winFake(proxyService{})
	a, dir, ours := pacApp(t, f)
	f.setURL(otherPAC)
	a.checkSystemPAC()

	f.setErr = errors.New("write failed")
	if _, err := a.call("restorePAC", nil); err != nil {
		t.Fatal(err)
	}
	if n := a.view().PACNotice; n == nil || !strings.Contains(n.Error, "write failed") {
		t.Fatalf("failure not shown: %+v", n)
	}
	f.setErr = nil
	if _, err := a.call("restorePAC", nil); err != nil {
		t.Fatal(err)
	}
	if f.url() != ours || a.view().PACNotice != nil {
		t.Fatalf("not restored: %q", f.url())
	}
	if s := reload(t, dir); s.SysPending || len(s.SysBackup.Services) != 1 || s.SysBackup.Services[0].PrevURL != "" {
		t.Fatalf("settings: %+v", s)
	}
	// Turning off still goes back to what was there before the first switch.
	if err := a.setSystemPAC(false); err != nil || f.url() != "" {
		t.Fatalf("off: %v %q", err, f.url())
	}
}

// slowPAC is a read that hangs until released, then finds another address.
type slowPAC struct {
	*fakeProxy
	entered, release chan struct{}
}

func (s slowPAC) HasPAC(string, []string) (bool, error) {
	s.entered <- struct{}{}
	<-s.release
	return false, nil
}

// slowCheck starts a pass and returns once it is reading.
func slowCheck(a *App, f *fakeProxy) (release func()) {
	s := slowPAC{f, make(chan struct{}, 1), make(chan struct{})}
	a.mu.Lock()
	a.sysProxy = s
	a.mu.Unlock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.checkSystemPAC()
	}()
	<-s.entered
	return func() {
		close(s.release)
		<-done
	}
}

func TestHungPACCheckDoesNotHoldUpQuit(t *testing.T) {
	f := winFake(proxyService{})
	a, dir, _ := pacApp(t, f)
	release := slowCheck(a, f)
	defer release()

	second := make(chan struct{})
	go func() {
		defer close(second)
		a.checkSystemPAC()
	}()
	select {
	case <-second:
	case <-time.After(time.Second):
		t.Error("checks queue up behind a hung one")
	}
	a.restoreOnQuit(time.Second)
	if f.url() != "" || reload(t, dir).SysBackup.Active {
		t.Fatalf("not restored at quit: %q", f.url())
	}
}

func TestPACCheckOvertakenByAChangeIsDropped(t *testing.T) {
	f := winFake(proxyService{})
	a, _, _ := pacApp(t, f)
	release := slowCheck(a, f)
	if _, err := a.call("restorePAC", nil); err != nil {
		t.Fatal(err)
	}
	release()
	if a.view().PACNotice != nil {
		t.Fatal("an answer from before the restore raised the notice")
	}
}

func TestPACRestoreWithAnUnreadServiceIsNotSuccess(t *testing.T) {
	f := macFake(proxyService{Name: "Wi-Fi"}, proxyService{Name: "USB LAN"})
	a, _, _ := pacApp(t, f)
	f.st.Services[0].AutoConfigURL = otherPAC
	a.checkSystemPAC()
	a.mu.Lock()
	a.sysProxy = unreadable{f, []string{"Wi-Fi"}}
	a.mu.Unlock()
	if _, err := a.call("restorePAC", nil); err != nil {
		t.Fatal(err)
	}
	if n := a.view().PACNotice; n == nil || n.Error == "" {
		t.Fatalf("nothing was written for Wi-Fi, yet the notice is %+v", n)
	}
}

func TestPACReclaimLeavesOtherServicesWithTheirOwnSettings(t *testing.T) {
	f := macFake(proxyService{Name: "Wi-Fi"})
	b, err := enableSystemPAC(f, oursURL)
	if err != nil {
		t.Fatal(err)
	}
	f.st.Services[0].AutoConfigURL = otherPAC
	f.st.Services = append(f.st.Services,
		proxyService{Name: "Own", ProxyEnable: true}, proxyService{Name: "New"})
	if err := reclaimSystemPAC(f, &b); err != nil {
		t.Fatal(err)
	}
	s := f.st.Services
	if !s[0].ours(oursURL) || s[1].AutoConfigURL != "" || !s[2].ours(oursURL) || !b.has("New") || b.has("Own") {
		t.Fatalf("%+v %+v", s, b)
	}
}

func TestMacPACCheckWorkIsBounded(t *testing.T) {
	services := []string{"Wi-Fi", "USB LAN"}
	effective := "<dictionary> {\n  ProxyAutoConfigEnable : 1\n  ProxyAutoConfigURLString : " + oursURL + "\n}\n"
	set := "URL: " + oursURL + "\nEnabled: Yes\n"
	var scutil, calls int
	var answer string
	var fail error
	check := func() (bool, error) {
		scutil, calls = 0, 0
		return macHasPAC(oursURL, services,
			func() (string, error) { scutil++; return effective, nil },
			func(args ...string) (string, error) {
				calls++
				if args[0] != "-getautoproxyurl" {
					t.Fatalf("unexpected call %v", args)
				}
				return answer, fail
			})
	}
	if ok, err := check(); !ok || err != nil || scutil != 1 || calls != 0 {
		t.Fatalf("in effect: %v %v, %d scutil, %d networksetup", ok, err, scutil, calls)
	}
	// Another primary service, such as a VPN: ours are still set.
	effective, answer = "<dictionary> {\n  HTTPEnable : 0\n}\n", set
	if ok, err := check(); !ok || err != nil || scutil != 1 || calls != len(services) {
		t.Fatalf("other primary: %v %v, %d, %d", ok, err, scutil, calls)
	}
	answer = "URL: " + oursURL + "\nEnabled: No\n"
	if ok, err := check(); ok || err != nil || calls > len(services) {
		t.Fatalf("turned off: %v %v %d", ok, err, calls)
	}
	fail = errors.New("timed out")
	if _, err := check(); err == nil {
		t.Fatal("unreadable services are not unknown")
	}
}

func TestParseEffectivePACIgnoresScopedSettings(t *testing.T) {
	out := `<dictionary> {
  ProxyAutoConfigEnable : 0
  ProxyAutoConfigURLString : http://example.org/top.pac
  __SCOPED__ : <dictionary> {
    en0 : <dictionary> {
      ProxyAutoConfigEnable : 1
      ProxyAutoConfigURLString : http://example.org/scoped.pac
    }
  }
}
`
	if got := parseEffectivePAC(out); got != "" {
		t.Fatalf("off at the top level, got %q", got)
	}
	if got := parseEffectivePAC(strings.Replace(out, "Enable : 0", "Enable : 1", 1)); got != "http://example.org/top.pac" {
		t.Fatalf("got %q", got)
	}
}

// The notice sits at the top of the home screen and is filled from the view.
func TestPACNoticeInTheWindow(t *testing.T) {
	for _, part := range []string{
		"<main id=\"home\">\n  <section class=\"card hidden\" id=\"pacNotice\"",
		`<button class="primary wide" id="pacRestore" data-t="pac_lost_restore"></button>`,
		`renderPACNotice(v.pac_notice);`,
		`call("restorePAC")`,
	} {
		if !strings.Contains(indexHTML, part) {
			t.Errorf("window is missing %q", part)
		}
	}
}
