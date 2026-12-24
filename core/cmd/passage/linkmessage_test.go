package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mrgluek/passage/core/tunnel"
)

// A refused link is said in the window's language, on every platform.
func TestLinkErrorsAreLocal(t *testing.T) {
	a := newApp(t.TempDir(), "test", "", "ru", &fakePlatform{})
	a.settings.Running = false
	want := texts["ru"]["bad_link_not_a_link"]
	for _, c := range []struct {
		method string
		arg    any
	}{
		{"importPreview", "hello"},
		{"importPreview", "passage://invalid"},
		{"saveLink", "hello"},
		{"importLink", map[string]any{"link": "hello", "subscribe": false}},
	} {
		arg, _ := json.Marshal(c.arg)
		_, err := a.call(c.method, arg)
		if err == nil || err.Error() != want {
			t.Errorf("%s %v: %v", c.method, c.arg, err)
		}
	}

	// A bad link.txt: the line and the reason, in both places that show it.
	if err := os.WriteFile(filepath.Join(a.dir, linkName), []byte("# c\nhello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	a.loadLink()
	a.mu.Unlock()
	local := "строка 2: " + want
	if v := a.linkView(false); v.Error != a.t.F("link_invalid", local) {
		t.Error("settings:", v.Error)
	}
	if v := a.view(); !strings.Contains(v.Full, a.t.F("link_error", local)) {
		t.Error("status:", v.Full)
	}
	// The report keeps the English detail.
	if a.linkErr != "line 2: not a passage://tunnel link" {
		t.Error(a.linkErr)
	}
	if err := a.setLanguage("en"); err != nil {
		t.Fatal(err)
	}
	if v := a.linkView(false); v.Error != "Invalid link: line 2: this is not a Passage link" {
		t.Error(v.Error)
	}
}

// Every reason the core gives has words in both languages.
func TestEveryLinkReasonHasText(t *testing.T) {
	for _, code := range []string{tunnel.LinkNotALink, tunnel.LinkDamaged, tunnel.LinkNewer, tunnel.LinkUntrusted, tunnel.LinkNeedsInvite, tunnel.LinkRouteLimit, tunnel.LinkClosed} {
		for _, lang := range []string{"en", "ru"} {
			if texts[lang]["bad_link_"+code] == "" {
				t.Error(lang, code)
			}
		}
	}
}
