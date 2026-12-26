package main

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mrgluek/passage/core/tunnel"
)

func TestOwnSitesKeptInSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "passage.ini")
	s := defaultSettings()
	s.OwnSites = []string{"example.org", "xn--e1afmkfd.xn--p1ai"}
	if err := s.save(path); err != nil {
		t.Fatal(err)
	}
	got, _, err := loadSettings(path)
	if err != nil || !slices.Equal(got.OwnSites, s.OwnSites) {
		t.Fatal(got.OwnSites, err)
	}
}

func TestOwnSitesInTheWindow(t *testing.T) {
	a := newApp(t.TempDir(), "test", "", "en", &fakePlatform{})
	call := func(method, arg string) error {
		b, _ := json.Marshal(arg)
		_, err := a.call(method, b)
		return err
	}
	a.settings.Running = false
	if err := call("addOwnSite", "https://www.example.org/a"); err != nil {
		t.Fatal(err)
	}
	if err := call("addOwnSite", "пример.рф"); err != nil {
		t.Fatal(err)
	}
	for in, want := range map[string]string{
		"a.example.org": "example.org includes its subdomains",
		"192.0.2.1":     "IP addresses",
		"com":           "whole zone",
	} {
		if err := call("addOwnSite", in); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatal(in, err)
		}
	}
	v := a.view()
	if len(v.OwnSites) != 2 || v.OwnSites[0].Name != "example.org" || v.OwnSites[1].Name != "пример.рф" || v.OwnSitesCount != "2 of 50" {
		t.Fatal(v.OwnSites, v.OwnSitesCount)
	}
	if v.Browser.Sites != 2 || !v.Browser.OwnOnly {
		t.Fatal(v.Browser.Sites)
	}
	last := v.Browser.SiteList[len(v.Browser.SiteList)-1]
	if last.Via != tunnel.SiteViaOwn || len(last.Sites) != 2 {
		t.Fatal(v.Browser.SiteList)
	}
	// The report has no names.
	if strings.Contains(v.Full, "example.org") || strings.Contains(v.Full, "xn--") {
		t.Fatal(v.Full)
	}
	if cfg, _ := a.routerConfigLocked(); !slices.Equal(cfg.OwnSites, a.settings.OwnSites) {
		t.Fatal(cfg.OwnSites)
	}
	if err := call("removeOwnSite", "example.org"); err != nil {
		t.Fatal(err)
	}
	if got := a.view().OwnSites; len(got) != 1 {
		t.Fatal(got)
	}
}

func TestOwnSiteRowsInTheTestTable(t *testing.T) {
	d := tunnel.Diagnosis{Ways: []string{"direct"}, Rows: []tunnel.DiagRow{{Site: 1, Via: "smart", Own: true, Host: "example.org", Results: []tunnel.DiagResult{{OK: true}}}}}
	report := diagnosis(tr(table("en")), d)
	if !strings.Contains(report, "own site #1 (smart)") || strings.Contains(report, "example.org") {
		t.Fatal(report)
	}
}
