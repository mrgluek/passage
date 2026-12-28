package main

import (
	"errors"

	"github.com/mrgluek/passage/core/tunnel"
)

// ownSiteView is one of the user's own sites in the window, never in a report.
type ownSiteView struct {
	Host string `json:"host"`
	Name string `json:"name"`
	Note string `json:"note"` // how it last went; empty while the proxy is stopped
}

// sitesConfigLocked is the link's site lists with the user's own.
func (a *App) sitesConfigLocked() tunnel.Config {
	cfg := a.linkCfg
	cfg.OwnSites = a.settings.OwnSites
	return cfg
}

// ownSiteViewsLocked is the list as the window shows it. status is the running
// router's: the sites that have a result.
func (a *App) ownSiteViewsLocked(running bool, status []tunnel.OwnSiteStatus) []ownSiteView {
	last := make(map[int]string, len(status))
	for _, s := range status {
		last[s.Num] = s.Last
	}
	rows := a.sitesConfigLocked().OwnSiteRows()
	out := make([]ownSiteView, len(rows))
	for i, r := range rows {
		out[i] = ownSiteView{Host: r.Host, Name: r.Name}
		switch {
		case r.Listed:
			out[i].Note = a.t.F("own_site_listed")
		case r.Apps:
			out[i].Note = a.t.F("own_site_apps")
		case last[r.Num] != "":
			out[i].Note = a.t.F("own_site_" + last[r.Num])
		case running:
			out[i].Note = a.t.F("own_site_new")
		}
	}
	return out
}

// ownSiteMessage words a refused entry.
func ownSiteMessage(t tr, err error) string {
	var e *tunnel.OwnSiteError
	if !errors.As(err, &e) {
		return err.Error()
	}
	switch e.Code {
	case tunnel.OwnSiteCovered:
		return t.F("own_site_err_covered", tunnel.OwnSiteName(e.Host))
	case tunnel.OwnSiteLimit:
		return t.F("own_site_err_limit", tunnel.MaxOwnSites)
	}
	return t.F("own_site_err_" + e.Code)
}

// addOwnSite lists what the user typed and returns the name added.
func (a *App) addOwnSite(text string) (string, error) {
	a.mu.Lock()
	defer a.changedAfter()
	defer a.mu.Unlock()
	list, host, err := tunnel.AddOwnSite(a.settings.OwnSites, text)
	if err != nil {
		return "", errors.New(ownSiteMessage(a.t, err))
	}
	a.setOwnSitesLocked(list)
	return tunnel.OwnSiteName(host), nil
}

func (a *App) removeOwnSite(host string) {
	a.mu.Lock()
	defer a.changedAfter()
	defer a.mu.Unlock()
	a.setOwnSitesLocked(tunnel.RemoveOwnSite(a.settings.OwnSites, host))
}

func (a *App) setOwnSitesLocked(list []string) {
	a.settings.OwnSites = list
	a.saveSettings()
	a.restartIfRunningLocked("settings changed")
}
