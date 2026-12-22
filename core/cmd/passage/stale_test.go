package main

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/mrgluek/passage/core/tunnel"
	"github.com/mrgluek/passage/core/update"
)

const day = 24 * time.Hour

type fakeClock struct{ at time.Time }

func (c *fakeClock) now() time.Time { return c.at }

func overdueSub(id, name string, ok, tried time.Time, code string) tunnel.Subscription {
	return tunnel.Subscription{ID: id, Name: name, Revision: 1, LastOK: ok.Unix(), LastTry: tried.Unix(), LastError: code}
}

func TestDesktopRoutesNotice(t *testing.T) {
	for _, lang := range []string{"en", "ru"} {
		a := newSubscriptionTestApp(t, lang)
		start := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
		clock := &fakeClock{start}
		a.clock = clock.now
		ok := start.Add(-9 * day)
		a.linkCfg.Subscriptions = []tunnel.Subscription{overdueSub("first", "Alpha", ok, ok, "network")}
		a.staleRestartLocked(clock.at)
		if a.view().StaleRoutes != nil {
			t.Fatal("notice before a try")
		}
		clock.at = start.Add(time.Minute)
		a.linkCfg.Subscriptions[0] = overdueSub("first", "Alpha", ok, clock.at, "network")
		got := a.view().StaleRoutes
		if got == nil || got.ID != "first" || got.Text != a.t.Quantity("stale_routes", 9, 9) || strings.Contains(got.Text, "Alpha") {
			t.Fatalf("%+v", got)
		}
		a.linkCfg.Subscriptions = append(a.linkCfg.Subscriptions, overdueSub("second", "Beta", clock.at, clock.at, ""))
		got = a.view().StaleRoutes
		if got == nil || got.Text != a.t.F("stale_routes_named", a.t.Quantity("stale_sub", 9, "Alpha", 9)) {
			t.Fatalf("several subscriptions: %+v", got)
		}
		// Sleep and a returned network both ask for a new try.
		a.wokeLocked(clock.at)
		clock.at = clock.at.Add(8 * time.Hour)
		a.wokeLocked(clock.at)
		if a.view().StaleRoutes != nil {
			t.Fatal("kept after sleep")
		}
		clock.at = clock.at.Add(time.Minute)
		a.linkCfg.Subscriptions[0] = overdueSub("first", "Alpha", ok, clock.at, "network")
		if a.view().StaleRoutes == nil {
			t.Fatal("no notice after the next try")
		}
		clock.at = clock.at.Add(time.Minute)
		a.linkCfg.Subscriptions[0] = overdueSub("first", "Alpha", clock.at, clock.at, "unchanged")
		if a.view().StaleRoutes != nil {
			t.Fatal("kept after a success")
		}
	}
}

func TestNetworkReturned(t *testing.T) {
	online := networkState{dns: []string{"192.0.2.1"}, paths: "a"}
	n := newNetworkChange(online)
	now := time.Now()
	n.observeAction(online, true, now)
	if n.returned {
		t.Fatal("returned without a loss")
	}
	n.observeAction(networkState{}, true, now)
	n.observeAction(networkState{dns: []string{"192.0.2.1"}}, true, now)
	if n.returned {
		t.Fatal("returned while offline")
	}
	n.observeAction(online, true, now)
	if !n.returned {
		t.Fatal("not noticed")
	}
}

func TestDesktopUpdateReminder(t *testing.T) {
	a, p := testUpdateApp(t)
	a.settings.Running = false
	start := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	clock := &fakeClock{start}
	a.clock = clock.now
	a.settings.Watch.WatchSince = start.Unix()
	offer := &update.Offer{Version: "1.0.1", File: update.File{Name: "a.zip", Size: 3, SHA256: strings.Repeat("0", 64)}}
	check := func(f fakeUpdateTransport, state string) {
		t.Helper()
		a.updateTransport = f
		if err := a.checkUpdate(); err != nil {
			t.Fatal(err)
		}
		waitUpdate(t, a, state)
	}
	check(fakeUpdateTransport{offer: offer}, "available")
	clock.at = start.Add(15 * day)
	if v := a.view(); v.StaleUpdate != nil || !v.Update.HomeVisible {
		t.Fatalf("a second notice next to the card: %+v", v.StaleUpdate)
	}
	if err := a.dismissUpdate("1.0.1"); err != nil {
		t.Fatal(err)
	}
	v := a.view().StaleUpdate
	if v == nil || !v.Update || v.Check || v.Text != a.t.Quantity("stale_behind", 15, 15, "1.0.1") {
		t.Fatalf("%+v", v)
	}
	a.remindLater()
	clock.at = start.Add(29*day - time.Second)
	if a.view().StaleUpdate != nil {
		t.Fatal("reminded too early")
	}
	if report := a.staleReportLocked(clock.at); report["update_notice"] != "hidden" || report["update_version_age_days"] != 28 {
		t.Fatal(report)
	}
	clock.at = start.Add(29 * day)
	if a.view().StaleUpdate == nil {
		t.Fatal("not reminded after 14 days")
	}
	// A restart knows the version and its age from passage.ini.
	b := newApp(a.dir, "1.0.0", "", "en", p)
	b.clock = clock.now
	if v := b.view().StaleUpdate; v == nil || v.Text != b.t.Quantity("stale_behind", 29, 29, "1.0.1") {
		t.Fatalf("after a restart: %+v", v)
	}
	if report := b.staleReportLocked(clock.at); report["update_notice"] != "shown" || report["update_check_age_days"] != 29 {
		t.Fatal(report)
	}
	// "Update" looks the release up again, downloads it and shows the card.
	b.updateTransport = fakeUpdateTransport{offer: offer}
	if _, err := b.call("staleUpdate", nil); err != nil {
		t.Fatal(err)
	}
	waitUpdate(t, b, "ready")
	if v := b.view(); v.StaleUpdate != nil || !v.Update.HomeVisible {
		t.Fatalf("after Update: %+v", v)
	}
	// Updating clears the count.
	c := newApp(a.dir, "1.0.1", "", "en", p)
	c.clock = clock.now
	if c.settings.Watch.Newer != "" || c.view().StaleUpdate != nil {
		t.Fatalf("after the update: %+v", c.settings.Watch)
	}
}

func TestDesktopUpdateNotChecked(t *testing.T) {
	a, _ := testUpdateApp(t)
	a.settings.Running = false
	start := time.Now()
	clock := &fakeClock{start}
	a.clock = clock.now
	a.settings.Watch.WatchSince = start.Unix()
	clock.at = start.Add(20 * day)
	if a.view().StaleUpdate != nil {
		t.Fatal("notice before a try")
	}
	a.updateTransport = fakeUpdateTransport{failure: errors.New("unreachable")}
	if err := a.checkUpdate(); err != nil {
		t.Fatal(err)
	}
	waitUpdate(t, a, "error")
	v := a.view().StaleUpdate
	if v == nil || !v.Check || v.Update || v.Text != a.t.Quantity("stale_nocheck", 20, 20) || v.Status != a.t.F("update_check_failed") {
		t.Fatalf("%+v", v)
	}
	// With daily checks off it is the user's choice.
	a.settings.AutoUpdate = false
	if a.view().StaleUpdate != nil {
		t.Fatal("notice with checks off")
	}
	a.settings.AutoUpdate = true
	a.staleRestartLocked(clock.at)
	if a.view().StaleUpdate != nil {
		t.Fatal("notice after the network returned, before a try")
	}
}

func TestStaleUI(t *testing.T) {
	for _, want := range []string{
		`id="staleRoutes"`, `class="primary wide" id="staleRefresh"`, `id="staleUpdate"`, `id="staleAction"`, `id="staleLater"`,
		`renderStale(v)`, `call("refreshSubscriptions", last.stale_routes.id)`, `"staleUpdate" : "updateCheck"`, `call("remindLater")`,
	} {
		if !strings.Contains(indexHTML, want) {
			t.Errorf("UI missing %q", want)
		}
	}
}
