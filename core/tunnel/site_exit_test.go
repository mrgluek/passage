package tunnel

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

func TestSiteExitsNameTheRouteAndTheTime(t *testing.T) {
	tt := newBrowserTunnel(t, testSites, echoDialer("d:", new(atomic.Int32)), echoDialer("t:", new(atomic.Int32)))
	tt.mode = ModeAlways // the tunnel site goes through the tunnel
	for _, host := range []string{"example.net", "example.org"} {
		c, rep := browserSocks(t, tt, host, nil)
		if rep != 0 {
			t.Fatal(rep)
		}
		roundTrip(t, c)
	}
	s := tt.Status(0)
	if len(s.SiteExits) != 1 {
		t.Fatalf("only the tunnel connection counts: %+v", s.SiteExits)
	}
	run := s.SiteExits[0]
	if run.Site != tt.sites.match("example.net").num || run.Via != "tunnel" || run.Route != "tunnel" || run.Connections != 1 {
		t.Fatalf("run %+v", run)
	}
	if run.From.IsZero() || !run.From.Equal(run.From.Truncate(10*time.Minute)) || !run.To.Equal(run.From) {
		t.Fatalf("whole ten-minute slots: %+v", run)
	}
	out, err := json.Marshal(s.SiteExits)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(out, []byte("example")) {
		t.Fatalf("names a site: %s", out)
	}
}

func TestSiteExitRuns(t *testing.T) {
	tt := newBrowserTunnel(t, testSites, echoDialer("d:", new(atomic.Int32)), echoDialer("t:", new(atomic.Int32)))
	e := tt.sites.match("example.net")
	start := time.Date(2026, 1, 2, 7, 0, 0, 0, time.UTC)
	at := func(m int) time.Time { return start.Add(time.Duration(m)*time.Minute + 40*time.Second) }
	slot := func(m int) time.Time { return start.Add(time.Duration(m) * time.Minute) }

	tt.noteSiteExit(e, "tunnel:b", at(1))
	tt.noteSiteExit(e, "tunnel:a", at(2))  // two exits in use at once
	tt.noteSiteExit(e, "tunnel:a", at(19)) // the next slot
	tt.noteSiteExit(e, "tunnel:a", at(40)) // after an empty slot: a new run
	runs := tt.siteExits()
	want := []SiteExitRun{
		// b came first, but ends first: the order shows no more than the slots.
		{Site: e.num, Via: "tunnel", Route: "tunnel:b", From: slot(0), To: slot(0), Connections: 1},
		{Site: e.num, Via: "tunnel", Route: "tunnel:a", From: slot(0), To: slot(10), Connections: 2},
		{Site: e.num, Via: "tunnel", Route: "tunnel:a", From: slot(40), To: slot(40), Connections: 1},
	}
	if !slices.Equal(runs, want) {
		t.Fatalf("runs %+v", runs)
	}

	// Runs that show the same slots are listed by route, not by arrival.
	tt.noteSiteExit(e, "tunnel:z", at(50))
	tt.noteSiteExit(e, "tunnel:c", at(51))
	runs = tt.siteExits()
	if runs[len(runs)-2].Route != "tunnel:c" || runs[len(runs)-1].Route != "tunnel:z" {
		t.Fatalf("runs %+v", runs)
	}
	out, err := json.Marshal(runs)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range regexp.MustCompile(`T\d\d:(\d\d:\d\d[^"]*)"`).FindAllSubmatch(out, -1) {
		if !regexp.MustCompile(`^[0-5]0:00Z$`).Match(m[1]) {
			t.Fatalf("a finer time: %s in %s", m[1], out)
		}
	}

	// Full: the run that ended longest ago goes first.
	for i := range 2 * siteExitRuns {
		tt.noteSiteExit(e, "tunnel:r"+itoa(i), at(100+i))
	}
	runs = tt.siteExits()
	if len(runs) != siteExitRuns || runs[0].To.Before(slot(100+siteExitRuns/2)) {
		t.Fatalf("%d runs, first %+v", len(runs), runs[0])
	}

	own := &siteEntry{num: 1, own: true}
	tt.noteSiteExit(own, "tunnel:own", at(500))
	for _, r := range tt.siteExits() {
		if r.Route == "tunnel:own" {
			t.Fatal("an own site is listed")
		}
	}
}
