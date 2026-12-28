package tunnel

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// An own site may be any protocol on any port: off the web ports its first
// reply may come later than the bound of the last way.
func TestOwnSiteOffTheWebPortsWaitsForALateReply(t *testing.T) {
	old := siteLastWayWait
	siteLastWayWait = 50 * time.Millisecond
	t.Cleanup(func() { siteLastWayWait = old })
	oldSwitch := siteSwitchWait
	siteSwitchWait = 20 * time.Millisecond
	t.Cleanup(func() { siteSwitchWait = oldSwitch })

	delay := 8 * siteLastWayWait // read here: a dialer's goroutine may outlive the test
	late := func(ctx context.Context, network, addr string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			buf := make([]byte, 64)
			b.Read(buf)
			time.Sleep(delay)
			b.Write([]byte("late"))
		}()
		return a, nil
	}
	var tu atomic.Int32
	tt := newMainPortTunnel(t, ModeAuto, testSites, late, echoDialer("t:", &tu))
	tt.cfg.OwnSites = []string{"example.edu"}
	tt.startBrowser()
	if got, rep := mainPort(t, tt, "example.edu:9000"); rep != 0 || got != "late" {
		t.Errorf("off the web ports: reply %d %q", rep, got)
	}
	// On the web ports the bound stays.
	for _, target := range []string{"example.edu:443", "example.edu:80"} {
		if got, rep := mainPort(t, tt, target); rep != 0 || got != "" {
			t.Errorf("%s: reply %d %q", target, rep, got)
		}
	}
}
