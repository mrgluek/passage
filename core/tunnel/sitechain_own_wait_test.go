package tunnel

import (
	"context"
	"io"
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

// Off the web ports the server may speak first: when it closes without a word,
// a client still waiting for the banner is closed too.
func TestOwnSiteClosedBeforeABannerClosesTheClient(t *testing.T) {
	hangUp := func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		b.Close()
		return a, nil
	}
	var tu atomic.Int32
	tt := newMainPortTunnel(t, ModeAuto, testSites, hangUp, echoDialer("t:", &tu))
	tt.cfg.OwnSites = []string{"example.edu"}
	tt.startBrowser()
	c, rep := socksConnect(t, tt.Addr(), "u", "p", "example.edu:143")
	defer c.Close()
	if rep != 0 {
		t.Fatal("reply", rep)
	}
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err != io.EOF {
		t.Fatal("the client was left open:", err)
	}
}
