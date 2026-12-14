package tunnel

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// A network change in the middle of a direct trial starts the trial over.
func TestIrohNetworkChangeRestartsTrial(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newFallbackHelper(t, true, "restart")
		defer h.Close()
		h.dial(t).Close()
		idleAdvance(irohDirectTrial - 5*time.Second)
		h.pool.resetDirect()
		synctest.Wait()
		idleAdvance(10 * time.Second) // past the old trial's end
		if h.relayOnly() {
			t.Fatal("the old network's time was charged")
		}
		idleAdvance(irohDirectTrial)
		if !h.relayOnly() {
			t.Fatal("no fallback after a full trial on the new network")
		}
	})
}

func TestIrohPathPercentagesSumTo100(t *testing.T) {
	for _, tc := range []struct{ direct, mixed, relay time.Duration }{
		{505, 495, 0}, {495, 505, 0}, {1, 1, 1}, {1, 0, 2}, {333, 333, 334}, {5, 5, 0}, {0, 0, 7}, {1, 1, 1000},
	} {
		now := time.Unix(1000, 0)
		p := &irohPaths{now: func() time.Time { return now }}
		p.set("direct")
		now = now.Add(tc.direct * time.Millisecond)
		p.set("mixed")
		now = now.Add(tc.mixed * time.Millisecond)
		p.set("relay")
		now = now.Add(tc.relay * time.Millisecond)
		s := p.snapshot("fi")
		if s.DirectPct < 0 || s.MixedPct < 0 || s.RelayPct < 0 || s.DirectPct+s.MixedPct+s.RelayPct != 100 {
			t.Errorf("%v: %+v", tc, s)
		}
	}
}

func TestResetStrategiesClearsFreezeCap(t *testing.T) {
	resetKnownStrategies()
	defer resetKnownStrategies()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	cfg := Config{Operator: "here", StateFile: filepath.Join(t.TempDir(), "state.json")}
	tun := memoryTunnel(cfg, &now)
	tun.sites = nil
	mine := tun.ratingNetwork()
	e := &siteEntry{name: "example.org"}
	for range ratingFreezeCap {
		if !freezeDue(mine, e, now) {
			t.Fatal("cap reached early")
		}
	}
	other := "feedfacefeedfacefeedface"
	freezeDue(other, e, now)
	if freezeDue(mine, e, now) {
		t.Fatal("control: the cap does not hold")
	}
	tun.ResetStrategies()
	if !freezeDue(mine, e, now) {
		t.Fatal("the cap survived the reset")
	}
	knownStrategies.Lock()
	n := knownStrategies.freezeN[other+"|example.org"]
	knownStrategies.Unlock()
	if n != 1 {
		t.Fatalf("another network's count changed: %d", n)
	}
}

func TestPassSepWithBlankOrCredentialedMy(t *testing.T) {
	base := Config{User: "u", Pass: "p", PassSep: "_"}
	for _, my := range []string{"", "   ", " a:b@127.0.0.1:9050 ", "a:b@127.0.0.1:9050"} {
		c := base
		c.My = my
		if _, err := c.Normalize(); err == nil {
			t.Errorf("my %q accepted", my)
		}
	}
	c := base
	c.My = " 127.0.0.1:9050 "
	if _, err := c.Normalize(); err != nil {
		t.Fatal(err)
	}
}

// Listed sites with an isolation id stay on the my route in mode my.
func TestMyModeListedSiteStaysOnMy(t *testing.T) {
	var direct, myDials atomic.Int32
	dialer := func(context.Context, string, string) (net.Conn, error) {
		direct.Add(1)
		return nil, errors.New("direct")
	}
	tt := newBrowserTunnel(t, testSites, dialer, echoDialer("t:", &myDials))
	tt.mu.Lock()
	tt.only = "my"
	tt.mode = ModeAlways
	tt.mu.Unlock()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go tt.connectIso(b, "example.org:443", "app1")
	a.SetDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 16)
	a.Read(buf)
	if direct.Load() != 0 || myDials.Load() == 0 {
		t.Fatalf("direct dials %d, route dials %d", direct.Load(), myDials.Load())
	}
}

func (h *fallbackHelper) relayOnly() bool {
	h.irohClient.mu.Lock()
	defer h.irohClient.mu.Unlock()
	return !h.relayOnlyUntil.IsZero()
}
