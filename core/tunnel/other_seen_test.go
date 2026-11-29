package tunnel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestOtherAggregatesByPrefix(t *testing.T) {
	var k otherTracker
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	rec := func(addr string, o otherOutcome) { k.record(netip.MustParseAddrPort(addr), o, now) }
	rec("192.0.2.1:443", otherOK)
	rec("192.0.2.200:443", otherStalled)
	rec("192.0.2.77:443", otherStalled)
	rec("192.0.2.77:5222", otherFailed)
	rec("198.51.100.9:443", otherRefused)
	rec("[2001:db8:1:1::1]:443", otherOK)
	rec("[2001:db8:1:ffff::9]:443", otherFailed)
	rec("[::ffff:192.0.2.5]:443", otherOK)
	s := k.summary(20)
	got := map[string]otherCounts{}
	for _, n := range s.Networks {
		got[fmt.Sprintf("%s:%d", n.Net, n.Port)] = n.otherCounts
	}
	for key, want := range map[string][4]int{
		"192.0.2.0/24:443":    {2, 2, 0, 0},
		"192.0.2.0/24:5222":   {0, 0, 1, 0},
		"198.51.100.0/24:443": {0, 0, 0, 1},
		"2001:db8:1::/48:443": {1, 0, 1, 0},
	} {
		c, ok := got[key]
		if !ok || [4]int{c.OK, c.Stalled, c.Failed, c.Refused} != want {
			t.Errorf("%s = %+v, want %v", key, c, want)
		}
	}
	if len(s.Networks) != 4 || s.More != 0 {
		t.Errorf("networks = %d, more = %d", len(s.Networks), s.More)
	}
}

func TestOtherTopTwentyAndMore(t *testing.T) {
	var k otherTracker
	now := time.Now()
	for i := 0; i < 30; i++ {
		ap := netip.MustParseAddrPort(fmt.Sprintf("10.%d.0.1:443", i))
		for j := 0; j <= i; j++ { // network i has i+1 connections
			k.record(ap, otherOK, now)
		}
	}
	s := k.summary(otherReportTop)
	if len(s.Networks) != 20 || s.More != 10 {
		t.Fatalf("networks = %d, more = %d", len(s.Networks), s.More)
	}
	if s.Networks[0].Net != "10.29.0.0/24" || s.Networks[19].Net != "10.10.0.0/24" {
		t.Errorf("order: first %s last %s", s.Networks[0].Net, s.Networks[19].Net)
	}
}

func TestOtherMemoryIsBounded(t *testing.T) {
	var k otherTracker
	base := time.Now()
	for i := 0; i < 5000; i++ {
		ap := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 1}), uint16(1000+i%7))
		k.record(ap, otherOK, base.Add(time.Duration(i)*time.Second))
	}
	if len(k.addrs) > maxOtherAddrs || len(k.nets) > maxOtherNets {
		t.Fatalf("tracked %d addresses, %d networks", len(k.addrs), len(k.nets))
	}
	// the newest address stays, the oldest went
	if _, ok := k.addrs[netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, byte(4999 >> 8), byte(4999 & 255), 1}), uint16(1000+4999%7))]; !ok {
		t.Error("newest address was evicted")
	}
	if _, ok := k.addrs[netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 1}), 1000)]; ok {
		t.Error("oldest address was kept")
	}
}

func hasAddress(s string, addrs ...string) string {
	for _, a := range addrs {
		if strings.Contains(s, a) {
			return a
		}
	}
	return ""
}

func TestOtherReportAndLogHoldNoFullAddress(t *testing.T) {
	tt := firstProbeTunnel(t)
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	tt.now = func() time.Time { return now }
	for _, a := range []string{"192.0.2.45:443", "198.51.100.23:443", "[2001:db8:7:1::5]:443"} {
		tt.recordOther(a, otherStalled)
	}
	tt.logOther(now)
	full := []string{"192.0.2.45", "198.51.100.23", "2001:db8:7:1::5"}
	st := tt.Status(50)
	b, _ := json.Marshal(st)
	if a := hasAddress(string(b), full...); a != "" {
		t.Errorf("status holds %s: %s", a, b)
	}
	var log []string
	for _, e := range tt.log.last(50) {
		log = append(log, e.Msg)
	}
	text := strings.Join(log, "\n")
	if !strings.Contains(text, "192.0.2.0/24:443") {
		t.Errorf("log has no network line: %q", text)
	}
	if a := hasAddress(text, full...); a != "" {
		t.Errorf("log holds %s: %s", a, text)
	}
	// the screen has them
	var local []string
	for _, r := range tt.OtherAddresses() {
		local = append(local, r.Addr)
	}
	for _, a := range full {
		if !strings.Contains(strings.Join(local, " "), a) {
			t.Errorf("screen list lacks %s: %v", a, local)
		}
	}
}

func TestOtherLogOnlyOnChange(t *testing.T) {
	tt := firstProbeTunnel(t)
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	tt.recordOther("192.0.2.1:443", otherOK)
	lines := func() int { return len(tt.log.last(50)) }
	tt.logOther(now)
	tt.logOther(now.Add(time.Minute)) // too soon
	tt.logOther(now.Add(6 * time.Minute))
	tt.logOther(now.Add(12 * time.Minute)) // unchanged
	if lines() != 1 {
		t.Fatalf("%d log lines for an unchanged summary", lines())
	}
	tt.recordOther("192.0.2.1:443", otherFailed)
	tt.logOther(now.Add(13 * time.Minute)) // changed, too soon
	if lines() != 1 {
		t.Fatalf("%d lines inside the interval", lines())
	}
	tt.logOther(now.Add(18 * time.Minute))
	if lines() != 2 {
		t.Fatalf("%d lines after a change", lines())
	}
}

func TestOtherConnectionOutcomes(t *testing.T) {
	shortStalls(t)
	tt := firstProbeTunnel(t)
	tt.conns = map[*tracked]struct{}{}
	tt.clients = map[net.Conn]bool{}
	mode := "refused"
	tt.ways[RouteDirect] = way{timeout: time.Second, dial: func(_ context.Context, _, addr string) (net.Conn, error) {
		switch mode {
		case "refused":
			return nil, &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}
		case "failed":
			return nil, errors.New("i/o timeout")
		}
		a, b := net.Pipe()
		if mode == "ok" {
			go func() { io.Copy(io.Discard, b); b.Close() }()
			go func() { b.Write([]byte("hello")) }()
		} else {
			go io.Copy(io.Discard, b)
		}
		return a, nil
	}}
	want := map[string]string{"refused": "Refused", "failed": "Failed", "ok": "OK", "stalled": "Stalled"}
	for m := range want {
		mode = m
		a, b := net.Pipe()
		done := make(chan struct{})
		go func() { tt.connect(a, "192.0.2.9:443", false); close(done) }()
		if m == "ok" || m == "stalled" {
			go func() { b.Write([]byte("req")); io.Copy(io.Discard, b) }()
			if m == "ok" {
				time.Sleep(50 * time.Millisecond)
			} else {
				time.Sleep(4 * firstResponseTimeout)
			}
		}
		b.Close()
		a.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal(m, "did not finish")
		}
	}
	rows := tt.OtherAddresses()
	if len(rows) != 1 {
		t.Fatalf("rows = %+v", rows)
	}
	c := rows[0]
	if c.OK != 1 || c.Stalled != 1 || c.Failed != 1 || c.Refused != 1 || c.Addr != "192.0.2.9" || c.Port != 443 {
		t.Errorf("counts = %+v", c)
	}
}

// A destination that takes the request and closes at once, before the
// first-reply timer, still counts as no reply.
func TestOtherClosedAfterRequestCountsAsNoReply(t *testing.T) {
	closer := func(ctx context.Context, network, addr string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			io.ReadFull(b, make([]byte, 2))
			b.Close()
		}()
		return a, nil
	}
	tt := newTestTunnel(t, ModeOff, closer, nil)
	c, code := socksConnect(t, tt.Addr(), "u", "p", "203.0.113.5:443")
	if code != repSucceeded {
		t.Fatalf("code %d", code)
	}
	c.Write([]byte("hi"))
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	io.Copy(io.Discard, c)
	c.Close()
	for i := 0; i < 100; i++ {
		if s := tt.others.summary(5); s != nil && len(s.Networks) == 1 && s.Networks[0].Stalled == 1 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no outcome recorded: %+v", tt.others.summary(5))
}
