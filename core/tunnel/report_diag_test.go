package tunnel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestTURNSnapshotNamesTheLastProviderError(t *testing.T) {
	clock := newFakeClock()
	var fail error = &providerError{step: "call2", class: classRejected}
	m := newCredManager(&countingProvider{kind: "service-guest", result: func(n int64) (Credentials, error) {
		if fail != nil {
			return Credentials{}, fail
		}
		return Credentials{Username: "u", Credential: "c", Relays: []string{"turn:192.0.2.1:3478", "turn:192.0.2.1:3478?transport=tcp", "turns:192.0.2.1:443"}}, nil
	}}, nil)
	m.now = clock.Now
	v := &turnV2{entries: []*turnV2Entry{{kind: "service-guest", creds: m}}}
	if p := v.snapshot("r", clock.Now()).Providers[0]; p.Error != "" || p.ErrorAgeS != nil {
		t.Fatalf("before any fetch: %+v", p)
	}
	m.Get(context.Background())
	clock.Advance(7 * time.Second)
	p := v.snapshot("r", clock.Now()).Providers[0]
	if p.Error != "rejected" || p.ErrorStep != "call2" || p.ErrorAgeS == nil || *p.ErrorAgeS != 7 {
		t.Fatalf("%+v", p)
	}
	// A success keeps the last error, with its age.
	fail = nil
	clock.Advance(time.Hour)
	if _, _, err := m.Get(context.Background()); err != nil {
		t.Fatal(err)
	}
	s := v.snapshot("r", clock.Now())
	p = s.Providers[0]
	if p.Provider != "ok" || p.Error != "rejected" || *p.ErrorAgeS != 3607 {
		t.Fatalf("%+v", p)
	}
	for _, name := range transportNames {
		if s.Transports[name].Offered != 1 {
			t.Fatalf("offered: %+v", s.Transports)
		}
	}
	raw, _ := json.Marshal(s)
	if strings.Contains(string(raw), "192.0.2.1") || strings.Contains(string(raw), `"deaths"`) {
		t.Fatal(string(raw))
	}
}

func TestProviderFaultLeavesOutOwnPauses(t *testing.T) {
	m := newCredManager(nil, nil)
	now := time.Now()
	for _, err := range []error{&providerError{class: classPaced}, &providerError{cancelled: true}, context.Canceled} {
		m.noteFaultLocked(err, now)
		if m.fault.class != "" {
			t.Fatalf("%v: %+v", err, m.fault)
		}
	}
	m.noteFaultLocked(&providerError{step: "page", class: classRefused}, now)
	m.noteFaultLocked(&providerError{step: "backoff", class: classRefused}, now)
	if m.fault.step != "page" || m.fault.class != "refused" {
		t.Fatalf("%+v", m.fault)
	}
}

// The registration pause shows while the outcome is still "error".
func TestTURNSnapshotRegistrationPauseWithError(t *testing.T) {
	g, clock, mode, _ := pacingGuest(t, "", "")
	mode.Store(modeNoReply)
	m := newCredManager(g, nil)
	m.now = clock.Now
	m.Get(context.Background())
	v := &turnV2{entries: []*turnV2Entry{{kind: "service-guest", creds: m}}}
	s := v.snapshot("r", clock.Now())
	p := s.Providers[0]
	if p.Provider != "error" || p.Paced != "registration" || p.NextS < 4*60 || p.NextS > 6*60+30 || p.Error != "network" || p.ErrorStep != "reg1" {
		t.Fatalf("%+v", p)
	}
	if !strings.Contains(s.Line, "provider error (registration, next try in ") {
		t.Fatal(s.Line)
	}
}

func TestTURNPathsThatNeverGetData(t *testing.T) {
	old := pathConfirmWait
	pathConfirmWait = 200 * time.Millisecond
	defer func() { pathConfirmWait = old }()
	env := v2Fixture(t, v2Opts{})
	env.srv.mute.Store(true) // allocation and binding work, no data passes
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := env.client.DialContext(ctx, "tcp", "mail.example.org:443"); err == nil {
		t.Fatal("dial over a mute relay")
	}
	v := env.client.turnV2
	waitUntil(t, 10*time.Second, func() bool { return v.snapshot("r", time.Now()).Deaths != nil })
	s := v.snapshot("r", time.Now())
	udp := s.Transports["udp"]
	if s.Transport != "udp" || udp.Offered != 1 || udp.Opened < 1 || udp.Answered != 0 || udp.DiedEarly < 1 || udp.DiedLate != 0 ||
		s.Deaths.Early["no_data"] < 1 || s.Deaths.Late != nil || s.Deaths.LastAgeS == nil {
		t.Fatalf("%q %+v %+v", s.Transport, s.Transports, s.Deaths)
	}
}

func TestTURNPathsThatDieAfterData(t *testing.T) {
	env := v2Fixture(t, v2Opts{})
	conn := env.dial(t)
	conn.SetDeadline(time.Now().Add(60 * time.Second))
	if err := wssRoundTrip(conn, bytes.Repeat([]byte("d"), 4000)); err != nil {
		t.Fatal(err)
	}
	v := env.client.turnV2
	s := v.snapshot("r", time.Now())
	if s.Transports["udp"].Up != 1 || s.Transports["udp"].Answered != 1 || s.Deaths != nil {
		t.Fatalf("%+v %+v", s.Transports, s.Deaths)
	}
	env.srv.mute.Store(true)
	go func() { conn.Write([]byte("more")) }()
	waitUntil(t, 45*time.Second, func() bool {
		d := v.snapshot("r", time.Now()).Deaths
		return d != nil && d.Late["timeout"] > 0
	})
	if s = v.snapshot("r", time.Now()); s.Transports["udp"].DiedLate < 1 || s.Transport != "udp" {
		t.Fatalf("%q %+v", s.Transport, s.Transports)
	}
}

func TestTURNOpenFailuresAreClassed(t *testing.T) {
	env := v2Fixture(t, v2Opts{deny: func(string) bool { return true }})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	env.client.DialContext(ctx, "tcp", "mail.example.org:443")
	s := env.client.turnV2.snapshot("r", time.Now())
	if s.Transports["udp"].Opened != 0 || s.Transports["udp"].DiedEarly < 1 || s.Deaths == nil || s.Deaths.Early["auth"] < 1 {
		t.Fatalf("%+v %+v", s.Transports, s.Deaths)
	}
}

func TestPathFaultClasses(t *testing.T) {
	refused := &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}
	for _, c := range []struct {
		err  error
		on   relayTransport
		want pathFault
	}{
		{errTURNAuth, transportUDP, faultAuth},
		{errTURNTimeout, transportUDP, faultOpenTimeout},
		{context.DeadlineExceeded, transportTCP, faultOpenTimeout},
		{context.Canceled, transportTCP, faultNone},
		{io.EOF, transportTLS, faultRelayClosed},
		{syscall.ECONNRESET, transportTCP, faultRelayClosed},
		{net.ErrClosed, transportUDP, faultNetwork},
		{net.ErrClosed, transportTCP, faultRelayClosed},
		{refused, transportTCP, faultNetwork},
		{errors.New("tls: handshake failure"), transportTLS, faultNetwork},
		{errors.New("TURN request refused"), transportUDP, faultAllocateRefused},
	} {
		if got := openFault(c.err, c.on); got != c.want {
			t.Errorf("%v over %s: %s, want %s", c.err, transportNames[c.on], faultNames[got], faultNames[c.want])
		}
	}
	if readFault(io.EOF) != faultRelayClosed || readFault(refused) != faultNetwork || readFault(net.ErrClosed) != faultNone {
		t.Error("read faults")
	}
	for relay, want := range map[string]relayTransport{"turn:192.0.2.1:3478": transportUDP, "turn:192.0.2.1:3478?transport=udp": transportUDP,
		"turn:192.0.2.1:3478?transport=tcp": transportTCP, "turns:192.0.2.1:443": transportTLS} {
		if got := transportOf(relay); got != want {
			t.Errorf("%s: %s", relay, transportNames[got])
		}
	}
}

func TestTURNDiagIsBounded(t *testing.T) {
	var d turnDiag
	for i := range 10000 {
		d.noteDeath(relayTransport(i%int(numTransports)), pathFault(1+i%int(numFaults-1)), i%2 == 0)
	}
	var s TURNPathStats
	d.report(&s, [numTransports]int{}, time.Now())
	if len(s.Transports) != int(numTransports) || len(s.Deaths.Early) >= int(numFaults) || len(s.Deaths.Late) >= int(numFaults) {
		t.Fatalf("%+v %+v", s.Transports, s.Deaths)
	}
	raw, _ := json.Marshal(s)
	if len(raw) > 2000 {
		t.Fatalf("%d bytes", len(raw))
	}
}

func TestSiteStatsAndRefusalStagesAreBounded(t *testing.T) {
	tt := &Tunnel{sites: newSiteSet([]SiteGroup{{Via: "smart", Hosts: []string{"a.example.org"}}})}
	entry := tt.sites.match("a.example.org")
	for i := range 3 * siteStatsMax {
		tt.countSite(entry, "tunnel:r"+strconv.Itoa(i), 1, 0)
	}
	if n := len(tt.siteStats()); n != siteStatsMax {
		t.Fatalf("%d rows", n)
	}
	p := &routePool{}
	for i := range 3 * refusalStagesMax {
		p.noteRefusalStage("h"+strconv.Itoa(i)+".example.org:443", errDestinationUnreachable)
	}
	if n := len(p.refusedStage); n > refusalStagesMax {
		t.Fatalf("%d stages", n)
	}
}

// A report without a relay route or a site list has none of the new fields.
func TestStatusWithoutRingOrSites(t *testing.T) {
	pool := &routePool{ipv6: []bool{false}, kinds: []string{"iroh"}, ids: []string{"r1"},
		clients: []soarClient{&poolFixture{dial: (&exit{}).dial}}}
	raw, err := json.Marshal(Status{Tunnels: pool.states()})
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"paths":{`, `"transport`, `"deaths"`, `"error`, `"site_groups"`} {
		if strings.Contains(string(raw), field) {
			t.Errorf("%s in %s", field, raw)
		}
	}
	if (&Tunnel{}).siteStats() != nil {
		t.Error("site rows without a site list")
	}
}

func TestSiteFailStageNamesTheRefusal(t *testing.T) {
	for err, want := range map[error]string{errDestinationRefused: "not allowed", errDestinationUnreachable: "unreachable", errNetworkUnreachable: "network"} {
		if got := siteFailStage(err); got != want {
			t.Errorf("%v: %q, want %q", err, got, want)
		}
	}
}

// The pool's refusal carries the exit's answer for the report and matches the
// same errors as before.
func TestPoolRefusalKeepsTheStage(t *testing.T) {
	for _, c := range []struct {
		answer error
		want   string
	}{{errDestinationRefused, "not allowed"}, {errDestinationUnreachable, "unreachable"}, {errNetworkUnreachable, "network"}} {
		pool := &routePool{ipv6: []bool{false}, ids: []string{"r1"}, clients: []soarClient{&poolFixture{
			dial: func(context.Context, string, string) (net.Conn, error) { return nil, c.answer }}}}
		for _, round := range []string{"asked", "remembered"} {
			_, err := pool.siteDialContext(context.Background(), "tcp", "a.example.org:443")
			if !errors.Is(err, errDestinationRefused) || errors.Is(err, errDestinationUnreachable) {
				t.Fatalf("%s %s: matching changed: %v", round, c.want, err)
			}
			if got := siteFailStage(err); got != c.want || err.Error() != errDestinationRefused.Error() {
				t.Fatalf("%s: %q (%v), want %q", round, got, err, c.want)
			}
		}
	}
}

func TestSiteFallThroughNamesTheRoutes(t *testing.T) {
	first, second := &exit{}, &exit{reply: "ok"}
	tt := fallThroughTunnel(t, ModeAlways, []SiteGroup{{Via: "tunnel", Hosts: []string{"a.example.org"}}}, first, second)
	if got := hello(t, tt, "a.example.org:443"); got != "ok" {
		t.Fatalf("%q", got)
	}
	log := func() string {
		var lines []string
		for _, e := range tt.log.last(100) {
			lines = append(lines, e.Msg)
		}
		return strings.Join(lines, "\n")
	}
	if want := "site #1 (tunnel) dropped by tunnel:r1 before a reply, trying tunnel:r2"; !strings.Contains(log(), want) {
		t.Fatal(log())
	}
	var rows []SiteRouteStats
	waitUntil(t, 5*time.Second, func() bool { rows = tt.siteStats(); return len(rows) == 2 && rows[1].Wins == 1 })
	want := []SiteRouteStats{{Group: 1, Via: "tunnel", Route: "tunnel:r1", Attempts: 1}, {Group: 1, Via: "tunnel", Route: "tunnel:r2", Attempts: 1, Wins: 1}}
	if rows[0] != want[0] || rows[1] != want[1] {
		t.Fatalf("%+v", rows)
	}
	// Both exits drop: the failure line names both.
	tt2 := fallThroughTunnel(t, ModeAlways, []SiteGroup{{Via: "tunnel", Hosts: []string{"b.example.org"}}}, &exit{}, &exit{})
	tt = tt2
	hello(t, tt2, "b.example.org:443")
	waitUntil(t, 10*time.Second, func() bool { return strings.Contains(log(), "failed: no reply; tried tunnel:r1,tunnel:r2;") })
}
