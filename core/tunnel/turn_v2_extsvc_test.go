package tunnel

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	links "github.com/mrgluek/passage-link/link"
)

// fakeConference stands in for a conference server: a /config.js in the
// docker-jitsi style and an XMPP websocket that answers the guest flow.
type fakeConference struct {
	t   *testing.T
	srv *httptest.Server

	guests    atomic.Int32 // websocket connections accepted
	pages     atomic.Int32
	mode      string // "", "sasl-fail", "iq-error", "bind-error", "silent-services", "garbage", "no-turn", "http429", "ws403", "private", "unknown-life"
	configJS  string
	ttl       time.Duration
	username  string
	otherUser bool // second service uses other credentials
}

func newFakeConference(t *testing.T) *fakeConference {
	f := &fakeConference{t: t, ttl: time.Hour, username: "u-1"}
	f.srv = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeConference) site() string { return strings.TrimPrefix(f.srv.URL, "http://") }

func (f *fakeConference) handle(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/config.js":
		f.pages.Add(1)
		if f.mode == "http429" {
			http.Error(w, "slow down", http.StatusTooManyRequests)
			return
		}
		js := f.configJS
		if js == "" {
			js = "var config = {};\nconfig.hosts = {};\nconfig.hosts.domain = 'meet.example.org';\nconfig.bosh = '/http-bind';\nconfig.websocket = '/xmpp-websocket';\n"
		}
		fmt.Fprint(w, js)
	case "/xmpp-websocket":
		if f.mode == "ws403" {
			http.Error(w, "no", http.StatusForbidden)
			return
		}
		f.guests.Add(1)
		c, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{"xmpp"}})
		if err != nil {
			return
		}
		defer c.CloseNow()
		f.xmpp(r.Context(), c)
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeConference) xmpp(ctx context.Context, c *websocket.Conn) {
	read := func() string {
		_, b, err := c.Read(ctx)
		if err != nil {
			return ""
		}
		return string(b)
	}
	write := func(s string) { c.Write(ctx, websocket.MessageText, []byte(s)) }
	if !strings.Contains(read(), "meet.example.org") {
		return
	}
	write(`<open xmlns="urn:ietf:params:xml:ns:xmpp-framing" from="meet.example.org" version="1.0"/>`)
	write(`<stream:features xmlns:stream="http://etherx.jabber.org/streams"><mechanisms xmlns="urn:ietf:params:xml:ns:xmpp-sasl"><mechanism>ANONYMOUS</mechanism></mechanisms></stream:features>`)
	if !strings.Contains(read(), "ANONYMOUS") {
		return
	}
	if f.mode == "sasl-fail" {
		write(`<failure xmlns="urn:ietf:params:xml:ns:xmpp-sasl"><not-authorized/></failure>`)
		return
	}
	write(`<success xmlns="urn:ietf:params:xml:ns:xmpp-sasl"/>`)
	read()
	write(`<open xmlns="urn:ietf:params:xml:ns:xmpp-framing" from="meet.example.org" version="1.0"/>`)
	write(`<stream:features xmlns:stream="http://etherx.jabber.org/streams"><bind xmlns="urn:ietf:params:xml:ns:xmpp-bind"/></stream:features>`)
	if !strings.Contains(read(), "bind") {
		return
	}
	if f.mode == "bind-error" {
		write(`<iq xmlns="jabber:client" type="error" id="bind1"><error type="cancel"/></iq>`)
		return
	}
	write(`<iq xmlns="jabber:client" type="result" id="bind1"><bind xmlns="urn:ietf:params:xml:ns:xmpp-bind"><jid>guest@meet.example.org/x</jid></bind></iq>`)
	if !strings.Contains(read(), "urn:xmpp:extdisco:2") {
		return
	}
	switch f.mode {
	case "silent-services":
		<-ctx.Done()
		return
	case "garbage":
		write("this is not xml")
		return
	case "iq-error":
		write(`<iq xmlns="jabber:client" type="error" id="ext1"><error type="auth"><forbidden/></error></iq>`)
		return
	case "no-turn":
		write(`<iq xmlns="jabber:client" type="result" id="ext1"><services xmlns="urn:xmpp:extdisco:2"><service type="stun" host="stun.example.org" port="3478"/></services></iq>`)
		return
	}
	exp := time.Now().Add(f.ttl).UTC().Format(time.RFC3339)
	if f.mode == "unknown-life" {
		exp = ""
	}
	attr := func(host string, port int, typ, tr string) string {
		return fmt.Sprintf(`<service type=%q host=%q port="%d" transport=%q username=%q password="p-secret" expires=%q/>`, typ, host, port, tr, f.username, exp)
	}
	list := attr("8.8.8.8", 3478, "turn", "udp") + attr("8.8.8.8", 3478, "turn", "tcp") + attr("8.8.8.8", 443, "turns", "tcp") +
		attr("8.8.8.8", 3478, "turn", "udp") // a duplicate
	if f.mode == "private" {
		list = attr("10.0.0.5", 3478, "turn", "udp") + attr("192.168.1.1", 443, "turns", "tcp")
	}
	if f.otherUser {
		list += strings.Replace(attr("1.1.1.1", 3478, "turn", "udp"), f.username, "someone-else", 1)
	}
	write(`<iq xmlns="jabber:client" type="result" id="ext1"><services xmlns="urn:xmpp:extdisco:2">` + list + `</services></iq>`)
}

func (f *fakeConference) provider(cfg map[string]string) *extProvider {
	f.t.Helper()
	c := map[string]string{"site": f.site()}
	for k, v := range cfg {
		c[k] = v
	}
	p, err := newExtProvider(c)
	if err != nil {
		f.t.Fatal(err)
	}
	p.allowHTTP = true
	p.client, p.wsClient = http.DefaultClient, http.DefaultClient
	p.floor = time.Millisecond
	p.readLimit = 300 * time.Millisecond
	return p
}

func classOf(t *testing.T, err error) providerClass {
	t.Helper()
	c, ok := providerClassOf(err)
	if !ok {
		t.Fatalf("not a provider error: %v", err)
	}
	return c
}

func TestExtServicesSuccess(t *testing.T) {
	f := newFakeConference(t)
	p := f.provider(nil)
	c, err := p.Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"turn:8.8.8.8:3478", "turn:8.8.8.8:3478?transport=tcp", "turns:8.8.8.8:443"}
	if fmt.Sprint(c.Relays) != fmt.Sprint(want) {
		t.Fatalf("relays %v", c.Relays)
	}
	if c.Username != "u-1" || c.Credential != "p-secret" {
		t.Fatal("credentials not carried")
	}
	if left := time.Until(c.Expires); left < 59*time.Minute || left > time.Hour {
		t.Fatalf("lifetime %v", left)
	}
	if f.guests.Load() != 1 {
		t.Fatalf("%d guests", f.guests.Load())
	}
	for _, r := range c.Relays {
		if _, err := links.TURNURL(r); err != nil {
			t.Fatalf("relay %q rejected by the link parser", r)
		}
	}
}

func TestExtServicesPreference(t *testing.T) {
	f := newFakeConference(t)
	for pref, want := range map[string]string{"tls": "turns:8.8.8.8:443", "tcp": "turn:8.8.8.8:3478?transport=tcp", "udp": "turn:8.8.8.8:3478"} {
		c, err := f.provider(map[string]string{"relay": pref}).Fetch(context.Background())
		if err != nil || len(c.Relays) != 1 || c.Relays[0] != want {
			t.Fatalf("%s: %v %v", pref, c.Relays, err)
		}
	}
}

func TestExtServicesPreferenceMissingFallsBack(t *testing.T) {
	f := newFakeConference(t)
	f.mode = "private" // only filtered relays: nothing at all
	p := f.provider(map[string]string{"relay": "udp", "own": "1"})
	p.own = true
	c, err := p.Fetch(context.Background())
	if err != nil || len(c.Relays) != 1 || c.Relays[0] != "turn:10.0.0.5:3478" {
		t.Fatalf("%v %v", c.Relays, err)
	}
	p = f.provider(map[string]string{"relay": "tcp", "own": "1"})
	c, err = p.Fetch(context.Background())
	if err != nil || len(c.Relays) != 2 {
		t.Fatalf("fallback to what is offered: %v %v", c.Relays, err)
	}
}

func TestExtServicesSharedCredentialsOnly(t *testing.T) {
	f := newFakeConference(t)
	f.otherUser = true
	c, err := f.provider(nil).Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range c.Relays {
		if strings.Contains(r, "1.1.1.1") {
			t.Fatal("a relay with other credentials was mixed in")
		}
	}
}

func TestExtServicesPrivateRelaysDropped(t *testing.T) {
	f := newFakeConference(t)
	f.mode = "private"
	_, err := f.provider(nil).Fetch(context.Background())
	if err == nil || classOf(t, err) != classRejected {
		t.Fatalf("every relay inside: %v", err)
	}
	p := f.provider(nil)
	var asked []string
	p.lookup = func(_ context.Context, h string) ([]netip.Addr, error) {
		asked = append(asked, h)
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	if p.relayAllowed(context.Background(), "relay.example.org") || len(asked) != 1 {
		t.Fatal("a name that resolves inside was allowed")
	}
	p.lookup = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
	}
	if !p.relayAllowed(context.Background(), "relay.example.org") {
		t.Fatal("a public name was refused")
	}
}

func TestExtServicesFailures(t *testing.T) {
	for _, tc := range []struct {
		mode string
		want providerClass
	}{
		{"sasl-fail", classRefused},
		{"iq-error", classRefused},
		{"bind-error", classRefused},
		{"http429", classRefused},
		{"ws403", classRefused},
		{"silent-services", classNetwork},
		{"garbage", classRejected},
		{"no-turn", classRejected},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			f := newFakeConference(t)
			f.mode = tc.mode
			p := f.provider(nil)
			_, err := p.Fetch(context.Background())
			if err == nil {
				t.Fatal("no error")
			}
			if got := classOf(t, err); got != tc.want {
				t.Fatalf("class %d, want %d (%v)", got, tc.want, err)
			}
			for _, leak := range []string{f.site(), "p-secret", "u-1", "8.8.8.8"} {
				if strings.Contains(err.Error(), leak) {
					t.Fatalf("error leaks %q: %v", leak, err)
				}
			}
			if tc.mode != "http429" && f.guests.Load() > 1 {
				t.Fatal("retried inside one fetch")
			}
		})
	}
}

func TestExtServicesMalformedConfig(t *testing.T) {
	for name, js := range map[string]string{
		"no config":  "// nothing here\n",
		"bosh only":  "var config = {};\nconfig.bosh = '/http-bind';\n",
		"other host": "config.websocket = 'wss://elsewhere.example.net/xmpp-websocket';\n",
		"bad domain": "config.hosts.domain = 'a b<c';\nconfig.websocket = '/xmpp-websocket';\n",
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeConference(t)
			f.configJS = js
			_, err := f.provider(nil).Fetch(context.Background())
			if err == nil || classOf(t, err) != classRejected || f.guests.Load() != 0 {
				t.Fatalf("%v, guests %d", err, f.guests.Load())
			}
		})
	}
}

func TestExtServicesConfigStyles(t *testing.T) {
	f := newFakeConference(t)
	f.configJS = "var config = {\n    hosts: {\n        domain: 'meet.example.org',\n    },\n    websocket: '/xmpp-websocket',\n};\n"
	if _, err := f.provider(nil).Fetch(context.Background()); err != nil {
		t.Fatal(err)
	}
	f = newFakeConference(t)
	f.configJS = "config.hosts.domain = 'meet.example.org';\nconfig.websocket = 'wss://' + 'x';\n"
	p := f.provider(map[string]string{"ws_url": "wss://" + f.site() + "/xmpp-websocket"})
	p.allowHTTP = true
	// the override names wss, the fake serves plain ws: use the page's own path instead
	p.wsURL = "ws://" + f.site() + "/xmpp-websocket"
	if _, err := p.Fetch(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestExtServicesCacheAndExpiry(t *testing.T) {
	f := newFakeConference(t)
	p := f.provider(nil)
	var off atomic.Int64
	p.now = func() time.Time { return time.Now().Add(time.Duration(off.Load())) }
	a, err := p.Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	off.Store(int64(49 * time.Minute)) // 11 minutes left: cached
	b, err := p.Fetch(context.Background())
	if err != nil || f.guests.Load() != 1 || !b.Expires.Equal(a.Expires) {
		t.Fatalf("expected the cached credentials: %v, %d guests", err, f.guests.Load())
	}
	off.Store(int64(51 * time.Minute)) // under 10 minutes left: a new guest
	if _, err := p.Fetch(context.Background()); err != nil || f.guests.Load() != 2 {
		t.Fatalf("%v, %d guests", err, f.guests.Load())
	}
	p.Invalidate() // the relay rejected them: fetched again
	if _, err := p.Fetch(context.Background()); err != nil || f.guests.Load() != 3 {
		t.Fatalf("%v, %d guests", err, f.guests.Load())
	}
}

func TestExtServicesUnknownLifetime(t *testing.T) {
	f := newFakeConference(t)
	f.mode = "unknown-life"
	p := f.provider(nil)
	c, err := p.Fetch(context.Background())
	if err != nil || !c.Expires.IsZero() {
		t.Fatalf("%v %v", c.Expires, err)
	}
	if _, err := p.Fetch(context.Background()); err != nil || f.guests.Load() != 1 {
		t.Fatalf("cached: %v, %d guests", err, f.guests.Load())
	}
}

func TestExtServicesExpiredReply(t *testing.T) {
	f := newFakeConference(t)
	f.ttl = -time.Hour
	_, err := f.provider(nil).Fetch(context.Background())
	if err == nil || classOf(t, err) != classRejected {
		t.Fatal(err)
	}
}

func TestExtServicesFlowCeiling(t *testing.T) {
	f := newFakeConference(t)
	f.mode = "no-turn"
	p := f.provider(nil)
	for range extFlowsPerHour {
		p.Fetch(context.Background())
	}
	_, err := p.Fetch(context.Background())
	if err == nil || classOf(t, err) != classPaced || f.guests.Load() != extFlowsPerHour {
		t.Fatalf("%v, %d guests", err, f.guests.Load())
	}
}

func TestExtServicesPacing(t *testing.T) {
	f := newFakeConference(t)
	p := f.provider(nil)
	p.floor = 3 * time.Second
	var now atomic.Int64
	base := time.Now()
	p.now = func() time.Time { return base.Add(time.Duration(now.Load())) }
	var gaps []time.Duration
	p.sleep = func(_ context.Context, d time.Duration) error {
		gaps = append(gaps, d)
		now.Add(int64(d))
		return nil
	}
	if _, err := p.Fetch(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(gaps) < 6 {
		t.Fatalf("only %d paced waits for the 7 requests", len(gaps))
	}
	for _, g := range gaps {
		if g != 3*time.Second {
			t.Fatalf("wait %v", g)
		}
	}
}

func TestExtServicesSingleFlight(t *testing.T) {
	f := newFakeConference(t)
	p := f.provider(nil)
	m := newCredManager(p, nil)
	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, err := m.Get(context.Background()); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if f.guests.Load() != 1 || f.pages.Load() != 1 {
		t.Fatalf("%d guests, %d pages for 32 callers", f.guests.Load(), f.pages.Load())
	}
	// and straight at the provider
	var wg2 sync.WaitGroup
	for range 16 {
		wg2.Add(1)
		go func() { defer wg2.Done(); p.Fetch(context.Background()) }()
	}
	wg2.Wait()
	if f.guests.Load() != 1 {
		t.Fatalf("%d guests", f.guests.Load())
	}
}

func TestExtServicesRefusalBacksOff(t *testing.T) {
	f := newFakeConference(t)
	f.mode = "iq-error"
	m := newCredManager(f.provider(nil), nil)
	if _, _, err := m.Get(context.Background()); err == nil {
		t.Fatal("no error")
	}
	if m.Backoff() < refusalBackoffMin-time.Second {
		t.Fatalf("backoff %v", m.Backoff())
	}
	for range 5 {
		m.Get(context.Background())
	}
	if f.guests.Load() != 1 {
		t.Fatalf("%d guests during the backoff", f.guests.Load())
	}
}

func TestExtServicesConfigValidation(t *testing.T) {
	ok := []map[string]string{
		{"site": "meet.example.org"},
		{"site": "meet.example.org:8443", "relay": "tls", "own": "1"},
		{"site": "meet.example.org", "config_url": "https://meet.example.org/config.js", "ws_url": "wss://meet.example.org/xmpp-websocket"},
	}
	for _, c := range ok {
		if _, err := newExtProvider(c); err != nil {
			t.Errorf("%v: %v", c, err)
		}
	}
	bad := []map[string]string{
		{},
		{"site": "Meet.Example.org"},
		{"site": "meet example.org"},
		{"site": "meet.example.org/path"},
		{"site": "user@meet.example.org"},
		{"site": "meet.example.org:0"},
		{"site": "meet.example.org", "relay": "quic"},
		{"site": "meet.example.org", "own": "yes"},
		{"site": "meet.example.org", "config_url": "http://meet.example.org/config.js"},
		{"site": "meet.example.org", "ws_url": "ws://meet.example.org/x"},
		{"site": "meet.example.org", "ws_url": "wss://u:p@meet.example.org/x"},
		{"site": "meet.example.org", "extra": "1"},
	}
	for _, c := range bad {
		if _, err := newExtProvider(c); err == nil {
			t.Errorf("accepted %v", c)
		}
	}
}

func TestExtServicesNeedsTrustedAuthor(t *testing.T) {
	r := links.Route{ID: "turn", Type: "turn", Wire: "turn-v2", Params: turnV2RouteParams(links.TURNV2Params{
		Exit: "exit.example.org:443", Key: make([]byte, 32),
		Providers: []links.ProviderEntry{{Kind: "external-services", Cfg: map[string]string{"site": "meet.example.org"}}}})}
	if !needsTrustedAuthor(r) {
		t.Fatal("an untrusted subscription could install it")
	}
	if len(withoutScripts([]links.Route{r})) != 0 {
		t.Fatal("not dropped")
	}
}

// The default client refuses inside addresses; the own-server flag lifts it.
func TestExtServicesSSRFFilter(t *testing.T) {
	f := newFakeConference(t)
	p, err := newExtProvider(map[string]string{"site": f.site()})
	if err != nil {
		t.Fatal(err)
	}
	p.allowHTTP = true // plain http, but the address filter stays: the fake is on loopback
	p.floor = time.Millisecond
	if _, err := p.Fetch(context.Background()); err == nil || classOf(t, err) != classNetwork || f.pages.Load() != 0 {
		t.Fatalf("a loopback site was dialed: %v, %d pages", err, f.pages.Load())
	}
	p, _ = newExtProvider(map[string]string{"site": f.site(), "own": "1"})
	p.allowHTTP, p.floor = true, time.Millisecond
	p.sleep = sleepContext
	if _, err := p.Fetch(context.Background()); err != nil {
		t.Fatalf("own server refused: %v", err)
	}
}

// ChannelData over a byte stream (turn: ?transport=tcp, turns:) is padded to
// four bytes and frames may arrive split or glued together.
func TestTURNStreamFraming(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	w := &turnWire{conn: a, stream: true, pending: map[string]chan []byte{}, data: make(chan []byte, 8), done: make(chan struct{})}
	go w.readLoop()
	defer w.close()

	// out: a 5-byte payload goes as 4 + 5 + 3 padding bytes
	go w.send([]byte("hello"))
	got := make([]byte, 12)
	if _, err := io.ReadFull(b, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, []byte{0x40, 0, 0, 5, 'h', 'e', 'l', 'l', 'o', 0, 0, 0}) {
		t.Fatalf("frame %x", got)
	}

	// in: two padded frames in one write, then one frame in single bytes
	frame := func(s string) []byte {
		f := append([]byte{0x40, 0, 0, byte(len(s))}, s...)
		for len(f)%4 != 0 {
			f = append(f, 0)
		}
		return f
	}
	go b.Write(append(frame("abc"), frame("defgh")...))
	for _, want := range []string{"abc", "defgh"} {
		select {
		case d := <-w.data:
			if string(d) != want {
				t.Fatalf("got %q want %q", d, want)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("no data")
		}
	}
	go func() {
		for _, c := range frame("xyz12") {
			b.Write([]byte{c})
		}
	}()
	select {
	case d := <-w.data:
		if string(d) != "xyz12" {
			t.Fatalf("got %q", d)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no data from a split frame")
	}
}

func TestExtServicesRouteBuilds(t *testing.T) {
	p := links.TURNV2Params{Exit: "exit.example.org:443", Key: make([]byte, 32),
		Providers: []links.ProviderEntry{{Kind: "external-services", Cfg: map[string]string{"site": "meet.example.org", "relay": "tls"}}}}
	c, err := NewTURNV2Client(p, TURNV2Options{})
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	p.Providers[0].Cfg["relay"] = "quic"
	if _, err := NewTURNV2Client(p, TURNV2Options{}); err == nil {
		t.Fatal("bad relay preference accepted")
	}
}
