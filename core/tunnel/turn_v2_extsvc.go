package tunnel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	links "github.com/mrgluek/passage-link/link"
)

// The external-services provider asks a conference server for relay
// credentials the way a browser does when it opens the public meeting page:
// read the page's /config.js, join the server's XMPP websocket as an
// anonymous guest and send the XEP-0215 services request. The reply lists
// TURN and TURNS relays with a short-lived user name and password.
//
// Settings (Provider.Cfg): "site" (host or host:port), optional "config_url"
// and "ws_url" overrides, "relay" (udp, tcp or tls: the preferred transport)
// and "own" ("1" for a trusted own server: addresses are not filtered).
// Without "own", every connection is made to public addresses only.
const (
	extFloor        = 3 * time.Second // between two requests
	extFlowsPerHour = 6
	extMinLeft      = 10 * time.Minute // cached credentials with less left are replaced (a third of a short lifetime)
	extMinLife      = 90 * time.Second // shorter lifetimes are not usable
	extMaxScan      = 32               // service entries looked at
	extMaxLookups   = 8                // name lookups per reply
	extUnknownLife  = 30 * time.Minute // cache time when the reply states no expiry
	extMaxLife      = 48 * time.Hour
	extConfigLimit  = 256 << 10
	extFrameLimit   = 1 << 20
	extReadTimeout  = 15 * time.Second
	extMaxRelays    = 8
	extFilePrefix   = "relay-ext-"
)

type extProvider struct {
	site, configURL, wsURL, prefer, ua string
	own                                bool

	client    *http.Client // config.js
	wsClient  *http.Client // websocket handshake (no overall timeout)
	allowHTTP bool         // tests only: http and ws, any address
	floor     time.Duration
	readLimit time.Duration
	now       func() time.Time
	sleep     func(context.Context, time.Duration) error
	lookup    func(ctx context.Context, host string) ([]netip.Addr, error)

	dir, file string // private directory and file name for the state kept across restarts

	invalid atomic.Bool // the relay rejected the cached credentials

	mu         sync.Mutex // one flow at a time
	cached     *Credentials
	until      time.Time // cache valid until
	life       time.Duration
	lastAt     time.Time
	flows      []time.Time
	refusals   int       // refusals in a row
	refusedTil time.Time // no flow before this
	loaded     bool
}

var extDomain = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)

func newExtProvider(cfg map[string]string, dir ...string) (*extProvider, error) {
	bad := &providerError{class: classConfig}
	// The link validator already checked the shape; check again here so the
	// provider is safe when built from anywhere.
	if err := links.ValidateProviderEntry(links.ProviderEntry{Kind: "external-services", Cfg: cfg}); err != nil {
		return nil, bad
	}
	p := &extProvider{site: cfg["site"], configURL: cfg["config_url"], wsURL: cfg["ws_url"], prefer: cfg["relay"], ua: cfg["ua"], own: cfg["own"] == "1",
		floor: extFloor, readLimit: extReadTimeout, now: time.Now, sleep: sleepContext}
	if len(dir) > 0 {
		p.dir = dir[0]
	}
	p.file = extFileName(cfg)
	if p.own {
		t := http.DefaultTransport.(*http.Transport).Clone()
		t.Proxy = nil
		p.client = &http.Client{Transport: t, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	} else {
		p.client = guestClient()
	}
	p.client.CheckRedirect = p.checkRedirect
	ws := *p.client
	ws.Timeout = 0
	ws.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if t, ok := ws.Transport.(*http.Transport); ok {
		t = t.Clone()
		announceHTTP1(t)
		ws.Transport = t
	}
	p.wsClient = &ws
	p.lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	}
	return p, nil
}

// headers are what one request of a flow sends: the defaults, with the
// entry's "ua" setting as the browser string if it has one.
func (p *extProvider) headers(mode, origin string, target *url.URL) http.Header {
	h := defaultHeaders(mode, origin, target)
	if p.ua != "" {
		h.Set("User-Agent", p.ua)
	}
	return h
}

func (p *extProvider) Kind() string { return "external-services" }

// Invalidate says the relay rejected the credentials handed out last.
func (p *extProvider) Invalidate() { p.invalid.Store(true) }

// PublicRelaysOnly makes the allocations dial public addresses only, checked
// at connect time, unless the entry names a trusted own server.
func (p *extProvider) PublicRelaysOnly() bool { return !p.own }

// flowCap is how many guest flows an hour a lifetime allows: six, and more
// for short lifetimes. A cached answer is served for two thirds of its life,
// so about 90 minutes divided by the lifetime flows are needed; two more are
// slack for a failed one.
func flowCap(life time.Duration) int {
	if life <= 0 {
		return extFlowsPerHour
	}
	need := int((90*time.Minute+life-1)/life) + 2
	return min(60, max(extFlowsPerHour, need))
}

// margin is how long before expiry the cache stops being served.
func margin(life time.Duration) time.Duration {
	return min(extMinLeft, life/3)
}

func (p *extProvider) Fetch(ctx context.Context) (Credentials, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	if !p.loaded {
		p.load(now)
		p.loaded = true
	}
	if p.invalid.Swap(false) && p.cached != nil {
		p.cached = nil
		p.save()
	}
	if p.cached != nil && now.Add(margin(p.life)).Before(p.until) {
		return *p.cached, nil
	}
	p.cached = nil
	if now.Before(p.refusedTil) {
		return Credentials{}, &providerError{step: "backoff", class: classRefused}
	}
	flows := p.flows[:0]
	for _, t := range p.flows {
		if age := now.Sub(t); age >= 0 && age < time.Hour {
			flows = append(flows, t)
		}
	}
	p.flows = flows
	if len(p.flows) >= flowCap(p.life) {
		return Credentials{}, &providerError{class: classPaced}
	}
	p.flows = append(p.flows, now)
	var reached atomic.Bool
	c, until, err := p.flow(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) { reached.Store(true) },
	}))
	now = p.now() // the paced flow took a while: everything below counts from its end
	if err != nil {
		// A flow that never connected gives its hourly slot back: a network
		// outage must not use the limit up. The caller's backoff spaces them.
		if !reached.Load() {
			p.flows = p.flows[:len(p.flows)-1]
		}
		if class, _ := providerClassOf(err); class == classRefused {
			p.refusals++
			p.refusedTil = now.Add(min(refusalBackoffMin<<min(p.refusals-1, 10), refusalBackoffMax))
		}
		p.save()
		return Credentials{}, err
	}
	p.refusals, p.refusedTil = 0, time.Time{}
	p.invalid.Store(false) // a rejection that came while this flow ran was of the older credentials
	p.cached, p.until = &c, until
	p.life = min(until.Sub(now), extMaxLife)
	p.save()
	return c, nil
}

func (p *extProvider) pace(ctx context.Context) error {
	if wait := p.floor - p.now().Sub(p.lastAt); wait > 0 && !p.lastAt.IsZero() {
		if err := p.sleep(ctx, wait); err != nil {
			return err
		}
	}
	p.lastAt = p.now()
	return nil
}

func (p *extProvider) urlCheck(raw, secure, plain string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != secure && !(p.allowHTTP && u.Scheme == plain)) {
		return nil, &providerError{step: "config", class: classConfig}
	}
	return u, nil
}

// flow is one guest: config.js, websocket, anonymous login, bind, services.
func (p *extProvider) flow(ctx context.Context) (Credentials, time.Time, error) {
	fail := func(step string, c providerClass) error { return &providerError{step: step, class: c} }
	base := p.configURL
	if base == "" {
		base = "https://" + p.site + "/config.js"
		if p.allowHTTP {
			base = "http://" + p.site + "/config.js"
		}
	}
	cu, err := p.urlCheck(base, "https", "http")
	if err != nil {
		return Credentials{}, time.Time{}, err
	}
	if err := p.pace(ctx); err != nil {
		return Credentials{}, time.Time{}, fail("page", classNetwork)
	}
	js, err := p.getConfig(ctx, cu)
	if err != nil {
		return Credentials{}, time.Time{}, err
	}
	wsURL, domain, err := p.parseConfig(cu, js)
	if err != nil {
		return Credentials{}, time.Time{}, err
	}

	if err := p.pace(ctx); err != nil {
		return Credentials{}, time.Time{}, fail("socket", classNetwork)
	}
	wu, err := url.Parse(wsURL)
	if err != nil {
		return Credentials{}, time.Time{}, fail("socket", classRejected)
	}
	origin := cu.Scheme + "://" + cu.Host
	hdr := p.headers("websocket", origin, wu)
	hdr.Set("Origin", origin)
	dctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	wc, resp, err := websocket.Dial(dctx, wsURL, &websocket.DialOptions{Subprotocols: []string{"xmpp"}, HTTPHeader: hdr, HTTPClient: p.wsClient})
	if err != nil {
		if resp != nil && (resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusForbidden) {
			return Credentials{}, time.Time{}, fail("socket", classRefused)
		}
		if resp != nil && resp.StatusCode >= 400 && resp.StatusCode < 500 {
			return Credentials{}, time.Time{}, fail("socket", classRejected)
		}
		return Credentials{}, time.Time{}, fail("socket", classNetwork) // the error text holds the address
	}
	defer wc.CloseNow()
	wc.SetReadLimit(extFrameLimit)
	x := &xmppConn{c: wc, timeout: p.readLimit}

	open := fmt.Sprintf(`<open xmlns="urn:ietf:params:xml:ns:xmpp-framing" to="%s" version="1.0"/>`, domain)
	steps := []struct {
		label, send, want string
	}{
		{"open", open, "features"},
		{"login", `<auth xmlns="urn:ietf:params:xml:ns:xmpp-sasl" mechanism="ANONYMOUS"/>`, "success"},
		{"reopen", open, "features"},
	}
	for _, s := range steps {
		if err := p.pace(ctx); err != nil {
			return Credentials{}, time.Time{}, fail(s.label, classNetwork)
		}
		if err := x.send(ctx, s.send); err != nil {
			return Credentials{}, time.Time{}, fail(s.label, classNetwork)
		}
		if _, err := x.until(ctx, s.label, s.want); err != nil {
			return Credentials{}, time.Time{}, err
		}
	}
	if err := p.pace(ctx); err != nil {
		return Credentials{}, time.Time{}, fail("bind", classNetwork)
	}
	if err := x.send(ctx, `<iq xmlns="jabber:client" type="set" id="bind1"><bind xmlns="urn:ietf:params:xml:ns:xmpp-bind"/></iq>`); err != nil {
		return Credentials{}, time.Time{}, fail("bind", classNetwork)
	}
	if _, err := x.untilIQ(ctx, "bind", "bind1"); err != nil {
		return Credentials{}, time.Time{}, err
	}
	if err := p.pace(ctx); err != nil {
		return Credentials{}, time.Time{}, fail("services", classNetwork)
	}
	req := fmt.Sprintf(`<iq xmlns="jabber:client" type="get" to="%s" id="ext1"><services xmlns="urn:xmpp:extdisco:2"/></iq>`, domain)
	if err := x.send(ctx, req); err != nil {
		return Credentials{}, time.Time{}, fail("services", classNetwork)
	}
	iq, err := x.untilIQ(ctx, "services", "ext1")
	if err != nil {
		return Credentials{}, time.Time{}, err
	}
	_ = x.send(ctx, `<close xmlns="urn:ietf:params:xml:ns:xmpp-framing"/>`)
	return p.credentials(ctx, iq)
}

func (p *extProvider) getConfig(ctx context.Context, u *url.URL) (string, error) {
	fail := func(c providerClass) error { return &providerError{step: "page", class: c} }
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", fail(classConfig)
	}
	req.Header = p.headers("cors", "", u)
	resp, err := p.client.Do(req)
	if err != nil {
		// A kept connection that no longer answers must not serve the next flow.
		p.client.CloseIdleConnections()
		return "", fail(classNetwork)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusForbidden:
		return "", fail(classRefused)
	case resp.StatusCode >= 500:
		return "", fail(classNetwork)
	case resp.StatusCode != http.StatusOK:
		return "", fail(classRejected)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, extConfigLimit))
	if err != nil {
		return "", fail(classNetwork)
	}
	return string(b), nil
}

var (
	extReWebsocket = regexp.MustCompile(`(?m)^[^/\n]*\bwebsocket\s*:\s*['"]([^'"]+)['"]`)
	extReHostsBlk  = regexp.MustCompile(`(?s)\bhosts\s*:\s*\{(.*?)\}`)
	extReDomain    = regexp.MustCompile(`\bdomain\s*:\s*['"]([^'"]+)['"]`)
	extReAssign    = regexp.MustCompile(`(?m)^\s*config\.([A-Za-z.]+)\s*=\s*([^;\n]+);`)
)

// assignedValue evaluates `config.<name> = 'a' + var + 'b';` by joining the
// string literals; any variable (such as a sub-path) counts as empty.
func assignedValue(js, name string) string {
	for _, m := range extReAssign.FindAllStringSubmatch(js, -1) {
		if m[1] != name {
			continue
		}
		var out strings.Builder
		for _, tok := range strings.Split(m[2], "+") {
			tok = strings.TrimSpace(tok)
			if len(tok) >= 2 && (tok[0] == '\'' || tok[0] == '"') && tok[len(tok)-1] == tok[0] {
				out.WriteString(tok[1 : len(tok)-1])
			}
		}
		return out.String()
	}
	return ""
}

// parseConfig reads the XMPP websocket URL and domain from /config.js. The
// websocket must live on the site's own host unless the route names it.
func (p *extProvider) parseConfig(base *url.URL, js string) (string, string, error) {
	bad := &providerError{step: "page", class: classRejected}
	domain := base.Hostname()
	if d := assignedValue(js, "hosts.domain"); d != "" {
		domain = d
	} else if hb := extReHostsBlk.FindStringSubmatch(js); hb != nil {
		if d := extReDomain.FindStringSubmatch(hb[1]); d != nil {
			domain = d[1]
		}
	}
	if !extDomain.MatchString(domain) {
		return "", "", bad
	}
	wsRef := p.wsURL
	if wsRef == "" {
		if wsRef = assignedValue(js, "websocket"); wsRef == "" {
			if m := extReWebsocket.FindStringSubmatch(js); m != nil {
				wsRef = m[1]
			}
		}
	}
	if wsRef == "" {
		return "", "", bad // none, or only BOSH
	}
	ref, err := url.Parse(wsRef)
	if err != nil {
		return "", "", bad
	}
	u := base.ResolveReference(ref)
	switch u.Scheme {
	case "https":
		u.Scheme = "wss"
	case "http":
		u.Scheme = "ws"
	}
	if u.User != nil || u.Host == "" || (u.Scheme != "wss" && !(p.allowHTTP && u.Scheme == "ws")) {
		return "", "", bad
	}
	if p.wsURL == "" && !strings.EqualFold(u.Hostname(), base.Hostname()) {
		return "", "", bad
	}
	u.Fragment = ""
	return u.String(), domain, nil
}

// xmppConn exchanges one XML element per websocket frame (RFC 7395).
type xmppConn struct {
	c       *websocket.Conn
	timeout time.Duration
}

func (x *xmppConn) send(ctx context.Context, s string) error {
	return x.c.Write(ctx, websocket.MessageText, []byte(s))
}

// recvStart returns the next frame and its root element.
func (x *xmppConn) recvStart(ctx context.Context, step string) ([]byte, xml.StartElement, error) {
	rctx, cancel := context.WithTimeout(ctx, x.timeout)
	defer cancel()
	_, b, err := x.c.Read(rctx)
	if err != nil {
		return nil, xml.StartElement{}, &providerError{step: step, class: classNetwork}
	}
	d := xml.NewDecoder(strings.NewReader(string(b)))
	d.Strict = false
	for {
		tok, err := d.Token()
		if err != nil {
			return nil, xml.StartElement{}, &providerError{step: step, class: classRejected}
		}
		if se, ok := tok.(xml.StartElement); ok {
			return b, se, nil
		}
	}
}

// until reads frames until one has the wanted root element. A stream error,
// a close or a login failure is a refusal.
func (x *xmppConn) until(ctx context.Context, step, want string) ([]byte, error) {
	for range 8 {
		b, se, err := x.recvStart(ctx, step)
		if err != nil {
			return nil, err
		}
		switch name := se.Name.Local; name {
		case want:
			if want == "success" && se.Name.Space != "urn:ietf:params:xml:ns:xmpp-sasl" {
				continue // not the login answer
			}
			return b, nil
		case "failure", "error", "close":
			return nil, &providerError{step: step, class: classRefused}
		}
	}
	return nil, &providerError{step: step, class: classRejected}
}

type xmlService struct {
	Type      string `xml:"type,attr"`
	Host      string `xml:"host,attr"`
	Port      string `xml:"port,attr"`
	Transport string `xml:"transport,attr"`
	Username  string `xml:"username,attr"`
	Password  string `xml:"password,attr"`
	Expires   string `xml:"expires,attr"`
}

type xmlIQ struct {
	ID       string       `xml:"id,attr"`
	Type     string       `xml:"type,attr"`
	Error    *struct{}    `xml:"error"`
	Services []xmlService `xml:"services>service"`
}

// untilIQ waits for the iq reply with the given id; an iq error is a refusal.
func (x *xmppConn) untilIQ(ctx context.Context, step, id string) (*xmlIQ, error) {
	for range 8 {
		b, err := x.until(ctx, step, "iq")
		if err != nil {
			return nil, err
		}
		var iq xmlIQ
		d := xml.NewDecoder(strings.NewReader(string(b)))
		d.Strict = false
		if err := d.Decode(&iq); err != nil {
			return nil, &providerError{step: step, class: classRejected}
		}
		if iq.ID != id {
			continue
		}
		if iq.Type == "error" || iq.Error != nil {
			return nil, &providerError{step: step, class: classRefused}
		}
		if iq.Type != "result" {
			continue // a request pushed by the server, not our answer
		}
		return &iq, nil
	}
	return nil, &providerError{step: step, class: classRejected}
}

func parseExpires(s string, now time.Time) time.Time {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil && n > 0 {
		return time.Unix(n, 0)
	}
	return time.Time{}
}

// credentials turns a services reply into Credentials: the TURN and TURNS
// entries that share the first entry's user name and password, as relay URIs.
func (p *extProvider) credentials(ctx context.Context, iq *xmlIQ) (Credentials, time.Time, error) {
	bad := &providerError{step: "services", class: classRejected}
	now := p.now()
	var c Credentials
	type relay struct {
		uri, kind string
	}
	var all []relay
	seen := map[string]bool{}
	var expires time.Time
	lookups := 0
	for i, s := range iq.Services {
		if i >= extMaxScan || len(all) >= 2*extMaxRelays {
			break
		}
		if (s.Type != "turn" && s.Type != "turns") || s.Username == "" || s.Password == "" || len(s.Username) > 255 || len(s.Password) > 255 {
			continue
		}
		if c.Username != "" && (s.Username != c.Username || s.Password != c.Credential) {
			continue
		}
		port, err := strconv.Atoi(s.Port)
		if err != nil || s.Host == "" || port < 1 || port > 65535 {
			continue
		}
		var uri, kind string
		hp := net.JoinHostPort(s.Host, strconv.Itoa(port))
		switch {
		case s.Type == "turns":
			uri, kind = "turns:"+hp, "tls"
		case s.Transport == "tcp":
			uri, kind = "turn:"+hp+"?transport=tcp", "tcp"
		case s.Transport == "" || s.Transport == "udp":
			uri, kind = "turn:"+hp, "udp"
		default:
			continue
		}
		if _, err := links.TURNURL(uri); err != nil || seen[uri] || !p.relayAllowed(ctx, s.Host, &lookups) {
			continue
		}
		seen[uri] = true
		c.Username, c.Credential = s.Username, s.Password // from the first entry that passed every check
		all = append(all, relay{uri, kind})
		if t := parseExpires(s.Expires, now); !t.IsZero() && (expires.IsZero() || t.Before(expires)) {
			expires = t
		}
	}
	// The preferred transport alone when the reply has it; otherwise whatever
	// the reply offers, so a missing preference does not lose the route.
	for _, r := range all {
		if p.prefer == "" || r.kind == p.prefer {
			c.Relays = append(c.Relays, r.uri)
		}
	}
	if len(c.Relays) == 0 {
		for _, r := range all {
			c.Relays = append(c.Relays, r.uri)
		}
	}
	if len(c.Relays) > extMaxRelays {
		c.Relays = c.Relays[:extMaxRelays]
	}
	if len(c.Relays) == 0 || c.Username == "" {
		return Credentials{}, time.Time{}, bad
	}
	until := now.Add(extUnknownLife)
	// An expiry that is not in the future by this clock is a clock that runs
	// ahead, not credentials that were born dead: treat the lifetime as
	// unknown, and a relay that rejects them invalidates them anyway.
	if !expires.IsZero() && expires.After(now) {
		if expires.Sub(now) < extMinLife {
			return Credentials{}, time.Time{}, bad
		}
		expires = minTime(expires, now.Add(extMaxLife))
		c.Expires, until = expires, expires
	}
	return c, until, nil
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// relayAllowed keeps a relay of a public address only, unless the server is a
// trusted own one: the list comes from a site, which may be someone else's.
func (p *extProvider) relayAllowed(ctx context.Context, host string, lookups *int) bool {
	if p.own {
		return true
	}
	if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return publicAddr(ip)
	}
	if *lookups >= extMaxLookups {
		return false
	}
	*lookups++
	addrs, err := p.lookup(ctx, host)
	// One public address is enough: a resolver that synthesizes addresses
	// (DNS64) returns non-public ones next to the real one, and the dialer
	// refuses any address that is not public when it connects.
	return err == nil && slices.ContainsFunc(addrs, publicAddr)
}

// CredWait is how long a caller may wait for a cold flow: every request
// paced, plus a margin.
func (p *extProvider) CredWait() time.Duration { return 8*p.floor + 25*time.Second }

// checkRedirect follows one redirect to the same host over https (a page that
// moves to its canonical path); anything else is an answer, not a detour.
func (p *extProvider) checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) > 1 || req.URL.Host != via[0].URL.Host || (req.URL.Scheme != "https" && !(p.allowHTTP && req.URL.Scheme == "http")) {
		return http.ErrUseLastResponse
	}
	return nil
}

// extFileName names the state file after the settings that identify the
// server, so two entries never share one. It holds credentials: the private
// directory and mode 0600 protect it, the name says nothing.
func extFileName(cfg map[string]string) string {
	h := sha256.New()
	for _, k := range []string{"site", "config_url", "ws_url"} {
		fmt.Fprintf(h, "%d:%s=%d:%s;", len(k), k, len(cfg[k]), cfg[k])
	}
	return extFilePrefix + hex.EncodeToString(h.Sum(nil)[:6]) + ".json"
}

// extState is what survives a restart: the flow times (so a restart does not
// reset the hourly budget), the refusal backoff and the credentials.
type extState struct {
	Flows      []int64  `json:"flows,omitempty"` // Unix seconds
	Refusals   int      `json:"refusals,omitempty"`
	RefusedTil int64    `json:"refused_until,omitempty"`
	Relays     []string `json:"relays,omitempty"`
	User       string   `json:"u,omitempty"`
	Cred       string   `json:"c,omitempty"`
	Expires    int64    `json:"expires,omitempty"`
	Until      int64    `json:"until,omitempty"`
	Life       int64    `json:"life,omitempty"` // seconds
}

func (extState) String() string   { return "state(redacted)" }
func (extState) GoString() string { return "state(redacted)" }

func (p *extProvider) path() string {
	if p.dir == "" {
		return ""
	}
	return filepath.Join(p.dir, p.file)
}

// load restores the state; a damaged or implausible file means no state.
func (p *extProvider) load(now time.Time) {
	path := p.path()
	if path == "" {
		return
	}
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) > 64<<10 {
		return
	}
	var st extState
	if json.Unmarshal(raw, &st) != nil {
		return
	}
	for _, t := range st.Flows {
		if at := time.Unix(t, 0); now.Sub(at) >= 0 && now.Sub(at) < time.Hour && len(p.flows) < 64 {
			p.flows = append(p.flows, at)
		}
	}
	if til := time.Unix(st.RefusedTil, 0); st.RefusedTil > 0 && til.After(now) && til.Sub(now) <= refusalBackoffMax {
		p.refusals, p.refusedTil = max(0, min(st.Refusals, 16)), til
	}
	until := time.Unix(st.Until, 0)
	life := time.Duration(st.Life) * time.Second
	if st.User == "" || st.Cred == "" || len(st.Relays) == 0 || len(st.Relays) > extMaxRelays || len(st.User) > 255 || len(st.Cred) > 255 ||
		life < extMinLife || life > extMaxLife || !now.Add(margin(life)).Before(until) || until.Sub(now) > extMaxLife {
		return
	}
	for _, r := range st.Relays {
		if _, err := links.TURNURL(r); err != nil {
			return
		}
	}
	c := Credentials{Relays: st.Relays, Username: st.User, Credential: st.Cred}
	if st.Expires > 0 {
		c.Expires = time.Unix(st.Expires, 0)
	}
	p.cached, p.until, p.life = &c, until, life
}

func (p *extProvider) save() {
	path := p.path()
	if path == "" {
		return
	}
	st := extState{Refusals: p.refusals}
	for _, t := range p.flows {
		st.Flows = append(st.Flows, t.Unix())
	}
	if !p.refusedTil.IsZero() {
		st.RefusedTil = p.refusedTil.Unix()
	}
	if c := p.cached; c != nil {
		st.Relays, st.User, st.Cred = c.Relays, c.Username, c.Credential
		if !c.Expires.IsZero() {
			st.Expires = c.Expires.Unix()
		}
		st.Until, st.Life = p.until.Unix(), int64(p.life/time.Second)
	}
	if raw, err := json.Marshal(st); err == nil {
		writePrivateFile(p.dir, path, raw)
	}
}
