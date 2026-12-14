package tunnel

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	links "github.com/mrgluek/passage-link/link"
)

// The service-guest provider runs a short script of HTTPS requests that a
// route carries in its provider settings: register an anonymous guest once,
// then for every fetch open a session and start a call to be handed relay
// credentials. The app ships the runner only. Addresses, keys, header values
// and the request bodies are all route data, so a change on the service's
// side is fixed by publishing a subscription, and nothing in the app names
// the service.
//
// Settings (Provider.Cfg): "reg1".."reg4" run once per guest, "call1".."call8"
// on every fetch; each is one JSON step. Every other key is a text variable
// for {name} placeholders. Built-in placeholders: {uuid} (new each time),
// {now} (Unix seconds) and {device} (a random identifier kept with the guest).
// "ua", "origin" and "referer" set those headers on every request;
// "relay_transport" ("auto", the default, "udp", "tcp" or "turns") keeps the
// scheme and transport the service offered, or forces one;
// "refuse_words" adds comma-separated words that mark a refusal.
//
// A step is {"method","url","kind":"json"|"form","body","header","take","check"}:
// take maps a variable name to a dotted path in the JSON reply (taken in
// register steps they are kept with the guest); check lists {"path","eq","need"}
// conditions. The call steps must take turn_user, turn_cred and turn_urls and
// may take turn_ttl (seconds).
const (
	guestMaxRegSteps  = 4
	guestMaxCallSteps = 8
	guestReplyLimit   = 1 << 20
	guestFloor        = 3 * time.Second // between two requests
	guestFlowsPerHour = 6
	// guestReregisterFloor is the least time between two registrations after
	// the service rejected a guest.
	guestReregisterFloor = 6 * time.Hour
	guestFilePrefix      = "relay-guest-"
)

type guestStep struct {
	Method string            `json:"method,omitempty"`
	URL    string            `json:"url"`
	Kind   string            `json:"kind,omitempty"`
	Body   map[string]any    `json:"body,omitempty"`
	Header map[string]string `json:"header,omitempty"`
	Take   map[string]string `json:"take,omitempty"`
	Check  []guestCheck      `json:"check,omitempty"`
	// Auth marks a step that authenticates the stored guest: a refusal or a
	// failed check there means the service does not know the guest (re-register).
	Auth bool `json:"auth,omitempty"`
}
type guestCheck struct {
	Path string `json:"path"`
	Eq   string `json:"eq"`
	Need bool   `json:"need,omitempty"`
}

// guestRecord is what is kept on disk between runs. Nothing prints it.
type guestRecord struct {
	Device     string            `json:"device"`
	Registered int64             `json:"registered,omitempty"` // Unix time; guests are replaced rarely
	Vars       map[string]string `json:"vars,omitempty"`
}

func (guestRecord) String() string   { return "guest(redacted)" }
func (guestRecord) GoString() string { return "guest(redacted)" }

type guestProvider struct {
	reg, call   []guestStep
	cfg         map[string]string
	refuseWords []string
	dir         string
	file        string // name of the guest file in dir; differs per provider entry
	client      *http.Client
	allowHTTP   bool // tests only
	floor       time.Duration
	now         func() time.Time
	sleep       func(context.Context, time.Duration) error

	mu     sync.Mutex // one flow at a time
	guest  *guestRecord
	loaded bool
	lastAt time.Time
	flows  []time.Time
}

var guestStepKey = regexp.MustCompile(`^(reg|call)[1-9]$`)
var guestTemplate = regexp.MustCompile(`\{([a-z0-9_]+)\}`)
var guestRequired = []string{"turn_user", "turn_cred", "turn_urls"}

func newGuestProvider(cfg map[string]string, opt TURNV2Options) (*guestProvider, error) {
	g := &guestProvider{cfg: map[string]string{}, dir: opt.Dir, floor: guestFloor, now: time.Now, sleep: sleepContext, file: guestFileName(cfg)}
	bad := &providerError{class: classConfig}
	parse := func(prefix string, limit int) ([]guestStep, error) {
		var steps []guestStep
		for i := 1; i <= limit; i++ {
			raw, ok := cfg[prefix+strconv.Itoa(i)]
			if !ok {
				break
			}
			var s guestStep
			d := json.NewDecoder(strings.NewReader(raw))
			d.DisallowUnknownFields()
			if err := d.Decode(&s); err != nil || s.URL == "" || (s.Kind != "" && s.Kind != "json" && s.Kind != "form") || (s.Method != "" && s.Method != "GET" && s.Method != "POST") {
				return nil, bad
			}
			steps = append(steps, s)
		}
		return steps, nil
	}
	var err error
	if g.reg, err = parse("reg", guestMaxRegSteps); err != nil {
		return nil, err
	}
	if g.call, err = parse("call", guestMaxCallSteps); err != nil || len(g.call) == 0 {
		return nil, bad
	}
	taken := map[string]bool{}
	for _, s := range g.call {
		for name := range s.Take {
			taken[name] = true
		}
	}
	for _, name := range guestRequired {
		if !taken[name] {
			return nil, bad
		}
	}
	for k, v := range cfg {
		switch {
		case guestStepKey.MatchString(k):
		case k == "refuse_words":
			for _, w := range strings.Split(v, ",") {
				if w = strings.ToLower(strings.TrimSpace(w)); w != "" {
					g.refuseWords = append(g.refuseWords, w)
				}
			}
		case k == "relay_transport":
			if v != "auto" && v != "udp" && v != "tcp" && v != "turns" {
				return nil, bad
			}
			g.cfg[k] = v
		default:
			g.cfg[k] = v
		}
	}
	g.client = guestClient()
	return g, nil
}

func (g *guestProvider) Kind() string { return "service-guest" }

// PublicRelaysOnly makes the allocations dial public addresses only, checked
// at connect time: the relay addresses come from a third party.
func (g *guestProvider) PublicRelaysOnly() bool { return !g.allowHTTP }

func sleepContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// guestClient never follows redirects or environment proxies and only dials
// public addresses: the addresses come from a route, which may be someone
// else's link.
func guestClient() *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	t.DialContext = (&net.Dialer{Timeout: 15 * time.Second, Control: publicOnlyControl}).DialContext
	return &http.Client{Transport: t, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// publicOnlyControl is a net.Dialer Control: it sees the address the dialer
// resolved, so a name that points at an inside address, now or after a DNS
// change, is refused at connect time.
func publicOnlyControl(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	if ip, err := netip.ParseAddr(host); err != nil || !publicAddr(ip) {
		return errors.New("address not allowed")
	}
	return nil
}

// notPublic lists ranges that are global unicast by the standard library's
// reckoning but never a public service: carrier-internal, benchmarking,
// documentation, translation prefixes (which wrap an IPv4 address) and
// reserved space.
var notPublic = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
		"64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "2002::/16", "fec0::/10", "fc00::/7", "::/8"} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// publicAddr reports whether ip may be dialed by a provider script.
func publicAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	for _, p := range notPublic {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// Fixed is false: the credentials come from a call and expire.
func (g *guestProvider) Fetch(ctx context.Context) (Credentials, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	flows := g.flows[:0]
	for _, t := range g.flows {
		if now.Sub(t) < time.Hour {
			flows = append(flows, t)
		}
	}
	g.flows = flows
	if len(g.flows) >= guestFlowsPerHour {
		return Credentials{}, &providerError{class: classPaced}
	}
	g.flows = append(g.flows, now)

	if !g.loaded {
		g.guest, g.loaded = g.loadGuest(), true
	}
	fresh := false
	if g.guest == nil {
		if err := g.register(ctx); err != nil {
			return Credentials{}, err
		}
		fresh = true
	}
	c, err := g.runCall(ctx)
	if err != nil && !fresh {
		// Only a step that authenticates the guest (marked "auth") can say the
		// service no longer knows it; a 5xx, a timeout or a changed reply is
		// not that. Even then a guest is replaced once per guestReregisterFloor.
		if class, _ := providerClassOf(err); class == classGuest {
			if age := now.Sub(time.Unix(g.guest.Registered, 0)); age < guestReregisterFloor {
				return Credentials{}, &providerError{step: "guest", class: classRejected}
			}
			g.forgetGuest()
			if err := g.register(ctx); err != nil {
				return Credentials{}, err
			}
			c, err = g.runCall(ctx)
		}
	}
	return c, err
}

func (g *guestProvider) register(ctx context.Context) error {
	device, err := newUUID()
	if err != nil {
		return &providerError{class: classConfig}
	}
	run := &guestRun{g: g, vars: map[string]string{"device": device}}
	if err := run.steps(ctx, g.reg, "reg"); err != nil {
		return err
	}
	rec := &guestRecord{Device: device, Registered: g.now().Unix(), Vars: map[string]string{}}
	for k, v := range run.vars {
		if k != "device" {
			rec.Vars[k] = v
		}
	}
	g.guest = rec
	g.saveGuest()
	return nil
}

func (g *guestProvider) runCall(ctx context.Context) (Credentials, error) {
	run := &guestRun{g: g, vars: map[string]string{"device": g.guest.Device}}
	for k, v := range g.guest.Vars {
		run.vars[k] = v
	}
	if err := run.steps(ctx, g.call, "call"); err != nil {
		return Credentials{}, err
	}
	return run.credentials(g.now())
}

// guestRun is one pass over a list of steps.
type guestRun struct {
	g    *guestProvider
	vars map[string]string
}

func (r *guestRun) steps(ctx context.Context, steps []guestStep, label string) error {
	for i, s := range steps {
		if err := r.step(ctx, s, label+strconv.Itoa(i+1)); err != nil {
			return err
		}
	}
	return nil
}

func (r *guestRun) expand(s string) (string, error) {
	var err error
	out := guestTemplate.ReplaceAllStringFunc(s, func(m string) string {
		name := m[1 : len(m)-1]
		switch name {
		case "uuid":
			v, e := newUUID()
			err = errors.Join(err, e)
			return v
		case "now":
			return strconv.FormatInt(r.g.now().Unix(), 10)
		}
		if v, ok := r.vars[name]; ok {
			return v
		}
		if v, ok := r.g.cfg[name]; ok {
			return v
		}
		err = errors.New("unknown variable")
		return m
	})
	return out, err
}

func (r *guestRun) expandValue(v any) (any, error) {
	switch v := v.(type) {
	case string:
		return r.expand(v)
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, x := range v {
			y, err := r.expandValue(x)
			if err != nil {
				return nil, err
			}
			out[k] = y
		}
		return out, nil
	case []any:
		out := make([]any, len(v))
		for i, x := range v {
			y, err := r.expandValue(x)
			if err != nil {
				return nil, err
			}
			out[i] = y
		}
		return out, nil
	}
	return v, nil
}

func (r *guestRun) step(ctx context.Context, s guestStep, label string) error {
	fail := func(c providerClass) error { return &providerError{step: label, class: c} }
	rejected := func() error { // the service answered and said no
		if s.Auth {
			return fail(classGuest)
		}
		return fail(classRejected)
	}
	target, err := r.expand(s.URL)
	if err != nil {
		return fail(classConfig)
	}
	u, err := url.Parse(target)
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "https" && !(r.g.allowHTTP && u.Scheme == "http")) {
		return fail(classConfig)
	}
	var body io.Reader
	contentType := ""
	if len(s.Body) > 0 {
		expanded, err := r.expandValue(s.Body)
		if err != nil {
			return fail(classConfig)
		}
		fields := expanded.(map[string]any)
		if s.Kind == "form" {
			form := url.Values{}
			for k, v := range fields {
				switch v := v.(type) {
				case string:
					form.Set(k, v)
				case map[string]any, []any:
					raw, _ := json.Marshal(v)
					form.Set(k, string(raw))
				default:
					form.Set(k, fmt.Sprint(v))
				}
			}
			body, contentType = strings.NewReader(form.Encode()), "application/x-www-form-urlencoded"
		} else {
			raw, _ := json.Marshal(fields)
			body, contentType = bytes.NewReader(raw), "application/json"
		}
	}
	method := s.Method
	if method == "" {
		method = http.MethodPost
	}
	if err := r.g.pace(ctx); err != nil {
		return fail(classNetwork)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return fail(classConfig)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for header, key := range map[string]string{"User-Agent": "ua", "Origin": "origin", "Referer": "referer"} {
		if v := r.g.cfg[key]; v != "" {
			req.Header.Set(header, v)
		}
	}
	for k, v := range s.Header {
		if v, err = r.expand(v); err != nil {
			return fail(classConfig)
		}
		req.Header.Set(k, v)
	}
	resp, err := r.g.client.Do(req)
	if err != nil {
		return fail(classNetwork) // the error text holds the address: never keep it
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, guestReplyLimit))
	if err != nil {
		return fail(classNetwork)
	}
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusForbidden || r.g.refusal(raw) {
		return fail(classRefused)
	}
	if resp.StatusCode >= 500 {
		return fail(classNetwork) // the service is down or confused; the guest is not at fault
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return rejected()
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var reply any
	if err := dec.Decode(&reply); err != nil {
		return fail(classRejected)
	}
	for _, c := range s.Check {
		v, ok := jsonPath(reply, c.Path)
		if !ok {
			if c.Need {
				return rejected()
			}
			continue
		}
		if text := jsonText(v); text != c.Eq {
			if text == "403" || text == "429" {
				return fail(classRefused)
			}
			return rejected()
		}
	}
	for name, path := range s.Take {
		v, ok := jsonPath(reply, path)
		if !ok {
			return rejected()
		}
		r.vars[name] = jsonText(v)
	}
	return nil
}

// refusal reports a reply that asks for a captcha or says to slow down.
func (g *guestProvider) refusal(body []byte) bool {
	lower := strings.ToLower(string(body))
	for _, w := range append([]string{"captcha", "too many requests", "rate limit"}, g.refuseWords...) {
		if strings.Contains(lower, w) {
			return true
		}
	}
	return false
}

// pace keeps a floor between two requests of this provider.
func (g *guestProvider) pace(ctx context.Context) error {
	if wait := g.floor - g.now().Sub(g.lastAt); wait > 0 && !g.lastAt.IsZero() {
		if err := g.sleep(ctx, wait); err != nil {
			return err
		}
	}
	g.lastAt = g.now()
	return nil
}

func jsonPath(v any, path string) (any, bool) {
	for _, part := range strings.Split(path, ".") {
		switch node := v.(type) {
		case map[string]any:
			x, ok := node[part]
			if !ok {
				return nil, false
			}
			v = x
		case []any:
			i, err := strconv.Atoi(part)
			if err != nil || i < 0 || i >= len(node) {
				return nil, false
			}
			v = node[i]
		default:
			return nil, false
		}
	}
	return v, v != nil
}

func jsonText(v any) string {
	switch v := v.(type) {
	case string:
		return v
	case json.Number:
		return v.String()
	case bool:
		return strconv.FormatBool(v)
	}
	raw, _ := json.Marshal(v)
	return string(raw)
}

// credentials turns the variables a call took into relay credentials.
func (r *guestRun) credentials(now time.Time) (Credentials, error) {
	bad := &providerError{step: "result", class: classRejected}
	c := Credentials{Username: r.vars["turn_user"], Credential: r.vars["turn_cred"]}
	if c.Username == "" || c.Credential == "" {
		return Credentials{}, bad
	}
	var urls []string
	if err := json.Unmarshal([]byte(r.vars["turn_urls"]), &urls); err != nil {
		urls = []string{r.vars["turn_urls"]}
	}
	seen := map[string]bool{}
	for _, raw := range urls {
		relay := guestRelay(raw, r.g.cfg["relay_transport"])
		if relay == "" || seen[relay] {
			continue
		}
		seen[relay] = true
		c.Relays = append(c.Relays, relay)
		if len(c.Relays) == 8 {
			break
		}
	}
	if len(c.Relays) == 0 {
		return Credentials{}, bad
	}
	if ttl, err := strconv.Atoi(r.vars["turn_ttl"]); err == nil && ttl > 0 {
		c.Expires = now.Add(time.Duration(ttl) * time.Second)
	}
	return c, nil
}

// guestRelay builds one relay URI from what the service offered. It keeps the
// offered scheme and transport when links.TURNURL accepts them; a value that
// does not parse falls back to plain UDP on the same host. mode is the
// "relay_transport" setting: "" or "auto" keeps the offer, "udp", "tcp" and
// "turns" force that transport. It returns "" for an unusable entry.
func guestRelay(raw, mode string) string {
	raw = strings.TrimSpace(raw)
	if i := strings.IndexByte(raw, ':'); i > 0 {
		switch strings.ToLower(raw[:i]) {
		case "turn", "turns":
			raw = strings.ToLower(raw[:i]) + raw[i:]
		}
	}
	scheme, query := "turn", ""
	addr, q, _ := strings.Cut(raw, "?")
	for _, prefix := range []string{"turns:", "turn:"} {
		if strings.HasPrefix(addr, prefix) {
			scheme, addr = strings.TrimSuffix(prefix, ":"), strings.TrimPrefix(addr[len(prefix):], "//")
			break
		}
	}
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return ""
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		port := "3478"
		if scheme == "turns" {
			port = "443"
		}
		addr = net.JoinHostPort(strings.Trim(addr, "[]"), port)
	}
	offered := scheme + ":" + addr
	if q != "" {
		offered += "?" + q
	}
	if _, err := links.TURNURL(offered); err == nil {
		query = q
	} else {
		scheme, query = "turn", ""
	}
	host, port, _ := net.SplitHostPort(addr)
	switch mode {
	case "udp":
		scheme, query = "turn", ""
	case "tcp":
		scheme, query = "turn", "transport=tcp"
	case "turns":
		if scheme != "turns" {
			port = "443"
		}
		scheme, query = "turns", ""
	}
	relay := scheme + ":" + net.JoinHostPort(host, port)
	if query != "" {
		relay += "?" + query
	}
	if _, err := links.TURNURL(relay); err != nil {
		return ""
	}
	return relay
}

func newUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}

// The guest is one small file in the private directory, readable by the
// owner only. Without a directory it lives in memory for this run.
func (g *guestProvider) path() string {
	if g.dir == "" {
		return ""
	}
	return filepath.Join(g.dir, g.file)
}

func (g *guestProvider) loadGuest() *guestRecord {
	p := g.path()
	if p == "" {
		return nil
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	var rec guestRecord
	if json.Unmarshal(raw, &rec) != nil || rec.Device == "" {
		return nil // a damaged file means no guest
	}
	return &rec
}

func (g *guestProvider) saveGuest() {
	p := g.path()
	if p == "" || g.guest == nil {
		return
	}
	raw, err := json.Marshal(g.guest)
	if err != nil || os.MkdirAll(g.dir, 0o700) != nil {
		return
	}
	tmp := p + ".tmp"
	if os.WriteFile(tmp, raw, 0o600) != nil {
		return
	}
	os.Chmod(tmp, 0o600)
	if os.Rename(tmp, p) != nil {
		os.Remove(tmp)
	}
}

func (g *guestProvider) forgetGuest() {
	g.guest = nil
	if p := g.path(); p != "" {
		os.Remove(p)
	}
}

// guestFileName names a provider entry's guest file after its settings, so
// two entries never share a guest and a reordered list keeps each guest.
func guestFileName(cfg map[string]string) string {
	// Only what identifies the guest: its registration steps and "guest_id".
	// Changing a header or a call step in a subscription keeps the guest.
	h := sha256.New()
	for _, k := range []string{"guest_id", "reg1", "reg2", "reg3", "reg4"} {
		fmt.Fprintf(h, "%d:%s=%d:%s;", len(k), k, len(cfg[k]), cfg[k])
	}
	return guestFilePrefix + hex.EncodeToString(h.Sum(nil)[:6]) + ".json"
}
