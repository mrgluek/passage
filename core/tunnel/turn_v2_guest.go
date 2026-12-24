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
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	links "github.com/mrgluek/passage-link/link"
)

// The service-guest provider runs a short script of HTTPS requests that a
// route carries in its provider settings: register an anonymous guest once,
// then for every fetch open a session and start a call to be handed relay
// credentials. The app ships the runner only: addresses, header values and
// request bodies are route data, passed through as written.
//
// Settings (Provider.Cfg): "reg1".."reg4" run once per guest, "call1".."call8"
// on every fetch; each is one JSON step. Every other key is a text variable
// for {name} placeholders. Built-in placeholders: {uuid} (new each time),
// {now} (Unix seconds) and {device} (a random identifier kept with the guest).
// "ua", "origin" and "referer" set those headers on every request, and
// "headers" (a JSON object, see parseRouteHeaders) adds a few more;
// "relay_transport" ("auto", the default, "udp", "tcp" or "turns") keeps the
// scheme and transport the service offered, or forces one;
// "refuse_words" adds comma-separated words that mark a refusal; "error_code"
// is a dotted path to a numeric code in a failed reply, shown in reports.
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
	guestMinLife         = 90 * time.Second
	guestMaxLife         = 48 * time.Hour
	// guestRegisterFloor is the least time between two registration attempts
	// after a failed one; it doubles with each further failure.
	guestRegisterFloor = 30 * time.Minute
	// guestNetFloor and guestNetCeil bound the wait after registration
	// attempts that got no reply at all: it doubles from the floor.
	guestNetFloor = 5 * time.Minute
	guestNetCeil  = 30 * time.Minute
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
	codePath    string      // the route's "error_code" setting
	headers     http.Header // the route's "headers" setting
	dir         string
	file        string // name of the guest file in dir; see guestFileName
	client      *http.Client
	allowHTTP   bool // tests only
	floor       time.Duration
	now         func() time.Time
	sleep       func(context.Context, time.Duration) error
	netKey      string    // short key of the network the route was built on
	born        time.Time // when it was built

	// reached: the flow under way got a connection to the service.
	reached atomic.Bool

	*guestShare
}

// guestShare is the guest and its pacing, common to the provider entries that
// use one guest file: one flow at a time, one hourly cap and one registration
// backoff, whichever route asks.
type guestShare struct {
	// flow holds a value while a flow runs; it guards the fields down to seenMu.
	flow  chan struct{}
	stale atomic.Bool // another entry attached: read the files again

	guest    *guestRecord
	loaded   bool
	lastAt   time.Time
	flows    []time.Time
	regAt    time.Time // last registration attempt the service answered
	regFails int       // failed attempts in a row where the service answered
	// regNetFails counts failed attempts in a row that got no reply, the last
	// at regNetAt; a change of network clears it.
	regNetFails int
	regNetAt    time.Time
	network     string // short key of the network the state belongs to

	seenMu sync.Mutex // never held during a request
	seen   guestSeen
}

// guestSeen is what a report reads while a flow may be running.
type guestSeen struct {
	loaded     bool
	registered int64 // of the guest held; 0 without one
	flows      []time.Time
	okAt       time.Time // last flow that gave credentials
	rejectAt   time.Time // first rejection since then
	netAt      time.Time // last change of network noticed
}

// guestShares hands out one guestShare for each guest file.
type guestShares struct {
	mu sync.Mutex
	m  map[string]*guestShare
}

// fileGuests covers the guests kept on disk: a router that is restarted waits
// for a flow its predecessor has not finished.
var fileGuests = &guestShares{}

// attach makes g use the share of its guest file, as the first entry made it.
func (s *guestShares) attach(g *guestProvider) {
	key := g.file
	if g.dir != "" {
		key = filepath.Join(g.dir, g.file)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if have := s.m[key]; have != nil {
		have.stale.Store(true)
		g.guestShare = have
		return
	}
	if s.m == nil {
		s.m = map[string]*guestShare{}
	}
	s.m[key] = g.guestShare
}

var guestStepKey = regexp.MustCompile(`^(reg|call)[1-9]$`)
var guestTemplate = regexp.MustCompile(`\{([a-z0-9_]+)\}`)
var guestRequired = []string{"turn_user", "turn_cred", "turn_urls"}

func newGuestProvider(cfg map[string]string, opt TURNV2Options) (*guestProvider, error) {
	network := opt.Network[:min(len(opt.Network), 8)]
	g := &guestProvider{cfg: map[string]string{}, dir: opt.Dir, netKey: network, born: time.Now(), floor: guestFloor, now: time.Now, sleep: sleepContext, file: guestFileName(cfg),
		guestShare: &guestShare{flow: make(chan struct{}, 1), network: network}}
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
		case k == "error_code":
			g.codePath = v
		case k == "headers":
			h, ok := parseRouteHeaders(v)
			if !ok {
				return nil, bad
			}
			g.headers = h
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

// CredWait is how long a caller may wait for a cold flow: a registration and
// a call, every request paced, plus a margin.
func (g *guestProvider) CredWait() time.Duration {
	return time.Duration(len(g.reg)+len(g.call))*g.floor + 25*time.Second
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
	// Prefix.Contains is false for an address with a zone, so a zone would
	// slip past notPublic. No public address needs one.
	if ip.Zone() != "" {
		return false
	}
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
func (g *guestProvider) Fetch(ctx context.Context) (cred Credentials, err error) {
	gaveUp := &providerError{class: classNetwork, cancelled: true}
	select {
	case g.flow <- struct{}{}:
		defer func() { <-g.flow }()
	case <-ctx.Done():
		return Credentials{}, gaveUp
	}
	if stopped(ctx) {
		return Credentials{}, gaveUp // the route closed while it waited
	}
	now := g.now()
	g.open(now)
	if g.guest == nil && g.registerPaced(now) {
		return Credentials{}, &providerError{step: "reg", class: classPaced} // not a flow: nothing was asked
	}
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
	g.saveState()
	g.reached.Store(false)
	defer func() {
		g.noteResult(err)
		g.settleFlow()
		g.saveState()
	}()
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
		var pe *providerError
		if errors.As(err, &pe) && pe.class == classGuest {
			if age := now.Sub(time.Unix(g.guest.Registered, 0)); age < guestReregisterFloor {
				kept := *pe
				kept.class, kept.kept = classRejected, true
				return Credentials{}, &kept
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

// open reads the guest and the pacing before the first flow, and again after
// another entry attached to the file, as a new router would.
func (g *guestProvider) open(now time.Time) {
	again := g.stale.Swap(false) && g.dir != ""
	if g.loaded && !again {
		return
	}
	g.flows, g.regAt, g.regFails, g.regNetFails, g.regNetAt = nil, time.Time{}, 0, 0, time.Time{}
	g.network = g.netKey
	g.seenMu.Lock()
	if again {
		g.seen.okAt, g.seen.rejectAt = time.Time{}, time.Time{} // the file has them
	}
	g.seenMu.Unlock()
	g.guest, g.loaded = g.loadGuest(), true
	g.loadState(now)
	g.publish()
}

// publish copies what a report reads. The caller holds flow.
func (g *guestProvider) publish() {
	g.seenMu.Lock()
	defer g.seenMu.Unlock()
	g.seen.loaded = g.loaded
	g.seen.flows = append(g.seen.flows[:0], g.flows...)
	g.seen.registered = 0
	if g.guest != nil {
		g.seen.registered = g.guest.Registered
	}
}

// noteResult keeps the times of the last success and of the first rejection
// since it.
func (g *guestProvider) noteResult(err error) {
	now := g.now()
	class, _ := providerClassOf(err)
	g.seenMu.Lock()
	defer g.seenMu.Unlock()
	switch {
	case err == nil:
		g.seen.okAt, g.seen.rejectAt = now, time.Time{}
	case (class == classRejected || class == classGuest) && g.seen.rejectAt.IsZero():
		g.seen.rejectAt = now
	}
}

// noteNetworkChange records a change of network the host reported.
func (g *guestProvider) noteNetworkChange() {
	now := g.now()
	g.seenMu.Lock()
	g.seen.netAt = now
	g.seenMu.Unlock()
}

// guestAgeBucket is how old the stored guest is, in coarse steps.
func guestAgeBucket(age time.Duration) string {
	switch {
	case age < 30*time.Minute:
		return "under 30 min"
	case age < 2*time.Hour:
		return "30 min-2 h"
	case age < guestReregisterFloor:
		return "2-6 h"
	case age < 24*time.Hour:
		return "6-24 h"
	}
	return "over 24 h"
}

// report adds the guest's counters to s: numbers and fixed words only.
func (g *guestProvider) report(s *TURNProviderStats) {
	now := g.now()
	g.seenMu.Lock()
	defer g.seenMu.Unlock()
	v := &g.seen
	if !v.loaded {
		return
	}
	n := 0
	for _, t := range v.flows {
		if now.Sub(t) < time.Hour {
			n++
		}
	}
	s.Flows1h = &n
	if v.registered > 0 {
		s.GuestAge = guestAgeBucket(now.Sub(time.Unix(v.registered, 0)))
	}
	if !v.okAt.IsZero() {
		age := max(0, int(now.Sub(v.okAt).Seconds()))
		s.LastOKAgeS = &age
	}
	if !v.rejectAt.IsZero() && !v.netAt.IsZero() {
		d := int(v.netAt.Sub(v.rejectAt).Seconds())
		s.NetChangeAfterRejectS = &d
	}
}

// settleFlow gives back the hourly slot of a flow that never connected to the
// service: the cap is there to spare the service, and a network outage must
// not use it up. The caller's backoff spaces such attempts.
func (g *guestProvider) settleFlow() {
	if g.reached.Load() || len(g.flows) == 0 {
		return
	}
	g.flows = g.flows[:len(g.flows)-1]
}

// registerPaced reports a registration that must wait: attempts are spaced
// after a failed one, by a floor that grows with each failure.
func (g *guestProvider) registerPaced(now time.Time) bool {
	return now.Before(g.registerNext())
}

// registerNext is the earliest time of the next registration attempt: the
// later of the service floor and the network floor, each from its own attempt.
func (g *guestProvider) registerNext() time.Time {
	var next time.Time
	if g.regFails > 0 {
		next = g.regAt.Add(min(guestRegisterFloor<<min(g.regFails-1, 4), guestReregisterFloor))
	}
	if g.regNetFails > 0 {
		if n := g.regNetAt.Add(min(guestNetFloor<<min(g.regNetFails-1, 4), guestNetCeil)); n.After(next) {
			next = n
		}
	}
	return next
}

// paced says what keeps the provider from asking now, and until when. It
// returns at once, with nothing, while a flow holds the provider.
func (g *guestProvider) paced(now time.Time) (string, time.Time) {
	select {
	case g.flow <- struct{}{}:
		defer func() { <-g.flow }()
	default:
		return "", time.Time{}
	}
	if !g.loaded {
		return "", time.Time{}
	}
	if g.guest == nil {
		if next := g.registerNext(); now.Before(next) {
			return "registration", next
		}
	}
	var oldest time.Time
	n := 0
	for _, t := range g.flows {
		if now.Sub(t) < time.Hour {
			n++
			if oldest.IsZero() || t.Before(oldest) {
				oldest = t
			}
		}
	}
	if n >= guestFlowsPerHour {
		return "flows", oldest.Add(time.Hour)
	}
	return "", time.Time{}
}

func (g *guestProvider) register(ctx context.Context) error {
	// Attempts are spaced whatever their outcome: a registration that fails
	// half way would otherwise repeat on every flow.
	now := g.now()
	if g.registerPaced(now) {
		return &providerError{step: "reg", class: classPaced}
	}
	device, err := newUUID()
	if err != nil {
		return &providerError{class: classConfig}
	}
	run := &guestRun{g: g, vars: map[string]string{"device": device}}
	if err := run.steps(ctx, g.reg, "reg"); err != nil {
		var pe *providerError
		switch {
		case errors.As(err, &pe) && pe.cancelled:
			// stopped by the caller: not an attempt
		case errors.As(err, &pe) && pe.transport:
			g.regNetAt, g.regNetFails = now, min(g.regNetFails+1, 16)
		default:
			g.regAt = now
			g.regFails++
			g.regNetFails = 0 // the service answered, so the network works
		}
		g.saveState()
		return err
	}
	g.regAt, g.regFails, g.regNetFails = now, 0, 0
	rec := &guestRecord{Device: device, Registered: g.now().Unix(), Vars: map[string]string{}}
	for k, v := range run.vars {
		if k != "device" {
			rec.Vars[k] = v
		}
	}
	g.guest = rec
	g.saveGuest()
	g.saveState()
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
		return &providerError{step: label, class: classNetwork, cancelled: true}
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return fail(classConfig)
	}
	req.Header = defaultHeaders("cors", r.g.cfg["origin"], u)
	for k, v := range r.g.headers {
		req.Header[k] = v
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
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) { r.g.reached.Store(true) },
	}))
	resp, err := r.g.client.Do(req)
	if err != nil {
		// A kept connection that no longer answers must not serve the next flow.
		r.g.client.CloseIdleConnections()
		// The error text holds the address: never keep it.
		return &providerError{step: label, class: classNetwork, transport: !stopped(ctx), cancelled: stopped(ctx)}
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, guestReplyLimit))
	if err != nil {
		return &providerError{step: label, class: classNetwork, status: resp.StatusCode, transport: !stopped(ctx), cancelled: stopped(ctx)}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var reply any
	isJSON := dec.Decode(&reply) == nil
	// detail adds to a failure what a report may keep of the reply: the status,
	// a fixed word, and a number from the route's own path.
	detail := func(e error, word string) error {
		var pe *providerError
		if errors.As(e, &pe) {
			pe.status, pe.reply = resp.StatusCode, word
			if !isJSON {
				pe.reply = "not_json"
			} else if r.g.codePath != "" {
				pe.code, pe.hasCode = errorCode(reply, r.g.codePath)
			}
		}
		return e
	}
	ok2xx := resp.StatusCode >= 200 && resp.StatusCode <= 299
	// The built-in words are read in an error reply or a reply that lacks what
	// the step needs: a successful reply may contain them as a field name.
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusForbidden || r.g.refusal(raw, !ok2xx) {
		return detail(fail(classRefused), "")
	}
	denied := func() error {
		if r.g.refusal(raw, true) {
			return fail(classRefused)
		}
		return rejected()
	}
	if resp.StatusCode >= 500 {
		return detail(fail(classNetwork), "") // the service is down or confused; the guest is not at fault
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return detail(rejected(), "")
	}
	if !isJSON {
		return detail(fail(classRejected), "")
	}
	for _, c := range s.Check {
		v, ok := jsonPath(reply, c.Path)
		if !ok {
			if c.Need {
				return detail(denied(), "missing_field")
			}
			continue
		}
		if text := jsonText(v); text != c.Eq {
			if text == "403" || text == "429" {
				return detail(fail(classRefused), "wrong_value")
			}
			return detail(denied(), "wrong_value")
		}
	}
	for name, path := range s.Take {
		v, ok := jsonPath(reply, path)
		if !ok {
			return detail(denied(), "missing_field")
		}
		r.vars[name] = jsonText(v)
	}
	return nil
}

// refusal reports a reply that says to slow down or asks for a challenge.
// The route's own words always count; the built-in ones only when builtin.
func (g *guestProvider) refusal(body []byte, builtin bool) bool {
	lower := strings.ToLower(string(body))
	words := g.refuseWords
	if builtin {
		words = append([]string{"captcha", "too many requests", "rate limit"}, words...)
	}
	for _, w := range words {
		if strings.Contains(lower, w) {
			return true
		}
	}
	return false
}

// pace keeps a floor between two requests of this provider.
// stopped reports a context the caller cancelled; a deadline is a reply that
// never came.
func stopped(ctx context.Context) bool { return errors.Is(ctx.Err(), context.Canceled) }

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

// errorCode reads a short whole number at path, and nothing else: a longer
// one could name an account.
func errorCode(reply any, path string) (int, bool) {
	v, _ := jsonPath(reply, path)
	text := ""
	switch v := v.(type) {
	case json.Number:
		text = v.String()
	case string:
		text = v
	}
	n, err := strconv.Atoi(text)
	if err != nil || n < -999999 || n > 999999 {
		return 0, false
	}
	return n, true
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
	if ttl, err := strconv.ParseInt(r.vars["turn_ttl"], 10, 64); err == nil && ttl > 0 {
		// Bounded before the multiplication: a lifetime of seconds would be
		// asked for again at once, and a huge one overflows.
		if ttl < int64(guestMinLife/time.Second) {
			return Credentials{}, bad
		}
		c.Expires = now.Add(time.Duration(min(ttl, int64(guestMaxLife/time.Second))) * time.Second)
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
	if raw, err := json.Marshal(g.guest); err == nil {
		writePrivateFile(g.dir, p, raw)
	}
}

// writePrivateFile writes raw to path (inside dir) as a 0600 file by atomic
// rename, creating dir with mode 0700; a failure leaves the old file.
func writePrivateFile(dir, path string, raw []byte) {
	if os.MkdirAll(dir, 0o700) != nil {
		return
	}
	// A name of its own: two writers of one path must not share a temporary file.
	f, err := os.CreateTemp(dir, filepath.Base(path)+".*.tmp")
	if err != nil {
		return
	}
	tmp := f.Name()
	_, err = f.Write(raw)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil || os.Chmod(tmp, 0o600) != nil || os.Rename(tmp, path) != nil {
		os.Remove(tmp)
	}
}

// guestState is what pacing keeps across restarts: the flow times of the last
// hour and the registration attempts. It holds no identifier or secret.
type guestState struct {
	Flows    []int64 `json:"flows,omitempty"`
	RegAt    int64   `json:"reg_at,omitempty"`
	RegFails int     `json:"reg_fails,omitempty"`
	// RegNetFails and Net: attempts that got no reply, and the network they
	// were made on (a short hash).
	RegNetFails int    `json:"reg_net_fails,omitempty"`
	RegNetAt    int64  `json:"reg_net_at,omitempty"`
	Net         string `json:"net,omitempty"`
	// For reports: the last success, the first rejection since it and the last
	// change of network.
	OKAt     int64 `json:"ok_at,omitempty"`
	RejectAt int64 `json:"reject_at,omitempty"`
	NetAt    int64 `json:"net_at,omitempty"`
}

// unixPast is the time of a saved stamp; zero when there is none or it lies
// ahead of now.
func unixPast(sec int64, now time.Time) time.Time {
	if at := time.Unix(sec, 0); sec > 0 && !at.After(now) {
		return at
	}
	return time.Time{}
}

func (g *guestProvider) statePath() string {
	if p := g.path(); p != "" {
		return strings.TrimSuffix(p, ".json") + ".state.json"
	}
	return ""
}

func (g *guestProvider) loadState(now time.Time) {
	p := g.statePath()
	if p == "" {
		return
	}
	raw, err := os.ReadFile(p)
	if err != nil || len(raw) > 16<<10 {
		return
	}
	var st guestState
	if json.Unmarshal(raw, &st) != nil {
		return
	}
	g.seenMu.Lock()
	g.seen.okAt, g.seen.rejectAt = unixPast(st.OKAt, now), unixPast(st.RejectAt, now)
	netAt := unixPast(st.NetAt, now)
	if g.network != "" && st.Net != "" && st.Net != g.network {
		netAt = g.born // the router started on another network
	}
	if netAt.After(g.seen.netAt) {
		g.seen.netAt = netAt
	}
	g.seenMu.Unlock()
	for _, t := range st.Flows {
		if at := time.Unix(t, 0); now.Sub(at) >= 0 && now.Sub(at) < time.Hour && len(g.flows) < 64 {
			g.flows = append(g.flows, at)
		}
	}
	if at := time.Unix(st.RegAt, 0); st.RegAt > 0 && !at.After(now) {
		g.regAt, g.regFails = at, max(0, min(st.RegFails, 16))
	}
	if st.RegNetAt == 0 {
		st.RegNetAt = st.RegAt // a file from before reg_net_at
	}
	if at := time.Unix(st.RegNetAt, 0); st.RegNetAt > 0 && !at.After(now) {
		g.regNetAt, g.regNetFails = at, max(0, min(st.RegNetFails, 16))
		if g.network != "" && st.Net != "" && st.Net != g.network {
			g.regNetFails = 0 // another network: the old no-reply count says nothing
		}
	}
}

func (g *guestProvider) saveState() {
	g.publish()
	p := g.statePath()
	if p == "" {
		return
	}
	st := guestState{RegFails: g.regFails, RegNetFails: g.regNetFails, Net: g.network}
	for _, t := range g.flows {
		st.Flows = append(st.Flows, t.Unix())
	}
	if !g.regAt.IsZero() {
		st.RegAt = g.regAt.Unix()
	}
	if g.regNetFails > 0 {
		st.RegNetAt = g.regNetAt.Unix()
	}
	g.seenMu.Lock()
	for _, x := range []struct {
		to *int64
		at time.Time
	}{{&st.OKAt, g.seen.okAt}, {&st.RejectAt, g.seen.rejectAt}, {&st.NetAt, g.seen.netAt}} {
		if !x.at.IsZero() {
			*x.to = x.at.Unix()
		}
	}
	g.seenMu.Unlock()
	if raw, err := json.Marshal(st); err == nil {
		writePrivateFile(g.dir, p, raw)
	}
}

func (g *guestProvider) forgetGuest() {
	g.guest = nil
	g.publish()
	if p := g.path(); p != "" {
		os.Remove(p)
	}
}

// guestFileName names a provider entry's guest file after its settings, so
// entries of different services never share a guest and a reordered list keeps
// each guest. Entries with the same file share a guestShare.
func guestFileName(cfg map[string]string) string {
	// Only what identifies the guest: its registration steps and "guest_id".
	// Changing a header or a call step in a subscription keeps the guest.
	h := sha256.New()
	keys := []string{"guest_id", "reg1", "reg2", "reg3", "reg4"}
	identified := false
	for _, k := range keys {
		identified = identified || cfg[k] != ""
	}
	if !identified {
		// Nothing registers a guest: the call steps are all that tells entries
		// of different services apart.
		for i := 1; i <= guestMaxCallSteps; i++ {
			keys = append(keys, fmt.Sprintf("call%d", i))
		}
	}
	for _, k := range keys {
		fmt.Fprintf(h, "%d:%s=%d:%s;", len(k), k, len(cfg[k]), cfg[k])
	}
	return guestFilePrefix + hex.EncodeToString(h.Sum(nil)[:6]) + ".json"
}
