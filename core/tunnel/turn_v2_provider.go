package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"slices"
	"sync"
	"time"

	links "github.com/mrgluek/passage-link/link"
)

// Credentials are what a TURN allocation needs. They are secret: every
// formatting verb prints a fixed text, so a stray %v in a log line, a status
// field or a panic message cannot leak them.
type Credentials struct {
	Relays     []string // turn: URIs, in offer order
	Username   string
	Credential string
	Expires    time.Time // zero means unknown
}

const redacted = "credentials(redacted)"

func (Credentials) String() string               { return redacted }
func (Credentials) GoString() string             { return redacted }
func (Credentials) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }
func (Credentials) LogValue() slog.Value         { return slog.StringValue(redacted) }
func (Credentials) Format(f fmt.State, _ rune)   { io.WriteString(f, redacted) }

// Provider hands out relay credentials. Fetch may call a network service and
// is paced by its implementation; callers go through a credManager, which
// makes concurrent callers share one fetch.
type Provider interface {
	// Kind is a neutral label for diagnostics.
	Kind() string
	Fetch(ctx context.Context) (Credentials, error)
}

// invalidator is implemented by providers that cache: the relay rejected what
// they handed out, so the next Fetch must not serve it again.
type invalidator interface{ Invalidate() }

// credWaiter is implemented by providers whose first fetch takes long; the
// wait for credentials follows it.
type credWaiter interface{ CredWait() time.Duration }

// relayFilter is implemented by providers whose relay addresses come from a
// third party: the allocation must dial public addresses only, checked when
// the connection is made.
type relayFilter interface{ PublicRelaysOnly() bool }

// fixedProvider is implemented by providers whose credentials never expire.
type fixedProvider interface{ Fixed() bool }

// providerClass says why a fetch failed, without any detail from the service.
type providerClass int

const (
	classNetwork  providerClass = iota // no usable answer: timeout, refused connection, bad TLS
	classRejected                      // the service answered and said no or sent nothing usable
	classRefused                       // a refusal such as a rate limit: stop for a while
	classPaced                         // our own pacing declined to ask
	classConfig                        // the route's provider settings cannot work
	classGuest                         // the service does not know the stored guest
)

var providerClassText = map[providerClass]string{classNetwork: "network", classRejected: "rejected", classRefused: "refused", classPaced: "paced", classConfig: "config", classGuest: "rejected"}

// providerError carries a step label and a class, never a URL or a body.
type providerError struct {
	step  string
	class providerClass
	// transport marks a request that got no HTTP reply; cancelled marks one
	// stopped by the caller. Neither says anything about the service.
	transport, cancelled bool
	// For reports only: the HTTP status, a fixed word about the reply, a number
	// from the route's "error_code" path, and whether a rejected guest was kept.
	status  int
	reply   string
	code    int
	hasCode bool
	kept    bool
}

func (e *providerError) Error() string {
	if e.step == "" {
		return "provider " + providerClassText[e.class]
	}
	return "provider " + providerClassText[e.class] + " at " + e.step
}
func providerClassOf(err error) (providerClass, bool) {
	var pe *providerError
	if errors.As(err, &pe) {
		return pe.class, true
	}
	return 0, false
}

// staticProvider serves fixed credentials from the route (turn-v1's mode).
type staticProvider struct {
	relays             []string
	username, password string
}

func (p *staticProvider) Kind() string { return "static" }
func (p *staticProvider) Fixed() bool  { return true }
func (p *staticProvider) Fetch(context.Context) (Credentials, error) {
	return Credentials{Relays: p.relays, Username: p.username, Credential: p.password}, nil
}

// secretProvider derives credentials from a shared secret, as coturn does.
type secretProvider struct {
	relays []string
	secret string
	now    func() time.Time
}

func (p *secretProvider) Kind() string { return "secret" }
func (p *secretProvider) Fetch(context.Context) (Credentials, error) {
	now := time.Now
	if p.now != nil {
		now = p.now
	}
	expires := now().Add(time.Hour)
	u, c := turnSecretCredentials(p.secret, expires)
	return Credentials{Relays: p.relays, Username: u, Credential: c, Expires: expires}, nil
}

// Credential lifetime rules.
const (
	credRefetchAge    = 50 * time.Minute // new credentials this old, so a long session does not die all at once
	credExpiryMargin  = 2 * time.Minute
	credRefetchSpace  = 10 * time.Minute // at most one proactive fetch in this time
	refusalBackoffMin = time.Minute
	refusalBackoffMax = 30 * time.Minute
	errorBackoffMin   = 15 * time.Second
	errorBackoffMax   = 5 * time.Minute
)

// credManager caches a provider's credentials, lets concurrent callers share
// one fetch, and backs off after a failure: a refusal for 1 to 30 minutes,
// never retried in a loop.
type credManager struct {
	p     Provider
	now   func() time.Time
	log   func(string)
	label string          // prefix of status lines: "relay provider", or with a number when a route has several
	base  context.Context // fetches stop with it (the route's life); nil means they run to their timeout

	mu       sync.Mutex
	cur      *Credentials
	fetched  time.Time
	stale    bool      // the relay rejected cur
	attempt  time.Time // last fetch start
	flight   *credFlight
	outcome  string // none, ok, refused, error, paced
	failures int
	until    time.Time // no fetch before this
	lastErr  error
	fault    providerFault // the last error, kept after a success
	gen      int           // successful fetches so far
}
type credFlight struct {
	done chan struct{}
	cred Credentials
	gen  int
	err  error
}

// wait is how long a caller may wait for credentials.
func (m *credManager) credWait() time.Duration {
	if w, ok := m.p.(credWaiter); ok {
		return max(turnV2CredWait, w.CredWait())
	}
	return turnV2CredWait
}

func newCredManager(p Provider, log func(string)) *credManager {
	return &credManager{p: p, now: time.Now, log: log, outcome: "none", label: "relay provider"}
}

func (m *credManager) say(s string) {
	if m.log != nil {
		m.log(s)
	}
}

func (m *credManager) due(now time.Time) bool {
	if m.cur == nil || m.stale {
		return true
	}
	if f, ok := m.p.(fixedProvider); ok && f.Fixed() {
		return false
	}
	if !m.cur.Expires.IsZero() && !now.Before(m.cur.Expires) {
		return true // never keep serving what has expired
	}
	if !m.cur.Expires.IsZero() && !now.Before(m.cur.Expires.Add(-m.margin())) && now.Sub(m.attempt) >= time.Minute {
		return true // a short lifetime from the provider beats the fixed age
	}
	return now.Sub(m.fetched) >= credRefetchAge && now.Sub(m.attempt) >= credRefetchSpace
}

// margin is how long before expiry new credentials are wanted: the fixed
// margin, or a third of the lifetime when that is shorter, so a short lifetime
// is not spent before the first attempt.
func (m *credManager) margin() time.Duration {
	if life := m.cur.Expires.Sub(m.fetched); life > 0 {
		return min(credExpiryMargin, life/3)
	}
	return credExpiryMargin
}

// Gen is the generation of the current credentials.
func (m *credManager) Gen() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.gen
}

// Get returns usable credentials without waiting while the cached ones still
// work: a refresh then runs in the background. It waits for a fetch only when
// there are none, or they were rejected or have expired.
func (m *credManager) Get(ctx context.Context) (Credentials, int, error) {
	return m.get(ctx, false)
}

// Renew is Get for upkeep that is in no hurry: it waits for a due fetch, so
// the new credentials are used at once. A failed one keeps the cached ones.
func (m *credManager) Renew(ctx context.Context) (Credentials, int, error) {
	return m.get(ctx, true)
}

func (m *credManager) get(ctx context.Context, wait bool) (Credentials, int, error) {
	m.mu.Lock()
	now := m.now()
	if !m.due(now) {
		c, gen := *m.cur, m.gen
		m.mu.Unlock()
		return c, gen, nil
	}
	// cached is set when the caller need not wait for the fetch.
	var cached *Credentials
	gen := m.gen
	if !wait && m.usableLocked(now) {
		c := *m.cur
		cached = &c
	}
	if f := m.flight; f != nil {
		m.mu.Unlock()
		if cached != nil {
			return *cached, gen, nil
		}
		return m.wait(ctx, f)
	}
	if now.Before(m.until) {
		err := m.lastErr
		have := m.usableLocked(now)
		var c Credentials
		if have {
			c = *m.cur
		}
		m.mu.Unlock()
		if have {
			return c, gen, nil
		}
		return Credentials{}, 0, err
	}
	f := &credFlight{done: make(chan struct{})}
	m.flight = f
	m.attempt = now
	m.mu.Unlock()
	go m.fetch(f)
	if cached != nil {
		return *cached, gen, nil
	}
	return m.wait(ctx, f)
}

// usableLocked reports whether the cached credentials may still be handed
// out: not rejected and not past their expiry.
func (m *credManager) usableLocked(now time.Time) bool {
	return m.cur != nil && !m.stale && (m.cur.Expires.IsZero() || now.Before(m.cur.Expires))
}

func (m *credManager) wait(ctx context.Context, f *credFlight) (Credentials, int, error) {
	select {
	case <-f.done:
		if f.err != nil {
			// A failed proactive fetch is not fatal while the old credentials still work.
			m.mu.Lock()
			have := m.usableLocked(m.now())
			var c Credentials
			gen := m.gen
			if have {
				c = *m.cur
			}
			m.mu.Unlock()
			if have {
				return c, gen, nil
			}
			return Credentials{}, 0, f.err
		}
		return f.cred, f.gen, nil
	case <-ctx.Done():
		return Credentials{}, 0, ctx.Err()
	}
}

func (m *credManager) fetch(f *credFlight) {
	// The fetch outlives the caller that started it: others may be waiting, and
	// the provider's pacing makes a cancelled half-flow worse than a finished one.
	parent := m.base
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Minute)
	defer cancel()
	c, err := m.p.Fetch(ctx)
	pacedWhat, pacedAt := "", time.Time{}
	if class, _ := providerClassOf(err); err != nil && class == classPaced {
		if pc, ok := m.p.(pacer); ok {
			pacedWhat, pacedAt = pc.paced(m.now())
		}
	}
	m.mu.Lock()
	now := m.now()
	if err == nil && (c.Username == "" || c.Credential == "" || len(c.Relays) == 0) {
		err = &providerError{class: classRejected}
	}
	if err == nil {
		cc := c
		// A provider that hands back what it had (a cached answer) changes
		// nothing for the paths: no new generation, no rotation.
		same := m.cur != nil && m.cur.Username == c.Username && m.cur.Credential == c.Credential && slices.Equal(m.cur.Relays, c.Relays)
		if !same {
			m.gen++
		}
		m.cur, m.fetched, m.stale = &cc, now, false
		m.outcome, m.failures, m.until, m.lastErr = "ok", 0, time.Time{}, nil
		if m.gen > 1 && !same {
			m.say("credentials refreshed")
		}
	} else {
		m.noteFaultLocked(err, now)
		class, _ := providerClassOf(err)
		lo, hi, outcome := errorBackoffMin, errorBackoffMax, "error"
		var wait time.Duration
		switch class {
		case classRefused:
			lo, hi, outcome = refusalBackoffMin, refusalBackoffMax, "refused"
		case classPaced:
			outcome = "paced"
		}
		if class == classPaced {
			// Nothing was asked, so this is no failure: the next real error
			// starts from the shortest backoff. Look again when the pacing ends.
			wait = min(max(pacedAt.Sub(now), lo), hi)
		} else {
			m.failures++
			wait = min(lo<<min(m.failures-1, 10), hi)
		}
		wait += time.Duration(rand.Int64N(int64(wait)/4 + 1)) // jitter
		m.until, m.lastErr, m.outcome = now.Add(wait), err, outcome
		if class == classRefused {
			m.say(fmt.Sprintf("%s refused, next try in %d min", m.label, int(wait.Minutes())+1))
		} else if class == classPaced && pacedWhat != "" {
			// The next try is the later of the provider's pacing and this
			// backoff, as Paced reports it.
			if m.until.After(pacedAt) {
				pacedAt = m.until
			}
			m.say(m.label + " paced (" + pacedText(pacedWhat, max(0, pacedAt.Sub(now))) + ")")
		} else {
			m.say(m.label + " " + outcome)
		}
	}
	m.flight = nil
	f.cred, f.gen, f.err = c, m.gen, err
	m.mu.Unlock()
	close(f.done)
}

// Invalidate says the relay rejected the current credentials; the next Get
// fetches new ones, within the provider's pacing.
// gen is the generation the rejected credentials came from; a rejection of
// older credentials, when new ones are already in, changes nothing.
func (m *credManager) Invalidate(gen int) {
	m.mu.Lock()
	if gen == m.gen {
		m.stale = true
		if i, ok := m.p.(invalidator); ok {
			i.Invalidate()
		}
	}
	m.mu.Unlock()
}

// superseded reports that the credentials of generation gen are already
// rejected or replaced.
func (m *credManager) superseded(gen int) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return gen < m.gen || gen == m.gen && m.stale
}

// Backoff is how long the provider is left alone after a failure; zero when
// it may be asked now.
func (m *credManager) Backoff() time.Duration {
	m.mu.Lock()
	defer m.mu.Unlock()
	return max(0, m.until.Sub(m.now()))
}

// Snapshot is what a report may say about credentials and the provider.
func (m *credManager) Snapshot() (age time.Duration, haveCred bool, outcome string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cur != nil {
		age, haveCred = m.now().Sub(m.fetched), true
	}
	return age, haveCred, m.outcome
}

// pacer is implemented by providers that decline to ask on their own: what
// holds them back ("registration" or "flows") and when they may ask again.
type pacer interface {
	paced(now time.Time) (what string, next time.Time)
}

// Paced says what keeps the provider from being asked and for how long; empty
// unless the last outcome was a local pause, or a failure with a saved
// registration pause behind it.
func (m *credManager) Paced() (what string, next time.Duration) {
	m.mu.Lock()
	outcome, until, p := m.outcome, m.until, m.p
	now := m.now()
	m.mu.Unlock()
	if outcome == "none" || outcome == "ok" {
		return "", 0
	}
	pc, ok := p.(pacer)
	if !ok {
		return "", 0
	}
	what, at := pc.paced(now)
	if what == "" || outcome != "paced" && what != "registration" {
		return "", 0
	}
	if until.After(at) {
		at = until
	}
	return what, max(0, at.Sub(now))
}

// pacedText is the short form for status lines: "registration, next try in 47 min".
func pacedText(what string, next time.Duration) string {
	return fmt.Sprintf("%s, next try in %d min", what, int(next.Minutes())+1)
}

// newTURNProvider builds the provider a route entry names.
func newTURNProvider(e links.ProviderEntry, opt TURNV2Options) (Provider, error) {
	cfg := e.Cfg
	switch e.Kind {
	case "static":
		return &staticProvider{relays: e.Relays, username: cfg["username"], password: cfg["credential"]}, nil
	case "secret":
		return &secretProvider{relays: e.Relays, secret: cfg["secret"]}, nil
	case "service-guest":
		return newGuestProvider(cfg, opt)
	case "external-services":
		return newExtProvider(cfg, opt.Dir)
	}
	return nil, errors.New("unknown relay provider")
}

// isTURNV2 reports whether r runs over the multipath relay transport: turn-v2,
// or turn-v3, which is the same with a required exit key.
func isTURNV2(r links.Route) bool {
	return r.Type == "turn" && (r.Wire == "turn-v2" || r.Wire == "turn-v3")
}

// needsTrustedAuthor reports a turn-v2 route that only the trusted author's
// signed subscription may install: any entry of a kind other than the plain
// static and secret ones (a provider script, a site to contact, or a kind
// this version does not know), and a route this version cannot read. It is
// an allow list: a build that predates a kind must not store it from an
// unsigned link, because a later build would run it.
func needsTrustedAuthor(r links.Route) bool {
	if !isTURNV2(r) {
		return false
	}
	p, err := links.Params[links.TURNV2Params](r)
	if err != nil {
		return true
	}
	for _, e := range p.Providers {
		if e.Kind != "static" && e.Kind != "secret" {
			return true
		}
	}
	return false
}

// withoutScripts drops the routes that need the trusted author.
func withoutScripts(routes []links.Route) []links.Route {
	out := make([]links.Route, 0, len(routes))
	for _, r := range routes {
		if !needsTrustedAuthor(r) {
			out = append(out, r)
		}
	}
	return out
}
