package tunnel

import (
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	links "github.com/mrgluek/passage-link/link"
)

// A network may let an allocation and its binding through and then pass no
// data over one transport. When paths keep ending before any data, a provider's
// new allocations move to the next step: udp, then tcp, then tls. A provider
// that offers udp only is tried at the same host over tcp on the offered port,
// then over tcp and tls on port 443. This only chooses which relay address is
// used: it asks the provider for nothing and opens no allocation of its own.

const (
	fallbackDeaths = 2 // paths in a row without data
	// fallbackWindow is how far apart those may be: a route that is tried
	// rarely gives evidence rarely.
	fallbackWindow = 30 * time.Minute
	// fallbackUnproven is how long a step taken because addresses did not open
	// stays preferred before it has carried data: the network may have been
	// down.
	fallbackUnproven   = time.Minute
	fallbackKeep       = 6 * time.Hour
	fallbackBackoffMin = time.Minute // after a full round without data
	fallbackBackoffMax = 30 * time.Minute
	// guessOpenWait bounds one attempt at an address that was not offered, so
	// a filtered port leaves time for the offered ones.
	guessOpenWait = 5 * time.Second
	// refusedKeep is how long a guess that did not open is left alone with the
	// same credentials: fixed ones never change.
	refusedKeep = 30 * time.Minute
)

// guessAltPort is the other port tried at a relay's host (a variable for
// tests).
var guessAltPort = "443"

// rung is one step of the order: a transport and, for tcp, which port.
type rung int

const (
	rungUDP    rung = iota
	rungTCP         // the offered tcp address, or the udp one's port
	rungTCPAlt      // tcp on guessAltPort, only when guessing
	rungTLS         // the offered tls address, or guessAltPort
	numRungs
)

var rungTransport = [numRungs]relayTransport{transportUDP, transportTCP, transportTCP, transportTLS}

// rungOf is the step of an offered address.
func rungOf(t relayTransport) rung {
	return [numTransports]rung{rungUDP, rungTCP, rungTLS}[t]
}

// transportChoice is which step one provider's new allocations use. It
// lives as long as the route's client and is forgotten on a network change.
type transportChoice struct {
	// pinned: the route names a transport, so there is nothing to choose.
	pinned bool
	// heardAt is when data last came over each step.
	heardAt [numRungs]atomic.Int64

	mu        sync.Mutex
	cur       rung      // preferred
	since     time.Time // when cur last moved away from udp
	proven    bool      // cur has carried data
	offered   [numTransports]bool
	altSame   bool // the guessed port is guessAltPort already
	fails     int
	firstFail time.Time
	tried     [numRungs]bool
	rounds    int // full rounds without data in a row
	holdUntil time.Time

	// When guessed addresses did not open with the credentials of generation
	// refusedGen.
	refused    [numRungs]time.Time
	refusedGen int
	gen        int
	// guessRenewed: a guessed address had the credentials renewed and no guess
	// has opened since.
	guessRenewed bool

	switches, failedRounds int
	reason                 pathFault // of the last switch
}

func newTransportChoice(e links.ProviderEntry) *transportChoice {
	set := e.Cfg["relay_transport"]
	return &transportChoice{pinned: set != "" && set != "auto"}
}

// relayAddr is one address to try for an allocation.
type relayAddr struct {
	uri  string
	rung rung
	// guessed: not offered by the provider, so its rejection alone may not say
	// the credentials are bad.
	guessed bool
}

// guessingLocked: udp alone is offered, so tcp and tls are guesses.
func (c *transportChoice) guessingLocked() bool {
	return c.offered[transportUDP] && !c.offered[transportTCP] && !c.offered[transportTLS]
}

func (c *transportChoice) availableLocked(r rung) bool {
	if c.guessingLocked() && r != rungUDP {
		return !(!c.refused[r].IsZero() && c.gen == c.refusedGen) && !(r == rungTCPAlt && c.altSame)
	}
	return r != rungTCPAlt && c.offered[rungTransport[r]]
}

// effectiveLocked is the preferred step, or the first available one when
// the preferred cannot be used.
func (c *transportChoice) effectiveLocked() rung {
	if c.availableLocked(c.cur) {
		return c.cur
	}
	for r := range numRungs {
		if c.availableLocked(r) {
			return r
		}
	}
	return rungUDP
}

// lead is the step new allocations start with.
func (c *transportChoice) lead() rung {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.effectiveLocked()
}

// wantsMore reports that step r has failed once and one more failure would
// decide: its only address is then not put aside for a while.
func (c *transportChoice) wantsMore(r rung, now time.Time) bool {
	if c.pinned {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return r == c.effectiveLocked() && c.fails > 0 && !now.Before(c.holdUntil) && !c.healthyLocked(r, now)
}

// order sorts the relays of the credentials (generation gen) for one
// allocation: the preferred step first, the others after it by transport.
// Within a transport the given order stays.
func (c *transportChoice) order(relays []string, gen int, now time.Time) []relayAddr {
	out := make([]relayAddr, 0, len(relays)+1)
	for _, uri := range relays {
		out = append(out, relayAddr{uri: uri, rung: rungOf(transportOf(uri))})
	}
	if c.pinned {
		return out
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen = gen
	c.offered, c.altSame = [numTransports]bool{}, false
	for _, a := range out {
		c.offered[rungTransport[a.rung]] = true
	}
	for r, at := range c.refused {
		if !at.IsZero() && now.Sub(at) >= refusedKeep {
			c.refused[r] = time.Time{}
		}
	}
	if c.cur != rungUDP && now.Sub(c.since) >= fallbackKeep {
		c.resetLocked() // udp again: the others are slower
	}
	if c.cur != rungUDP && !c.proven && (c.reason == faultOpenTimeout || c.reason == faultNetwork) && now.Sub(c.since) >= fallbackUnproven {
		// udp first again, and one more failure moves on as before.
		c.cur, c.tried = rungUDP, [numRungs]bool{}
		c.fails, c.firstFail = fallbackDeaths-1, now
	}
	// The host guesses go to is that of the first udp relay.
	var host, port string
	if c.guessingLocked() {
		for _, a := range out {
			if h, p, ok := plainRelay(a.uri); ok {
				host, port = h, p
				break
			}
		}
		c.altSame = port == guessAltPort
	}
	eff := c.effectiveLocked()
	if c.guessingLocked() && eff != rungUDP && host != "" {
		if uri, ok := guessURI(eff, host, port); ok {
			out = append(out, relayAddr{uri: uri, rung: eff, guessed: true})
		}
	}
	rank := func(a relayAddr) int {
		if a.rung == eff {
			return -1
		}
		return int(a.rung)
	}
	slices.SortStableFunc(out, func(a, b relayAddr) int { return rank(a) - rank(b) })
	return out
}

// plainRelay is the host and port of a plain udp relay URI.
func plainRelay(relay string) (host, port string, ok bool) {
	u, err := links.TURNURL(relay)
	if err != nil || u.Scheme != "turn" || transportOf(relay) != transportUDP {
		return "", "", false
	}
	port = u.Port()
	if port == "" {
		port = "3478"
	}
	return u.Hostname(), port, true
}

// guessURI is the address of step r at a relay host whose udp port is port.
func guessURI(r rung, host, port string) (string, bool) {
	uri := "turn:" + net.JoinHostPort(host, port) + "?transport=tcp"
	switch r {
	case rungTCPAlt:
		uri = "turn:" + net.JoinHostPort(host, guessAltPort) + "?transport=tcp"
	case rungTLS:
		uri = "turns:" + net.JoinHostPort(host, guessAltPort)
	}
	if _, err := links.TURNURL(uri); err != nil {
		return "", false
	}
	return uri, true
}

// heard notes data received over step r.
func (c *transportChoice) heard(r rung, now time.Time) {
	c.heardAt[r].Store(now.UnixNano())
}

// answered notes the first data of a path over step r. Only the preferred
// step is proven by it: one address of another that answered in the same
// attempt moves nothing.
func (c *transportChoice) answered(r rung, now time.Time) {
	c.heard(r, now)
	if c.pinned {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if r != c.effectiveLocked() {
		return
	}
	if c.cur != r { // the provider offers nothing before it
		c.cur, c.since = r, now
	}
	c.proven = true
	c.fails, c.rounds, c.holdUntil, c.tried = 0, 0, time.Time{}, [numRungs]bool{}
}

// healthyLocked reports data over step r a moment ago.
func (c *transportChoice) healthyLocked(r rung, now time.Time) bool {
	at := c.heardAt[r].Load()
	return at != 0 && now.Sub(time.Unix(0, at)) < turnV2HeardWithin
}

// died notes a path over step r, or an attempt to open one, that ended with
// no data.
func (c *transportChoice) died(r rung, f pathFault, now time.Time) {
	switch f {
	case faultNoData, faultTimeout, faultOpenTimeout, faultNetwork, faultRelayClosed:
	default:
		return // the relay or this app said no: not the transport
	}
	if c.pinned {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if r != c.effectiveLocked() || now.Before(c.holdUntil) {
		return
	}
	if c.healthyLocked(r, now) { // other paths carry data over it
		c.fails = 0
		return
	}
	if heard := c.heardAt[r].Load(); c.fails == 0 || now.Sub(c.firstFail) > fallbackWindow || heard > c.firstFail.UnixNano() {
		c.fails, c.firstFail = 0, now
	}
	if c.fails++; c.fails >= fallbackDeaths {
		c.stepLocked(r, f, now)
	}
}

// guessFailed notes that the guessed address of step r could not be opened.
func (c *transportChoice) guessFailed(r rung, f pathFault, now time.Time) {
	if f == faultNone {
		return // stopped by this app
	}
	c.mu.Lock()
	moved := c.effectiveLocked() == r
	if c.healthyLocked(r, now) || moved && r == c.cur && c.proven {
		c.mu.Unlock()
		// The address works: it is judged like an offered one.
		c.died(r, f, now)
		return
	}
	defer c.mu.Unlock()
	// Silence may be the network's: only an answer, even "no", is remembered.
	if f != faultOpenTimeout {
		if c.refusedGen != c.gen {
			c.refused, c.refusedGen = [numRungs]time.Time{}, c.gen
		}
		c.refused[r] = now
	}
	if moved {
		c.stepLocked(r, f, now)
	}
}

// mayRenewForGuess reports that a guessed address which rejected the
// credentials may still ask for new ones: once, until a guess opens again or
// the network changes.
func (c *transportChoice) mayRenewForGuess() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.guessRenewed
}

// setGuessRenewed notes that new credentials are asked for on that ground, or
// (false) that a guess opened.
func (c *transportChoice) setGuessRenewed(v bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.guessRenewed = v
}

// stepLocked leaves step r for the next one. After the last one the normal
// order returns and nothing moves for a while: a relay or exit that is down
// answers on no step.
func (c *transportChoice) stepLocked(r rung, f pathFault, now time.Time) {
	c.fails, c.proven, c.tried[r] = 0, false, true
	for next := r + 1; next < numRungs; next++ {
		if c.availableLocked(next) && !c.tried[next] {
			c.cur, c.since, c.reason = next, now, f
			c.switches++
			return
		}
	}
	c.cur, c.tried = rungUDP, [numRungs]bool{}
	c.rounds++
	c.failedRounds++
	c.holdUntil = now.Add(min(fallbackBackoffMin<<min(c.rounds-1, 10), fallbackBackoffMax))
}

func (c *transportChoice) resetLocked() {
	c.cur, c.proven, c.fails, c.rounds = rungUDP, false, 0, 0
	c.tried, c.holdUntil, c.since = [numRungs]bool{}, time.Time{}, time.Time{}
}

// reset forgets what was learned, on a new network.
func (c *transportChoice) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.resetLocked()
	c.refused, c.guessRenewed = [numRungs]time.Time{}, false
	for r := range c.heardAt {
		c.heardAt[r].Store(0)
	}
}

// report fills the choice and its switches into s.
func (c *transportChoice) report(s *TURNProviderStats) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if r := c.effectiveLocked(); r != rungUDP {
		s.Preferred = transportNames[rungTransport[r]]
		s.PreferredAltPort = c.guessingLocked() && (r == rungTCPAlt || r == rungTLS)
	}
	s.Switches, s.SwitchReason = c.switches, faultNames[c.reason]
	s.FailedRounds = c.failedRounds
	if c.gen == c.refusedGen {
		for _, at := range c.refused {
			if !at.IsZero() {
				s.GuessesRefused++
			}
		}
	}
}

// resetTransports forgets the chosen relay transports of all routes.
func (p *routePool) resetTransports() {
	for _, client := range p.clients {
		if wc, ok := client.(*WSSClient); ok && wc.turnV2 != nil {
			for _, e := range wc.turnV2.entries {
				e.choice.reset()
			}
		}
	}
}

// noteNetworkChange tells the guest providers the network changed.
func (p *routePool) noteNetworkChange() {
	for _, client := range p.clients {
		if wc, ok := client.(*WSSClient); ok && wc.turnV2 != nil {
			for _, e := range wc.turnV2.entries {
				if g, ok := e.creds.p.(*guestProvider); ok {
					g.noteNetworkChange()
				}
			}
		}
	}
}
