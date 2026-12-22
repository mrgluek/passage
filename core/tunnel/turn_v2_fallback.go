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
// new allocations move to the next transport: udp, then tcp, then tls. This
// only chooses which relay address is used: it asks the provider for nothing
// and opens no allocation of its own.

const (
	fallbackDeaths     = 2           // paths in a row without data
	fallbackWindow     = time.Minute // the deaths must be this close
	fallbackKeep       = 6 * time.Hour
	fallbackBackoffMin = time.Minute // after a full round without data
	fallbackBackoffMax = 30 * time.Minute
)

// transportChoice is which transport one provider's new allocations use. It
// lives as long as the route's client and is forgotten on a network change.
type transportChoice struct {
	// pinned: the route names a transport, so there is nothing to choose.
	pinned bool
	// heardAt is when data last came over each transport.
	heardAt [numTransports]atomic.Int64

	mu        sync.Mutex
	cur       relayTransport // preferred
	since     time.Time      // when cur last moved away from udp
	proven    bool           // cur has carried data
	offered   [numTransports]bool
	fails     int
	firstFail time.Time
	tried     [numTransports]bool
	rounds    int // full rounds without data in a row
	holdUntil time.Time

	// The guess: tcp to a udp relay's host when neither tcp nor tls is offered.
	refused    bool
	refusedGen int // the credentials it was refused with
	gen        int

	switches, failedRounds int
	reason                 pathFault // of the last switch
}

func newTransportChoice(e links.ProviderEntry) *transportChoice {
	set := e.Cfg["relay_transport"]
	return &transportChoice{pinned: set != "" && set != "auto"}
}

// relayAddr is one address to try for an allocation.
type relayAddr struct {
	uri       string
	transport relayTransport
	// guessed: not offered by the provider. probing: a transport moved to
	// that has not carried data yet. Neither may cost new credentials.
	guessed, probing bool
}

func (c *transportChoice) canGuessLocked() bool {
	return c.offered[transportUDP] && !c.offered[transportTCP] && !c.offered[transportTLS] && !(c.refused && c.gen == c.refusedGen)
}

func (c *transportChoice) availableLocked(t relayTransport) bool {
	return c.offered[t] || t == transportTCP && c.canGuessLocked()
}

// effectiveLocked is the preferred transport, or the first available one when
// the provider does not offer it.
func (c *transportChoice) effectiveLocked() relayTransport {
	if c.availableLocked(c.cur) {
		return c.cur
	}
	for t := range numTransports {
		if c.availableLocked(t) {
			return t
		}
	}
	return transportUDP
}

// order sorts the relays of the credentials (generation gen) for one
// allocation: the preferred transport first, the others after it as before.
// Within a transport the given order stays.
func (c *transportChoice) order(relays []string, gen int, now time.Time) []relayAddr {
	out := make([]relayAddr, 0, len(relays)+1)
	for _, r := range relays {
		out = append(out, relayAddr{uri: r, transport: transportOf(r)})
	}
	if c.pinned {
		return out
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen = gen
	c.offered = [numTransports]bool{}
	for _, a := range out {
		c.offered[a.transport] = true
	}
	if c.cur != transportUDP && now.Sub(c.since) >= fallbackKeep {
		c.resetLocked() // udp again: the others are slower
	}
	eff := c.effectiveLocked()
	if eff == transportTCP && !c.offered[transportTCP] {
		for _, a := range out {
			if uri, ok := tcpGuess(a.uri); ok {
				out = append(out, relayAddr{uri: uri, transport: transportTCP, guessed: true})
				break
			}
		}
	}
	rank := func(a relayAddr) int {
		if a.transport == eff {
			return -1
		}
		return int(a.transport)
	}
	slices.SortStableFunc(out, func(a, b relayAddr) int { return rank(a) - rank(b) })
	probing := c.cur != transportUDP && !c.proven
	for i := range out {
		out[i].probing = probing && out[i].transport == eff
	}
	return out
}

// tcpGuess is the tcp form of a plain udp relay URI.
func tcpGuess(relay string) (string, bool) {
	u, err := links.TURNURL(relay)
	if err != nil || u.Scheme != "turn" {
		return "", false
	}
	port := u.Port()
	if port == "" {
		port = "3478"
	}
	uri := "turn:" + net.JoinHostPort(u.Hostname(), port) + "?transport=tcp"
	if _, err := links.TURNURL(uri); err != nil {
		return "", false
	}
	return uri, true
}

// heard notes data received over t.
func (c *transportChoice) heard(t relayTransport, now time.Time) {
	c.heardAt[t].Store(now.UnixNano())
}

// answered notes the first data of a path over t. Only the preferred
// transport is proven by it: one address of another that answered in the same
// attempt moves nothing.
func (c *transportChoice) answered(t relayTransport, now time.Time) {
	c.heard(t, now)
	if c.pinned {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if t != c.effectiveLocked() {
		return
	}
	if c.cur != t { // the provider offers nothing before it
		c.cur, c.since = t, now
	}
	c.proven = true
	c.fails, c.rounds, c.holdUntil, c.tried = 0, 0, time.Time{}, [numTransports]bool{}
}

// healthyLocked reports data over t a moment ago.
func (c *transportChoice) healthyLocked(t relayTransport, now time.Time) bool {
	at := c.heardAt[t].Load()
	return at != 0 && now.Sub(time.Unix(0, at)) < turnV2HeardWithin
}

// died notes a path over t, or an attempt to open one, that ended with no data.
func (c *transportChoice) died(t relayTransport, f pathFault, now time.Time) {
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
	if t != c.effectiveLocked() || now.Before(c.holdUntil) {
		return
	}
	if c.healthyLocked(t, now) { // other paths carry data over it
		c.fails = 0
		return
	}
	if heard := c.heardAt[t].Load(); c.fails == 0 || now.Sub(c.firstFail) > fallbackWindow || heard > c.firstFail.UnixNano() {
		c.fails, c.firstFail = 0, now
	}
	if c.fails++; c.fails >= fallbackDeaths {
		c.stepLocked(t, f, now)
	}
}

// guessFailed notes that the guessed address could not be opened.
func (c *transportChoice) guessFailed(f pathFault, now time.Time) {
	if f == faultNone {
		return // stopped by this app
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	moved := c.effectiveLocked() == transportTCP
	c.refused, c.refusedGen = true, c.gen
	if moved {
		c.stepLocked(transportTCP, f, now)
	}
}

// stepLocked leaves t for the next transport. After the last one the normal
// order returns and nothing moves for a while: a relay or exit that is down
// answers on no transport.
func (c *transportChoice) stepLocked(t relayTransport, f pathFault, now time.Time) {
	c.fails, c.proven, c.tried[t] = 0, false, true
	for next := t + 1; next < numTransports; next++ {
		if c.availableLocked(next) && !c.tried[next] {
			c.cur, c.since, c.reason = next, now, f
			c.switches++
			return
		}
	}
	c.cur, c.tried = transportUDP, [numTransports]bool{}
	c.rounds++
	c.failedRounds++
	c.holdUntil = now.Add(min(fallbackBackoffMin<<min(c.rounds-1, 10), fallbackBackoffMax))
}

func (c *transportChoice) resetLocked() {
	c.cur, c.proven, c.fails, c.rounds = transportUDP, false, 0, 0
	c.tried, c.holdUntil, c.since = [numTransports]bool{}, time.Time{}, time.Time{}
}

// reset forgets what was learned, on a new network.
func (c *transportChoice) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.resetLocked()
	c.refused = false
	for t := range c.heardAt {
		c.heardAt[t].Store(0)
	}
}

// report fills the choice and its switches into s.
func (c *transportChoice) report(s *TURNProviderStats) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if t := c.effectiveLocked(); t != transportUDP {
		s.Preferred = transportNames[t]
	}
	s.Switches, s.SwitchReason = c.switches, faultNames[c.reason]
	s.FailedRounds, s.GuessRefused = c.failedRounds, c.refused && c.gen == c.refusedGen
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
