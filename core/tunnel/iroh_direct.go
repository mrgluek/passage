package tunnel

import (
	"context"
	"time"
)

// A direct route whose helper has not held a direct path for irohDirectTrial
// goes relay-only for irohRelayOnlyFor, or until the network changes. New
// connections then go to a helper in the other mode; the replaced helper
// keeps its open streams and stops when the last one closes, after
// irohRetiredFor at the latest. A replaced direct helper still probes for a
// direct path, so it gets only irohDirectTrial. A route keeps at most one
// replaced helper: replacing another closes the older one. Variables for
// tests.
var (
	irohDirectTrial  = 2 * time.Minute
	irohRelayOnlyFor = 30 * time.Minute
	irohRetiredFor   = 10 * time.Minute
)

// startIrohFunc is startIroh, replaced in tests.
var startIrohFunc = startIroh

// irohRetired is a replaced helper that still carries streams.
type irohRetired struct {
	active  int
	cleanup func()
	timer   *time.Timer
}

// defaultStart starts the helper in the mode chosen in c.direct. Path lines
// count only while that helper is the client's current one.
func (c *irohClient) defaultStart() func(context.Context) (dialFunc, func(), error) {
	route, generation := c.route, c.generation+1
	route.Direct = c.direct
	var path func(string)
	if c.paths != nil {
		path = func(kind string) {
			// A relay-only helper never has a direct path.
			if c.pathGen.Load() == generation && (route.Direct || kind != "direct") {
				c.paths.set(kind)
			}
		}
	}
	return func(ctx context.Context) (dialFunc, func(), error) {
		return startIrohFunc(ctx, route, c.binary, c.dir, c.dns, path)
	}
}

// startedLocked arms the direct trial of a direct helper, or the end of the
// relay-only phase of a direct route's relay-only helper.
func (c *irohClient) startedLocked() {
	now := c.clock()
	switch {
	case c.direct:
		c.directStart = now
		c.armDirectTimerLocked(irohDirectTrial)
	case c.route.Direct:
		if c.paths != nil {
			c.paths.set("relay")
			c.paths.relayOnlyHelper(true)
		}
		c.armDirectTimerLocked(c.relayOnlyUntil.Sub(now))
	}
}

// armDirectTimerLocked runs directCheckLocked after d for this generation.
func (c *irohClient) armDirectTimerLocked(d time.Duration) {
	generation := c.generation
	after := c.afterFunc
	if after == nil {
		after = time.AfterFunc
	}
	c.directTimer = after(d, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.generation != generation || c.dial == nil {
			return
		}
		c.directTimer = nil
		c.directCheckLocked(c.clock())
	})
}

func (c *irohClient) directCheckLocked(now time.Time) {
	if !c.direct {
		// The relay-only phase is over unless it was extended.
		if wait := c.relayOnlyUntil.Sub(now); wait > 0 {
			c.armDirectTimerLocked(wait)
			return
		}
		c.retireLocked()
		return
	}
	last := c.directStart
	if c.paths != nil {
		if at := c.paths.directAt(now); at.After(last) {
			last = at
		}
	}
	if wait := last.Add(irohDirectTrial).Sub(now); wait > 0 {
		c.armDirectTimerLocked(wait)
		return
	}
	c.relayOnlyUntil = now.Add(irohRelayOnlyFor)
	if c.paths != nil {
		c.paths.fallback(c.relayOnlyUntil, true)
	}
	if c.onFallback != nil {
		c.onFallback(now)
	}
	c.retireLocked()
}

// retireLocked replaces the running helper: the next dial starts a new one,
// and this one stops once its open streams close.
func (c *irohClient) retireLocked() {
	if c.dial == nil {
		return
	}
	if c.active == 0 {
		c.stopLocked()
		return
	}
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	if c.directTimer != nil {
		c.directTimer.Stop()
		c.directTimer = nil
	}
	for older := range c.retired {
		c.closeRetiredLocked(older)
	}
	if c.retired == nil {
		c.retired = map[uint64]*irohRetired{}
	}
	generation, life := c.generation, irohRetiredFor
	if c.direct {
		life = irohDirectTrial
	}
	after := c.afterFunc
	if after == nil {
		after = time.AfterFunc
	}
	c.retired[generation] = &irohRetired{active: c.active, cleanup: c.cleanup, timer: after(life, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.closeRetiredLocked(generation)
	})}
	c.cleanup, c.dial, c.active = nil, nil, 0
	c.pathGen.Store(0)
	if c.paths != nil {
		c.paths.set("")
		c.paths.relayOnlyHelper(false)
		c.paths.retiredHelper(true)
	}
}

func (c *irohClient) releaseRetiredLocked(generation uint64) {
	r := c.retired[generation]
	if r == nil {
		return
	}
	if r.active--; r.active <= 0 {
		c.closeRetiredLocked(generation)
	}
}

// closeRetiredLocked stops a replaced helper, cutting what it still carries.
// The process is stopped outside the lock: that can take seconds.
func (c *irohClient) closeRetiredLocked(generation uint64) {
	r := c.retired[generation]
	if r == nil {
		return
	}
	delete(c.retired, generation)
	if r.timer != nil {
		r.timer.Stop()
	}
	if len(c.retired) == 0 && c.paths != nil {
		c.paths.retiredHelper(false)
	}
	go r.cleanup()
}

// resetDirect ends the relay-only phase of a direct route after a network
// change; a relay-only helper is replaced without cutting its streams.
func (c *irohClient) resetDirect() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.relayOnlyUntil = time.Time{}
	if c.paths != nil {
		c.paths.fallback(time.Time{}, false)
	}
	if c.closed || c.dial == nil {
		return
	}
	if c.direct {
		// A trial running on the old network does not count against this one.
		c.directStart = c.clock()
		return
	}
	c.retireLocked()
}

// resetDirect lets direct iroh routes try a direct path again after a
// network change. Routes without the flag are not touched, and the direct
// ones are reset in the background: a helper start can hold their lock.
func (p *routePool) resetDirect() {
	for _, c := range p.clients {
		if ic, ok := c.(*irohClient); ok && ic.route.Direct {
			go ic.resetDirect()
		}
	}
}
