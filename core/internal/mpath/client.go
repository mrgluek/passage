package mpath

import (
	"context"
	crand "crypto/rand"
	"errors"
	"time"
)

// Dial opens a client session. cfg.Dial opens the first path synchronously;
// the manager then adds paths up to cfg.Paths while the stream is busy,
// replaces dead ones at once, and keeps dialling while all paths are gone
// (the session id stays the same, so the exit takes the new paths into the
// same session: that is the rejoin).
func Dial(cfg Config) (*Conn, error) {
	if len(cfg.Key) != 32 || cfg.Dial == nil && cfg.DialContext == nil {
		return nil, errors.New("mpath: key and Dial are required")
	}
	id := cfg.Session
	if id == ([16]byte{}) {
		crand.Read(id[:])
	}
	dial := cfg.DialContext
	if dial == nil {
		dial = func(context.Context) (Path, error) { return cfg.Dial() }
	}
	first, err := dial(context.Background())
	if err != nil {
		return nil, err
	}
	c := newConn(cfg, id, true)
	c.dialFn = dial
	if _, err := c.AddPath(first, 0); err != nil {
		return nil, err
	}
	go c.pump()
	go c.manage()
	return c, nil
}

// manage keeps the path set at its target. One dial at a time, so one
// credential flow at a time.
func (c *Conn) manage() {
	want := 1 // paths worth keeping; grows while the stream is busy, shrinks when it is quiet
	lastBusy := time.Now()
	var lastShrink time.Time
	excess := false // a shrink step is waiting for a path to close
	var backoff time.Duration
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-c.done:
			return
		case <-c.mgr:
		case <-tick.C:
		}
		c.mu.Lock()
		if c.err != nil || c.closing {
			c.mu.Unlock()
			return
		}
		now := time.Now()
		busy := c.busyLocked(now)
		active := busy || c.receivingLocked(now)
		if active {
			lastBusy = now
			c.undrainLocked(-1)
			want = max(want, c.pathAlive()) // paths back in use are paths to shrink from later
		}
		alive := c.pathAlive()
		if alive < want {
			c.undrainLocked(want - alive) // a path that was closing is better than a new dial
			alive = c.pathAlive()
		}
		c.finishDrainLocked(now)
		if alive >= want && alive < c.cfg.Paths && busy {
			want = alive + 1
		} else if !active && !excess && want > 1 && now.Sub(lastBusy) >= c.cfg.ShrinkAfter && now.Sub(lastShrink) >= c.cfg.ShrinkStep {
			want--
			lastShrink = now
			excess = true
		}
		if active {
			excess = false
		}
		// Only for a shrink step, with every path answered: an overlap while a
		// path is being replaced is not an excess.
		if excess && alive > want && c.drainOneLocked(now) {
			excess = false
		}
		if alive <= want {
			excess = false // nothing left to drain: the step is done
		}
		c.target = want
		need := alive < want
		c.mu.Unlock()
		if !need {
			continue
		}
		c.mu.Lock()
		penalty := time.Duration(0)
		if c.unconfDeaths > 0 {
			// Paths that die without ever being answered: the exit may have
			// lost the session. Slow down redialing instead of replacing paths in a tight loop.
			penalty = min(time.Second<<min(c.unconfDeaths-1, 5), 30*time.Second)
		}
		c.mu.Unlock()
		if penalty > 0 {
			select {
			case <-time.After(penalty):
			case <-c.done:
				return
			}
		}
		p, err := c.dialFn(c.ctx)
		if err != nil {
			backoff = min(max(backoff*2, 500*time.Millisecond), 8*time.Second)
			select {
			case <-time.After(backoff):
			case <-c.done:
				return
			}
			continue
		}
		backoff = 0
		if _, err := c.AddPath(p, 0); err != nil {
			return
		}
	}
}
