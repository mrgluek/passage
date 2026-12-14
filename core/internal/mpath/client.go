package mpath

import (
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
	if len(cfg.Key) != 32 || cfg.Dial == nil {
		return nil, errors.New("mpath: key and Dial are required")
	}
	id := cfg.Session
	if id == ([16]byte{}) {
		crand.Read(id[:])
	}
	first, err := cfg.Dial()
	if err != nil {
		return nil, err
	}
	c := newConn(cfg, id, true)
	c.dialFn = cfg.Dial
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
	want := 1 // paths worth keeping; grows while the stream is busy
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
		if c.err != nil {
			c.mu.Unlock()
			return
		}
		alive := c.pathAlive()
		if alive >= want && alive < c.cfg.Paths && c.busyLocked(time.Now()) {
			want = alive + 1
		}
		need := alive < want
		c.mu.Unlock()
		if !need {
			continue
		}
		p, err := c.dialFn()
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
