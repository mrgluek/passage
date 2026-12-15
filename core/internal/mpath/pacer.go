package mpath

import (
	"sync"
	"time"
)

// catchup is how much lost wake-up time a pacer may repay in a short burst.
const catchup = 20 * time.Millisecond

// pacer spaces packets so the average rate is exact and bursts stay below
// catchup. Not safe for concurrent use; sharedPacer is.
type pacer struct {
	rate float64 // bytes per second; <= 0 means unlimited
	next time.Time
}

// readyAt is the earliest time another packet may leave.
func (p *pacer) readyAt() time.Time {
	if p.rate <= 0 {
		return time.Time{}
	}
	return p.next
}

func (p *pacer) take(n int, now time.Time) {
	if p.rate <= 0 {
		return
	}
	if floor := now.Add(-catchup); p.next.Before(floor) {
		p.next = floor
	}
	p.next = p.next.Add(time.Duration(float64(n) / p.rate * float64(time.Second)))
}

type sharedPacer struct {
	mu sync.Mutex
	p  pacer
}

func newSharedPacer(rate int) *sharedPacer {
	if rate <= 0 {
		return nil
	}
	return &sharedPacer{p: pacer{rate: float64(rate)}}
}

func (s *sharedPacer) readyAt() time.Time {
	if s == nil {
		return time.Time{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.p.readyAt()
}

func (s *sharedPacer) take(n int, now time.Time) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.p.take(n, now)
	s.mu.Unlock()
}

// dropper is a token bucket that drops what exceeds the rate (ingress caps).
type dropper struct {
	rate, burst float64
	tokens      float64
	last        time.Time
}

func (d *dropper) allow(n int, now time.Time) bool {
	if d.rate <= 0 {
		return true
	}
	if d.last.IsZero() {
		d.tokens = d.burst
	} else {
		d.tokens = min(d.burst, d.tokens+now.Sub(d.last).Seconds()*d.rate)
	}
	d.last = now
	if d.tokens < float64(n) {
		return false
	}
	d.tokens -= float64(n)
	return true
}
