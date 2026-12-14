package tunnel

import "time"

// A route that keeps losing the race to a lower-priority route without
// answering (the attempt is still pending when the winner connects) makes
// every new connection wait routeStagger. After routeLossesToDemote such
// losses in a row it is tried after the ready routes for a while. A win by
// that route, a network change or the end of the period restores it; a
// repeat after the period lasts longer. A single slow attempt costs nothing.
const (
	routeLossesToDemote = 3
	// A streak with no new loss for this long is forgotten.
	routeLossMemory = 10 * time.Minute
	// A demotion that follows another within this time lasts longer.
	routeDemoteMemory = time.Hour
)

var routeDemoteDelays = [...]time.Duration{3 * time.Minute, 10 * time.Minute, 30 * time.Minute}

type routeDemotion struct {
	losses int
	last   time.Time // last counted loss
	until  time.Time
	step   int
}

// noteRaceLocked records a race won by winner. started is the start order of
// the attempts and done marks the ones that already returned.
func (p *routePool) noteRaceLocked(started []int, done map[int]bool, winner int) {
	now := p.clock()
	if p.demoted == nil || p.demotedNet != p.network {
		p.demoted, p.demotedNet = map[int]*routeDemotion{}, p.network
	}
	delete(p.demoted, winner)
	for _, i := range started {
		if i == winner {
			return
		}
		if done[i] || p.reserveRoute(i) {
			continue
		}
		d := p.demoted[i]
		if d == nil {
			d = &routeDemotion{}
			p.demoted[i] = d
		}
		if d.losses > 0 && now.Sub(d.last) > routeLossMemory {
			d.losses = 0
		}
		d.last = now
		d.losses++
		if d.losses < routeLossesToDemote || now.Before(d.until) {
			continue
		}
		if !d.until.IsZero() && now.Sub(d.until) > routeDemoteMemory {
			d.step = 0
		}
		d.until = now.Add(routeDemoteDelays[min(d.step, len(routeDemoteDelays)-1)])
		d.step++
		if p.log != nil {
			p.log.addAt(now, "route %s lost %d races in a row without answering; tried after the others until %s", p.routeName(i), d.losses, d.until.Format("15:04:05"))
		}
	}
}

func (p *routePool) demotedLocked(i int, now time.Time) bool {
	if p.demotedNet != p.network {
		return false
	}
	d := p.demoted[i]
	return d != nil && now.Before(d.until)
}
