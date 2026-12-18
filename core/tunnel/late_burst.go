package tunnel

import "time"

// Shadow rule: lateBurstCount late stalls on one route within lateBurstWindow
// are logged and counted as a would-be demotion. The order of routes is not
// changed while lateBurstAct is false.
const (
	lateBurstAct      = false
	lateBurstCount    = 4
	lateBurstWindow   = 2 * time.Minute
	lateBurstLogEvery = 5 * time.Minute
)

type lateBurst struct {
	at     []time.Time
	logged time.Time
}

// noteLateBurstLocked records a late stall of route i.
func (p *routePool) noteLateBurstLocked(i int, now time.Time) {
	if i < 0 || i >= len(p.clients) || i >= len(p.ids) || p.ids[i] == "" {
		return
	}
	if p.lateBursts == nil || p.lateBurstNet != p.network {
		p.lateBursts, p.lateBurstNet = map[int]*lateBurst{}, p.network
	}
	b := p.lateBursts[i]
	if b == nil {
		b = &lateBurst{}
		p.lateBursts[i] = b
	}
	keep := b.at[:0]
	for _, t := range b.at {
		if now.Sub(t) < lateBurstWindow {
			keep = append(keep, t)
		}
	}
	b.at = append(keep, now)
	if len(b.at) < lateBurstCount || (!b.logged.IsZero() && now.Sub(b.logged) < lateBurstLogEvery) {
		return
	}
	b.logged, b.at = now, b.at[:0]
	if p.recent == nil {
		p.recent = make([]routeEventWindow, len(p.clients))
	}
	if i < len(p.recent) {
		p.recent[i].lateBurstWould++
	}
	if p.log != nil {
		p.log.addAt(now, "late burst: would demote %s", p.routeName(i))
	}
	if lateBurstAct {
		if p.demoted == nil || p.demotedNet != p.network {
			p.demoted, p.demotedNet = map[int]*routeDemotion{}, p.network
		}
		p.demoted[i] = &routeDemotion{until: now.Add(routeDemoteDelays[0])}
	}
}
