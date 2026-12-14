package tunnel

// ResetStrategies forgets what was learned about smart strategies on this
// network: the ratings, the remembered working strategy, the router's current
// strategy for the apps and the per-site memory. Holds (route and direct
// stalls) are not touched. Other networks stay as they are. The state file is
// rewritten, a new probe starts, and one log line is added. It returns the
// short network label the report shows.
func (t *Tunnel) ResetStrategies() string {
	rating, key := t.ratingNetwork(), networkKey(t.cfg)
	path := t.cfg.StateFile
	knownStrategies.Lock()
	loadKnownLocked(path)
	delete(knownStrategies.ratings, rating)
	delete(knownStrategies.m, key)
	for k := range knownStrategies.ratingSeen {
		if len(k) > len(rating) && k[:len(rating)] == rating && k[len(rating)] == '|' {
			delete(knownStrategies.ratingSeen, k)
		}
	}
	for k := range knownStrategies.freezeN {
		if len(k) > len(rating) && k[:len(rating)] == rating && k[len(rating)] == '|' {
			delete(knownStrategies.freezeN, k)
		}
	}
	knownStrategies.ratingPending = 0
	dirtyKnownLocked(path)
	knownStrategies.Unlock()
	ratingVersion.Add(1)
	t.mu.Lock()
	t.strategy = nil
	t.ways[RouteSmart] = way{}
	t.mu.Unlock()
	t.sites.resetMemory()
	t.log.add("strategies reset for this network")
	t.kickProbe()
	return rating[:min(8, len(rating))]
}
