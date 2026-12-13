package tunnel

// ResetStrategies forgets what was learned about smart strategies on this
// network: the ratings, the remembered working strategy, the saved holds and
// the per-site memory. Other networks stay as they are. The state file is
// rewritten and one log line is added.
func (t *Tunnel) ResetStrategies() {
	rating, key := t.ratingNetwork(), networkKey(t.cfg)
	path := t.cfg.StateFile
	knownStrategies.Lock()
	loadKnownLocked(path)
	delete(knownStrategies.ratings, rating)
	delete(knownStrategies.m, key)
	delete(knownStrategies.holds, key)
	for k := range knownStrategies.ratingSeen {
		if len(k) > len(rating) && k[:len(rating)] == rating && k[len(rating)] == '|' {
			delete(knownStrategies.ratingSeen, k)
		}
	}
	knownStrategies.ratingPending = 0
	dirtyKnownLocked(path)
	knownStrategies.Unlock()
	ratingVersion.Add(1)
	t.sites.resetMemory()
	t.log.add("strategies reset for this network")
}
