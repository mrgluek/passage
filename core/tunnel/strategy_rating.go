package tunnel

import (
	"cmp"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"sync/atomic"
	"time"
)

// Strategy rating: per network and smart strategy, how often it carried a
// first reply (success) or was marked bad (failure), in one bucket per UTC
// day for the last ratingDays days. Only the strategy name, the day and two
// counts are kept: no site names, hosts or addresses.
//
// Cost: recordStrategy runs once per smart connection result, but a site
// (siteEntry) is counted at most once per strategy and outcome per hour
// before it reaches the global lock, and the lock holds a map update only.
// Memory is bounded: maxKnownNetworks networks x maxRatedStrategies
// strategies x ratingDays buckets of 3 int32, in RAM and in the state file.
const (
	ratingDays         = 7
	maxRatedStrategies = 8
	ratingBucketMax    = 1 << 20 // a day's count stops here
	ratingDedupe       = time.Hour
	ratingWriteEvery   = time.Hour
	ratingWriteChanges = 200 // or this many counted results
	maxStrategyName    = 32
)

// ratingBucket is {day since the epoch, successes, failures, freezes}. The
// failures include the freezes; an older file has three values.
type ratingBucket [4]int32

// ratingVersion changes whenever any rating changes, so cached orders
// notice without taking the lock.
var ratingVersion, ratingInstances atomic.Uint64

func ratingDayOf(t time.Time) int32 { return int32(t.UTC().Unix() / 86400) }

// ratingLive returns the buckets that still count on day.
func ratingLive(b []ratingBucket, day int32) []ratingBucket {
	var out []ratingBucket
	for _, x := range b {
		if x[0] > day-ratingDays && x[0] <= day {
			out = append(out, x)
		}
	}
	return out
}

type strategyRate struct {
	Name      string
	OK, Fail  int
	Freeze    int // failures that were a freeze or an early stall
	Days      int
	Rating    float64
	HasSample bool
}

// rateOf is successes / (successes + failures) with a prior of one success
// and one failure, so a few samples do not jump and no data is 0.5.
func rateOf(ok, fail int) float64 {
	return float64(ok+1) / float64(ok+fail+2)
}

func rateBuckets(name string, b []ratingBucket, day int32) strategyRate {
	r := strategyRate{Name: name}
	for _, x := range b {
		if x[0] > day-ratingDays && x[0] <= day {
			r.OK += int(x[1])
			r.Fail += int(x[2])
			r.Freeze += int(x[3])
			r.Days++
		}
	}
	r.Rating = rateOf(r.OK, r.Fail)
	r.HasSample = r.Days > 0
	return r
}

// recordStrategy counts one result for name on network. The caller has
// already thinned repeats (siteEntry.rateDue, recordStrategyOnce).
func recordStrategy(path, network, name string, ok bool, now time.Time) {
	if name == "" || len(name) > maxStrategyName || network == "" {
		return
	}
	knownStrategies.Lock()
	defer knownStrategies.Unlock()
	loadKnownLocked(path)
	if recordRatingLocked(network, name, ok, now) {
		knownStrategies.ratingPending++
		if knownStrategies.ratingPending >= ratingWriteChanges || now.Sub(knownStrategies.ratingMarked) >= ratingWriteEvery {
			knownStrategies.ratingPending = 0
			knownStrategies.ratingMarked = now
			dirtyKnownLocked(path)
		}
	}
}

// Freeze weighting: a freeze or an early stall of a smart connection that
// had already counted as a success cancels that success and counts one
// failure, outside the hourly thinning. Each site entry may do this
// ratingFreezeCap times a day, so one broken page cannot decide a rating.
const ratingFreezeCap = 3

// recordFreeze counts one freeze or early stall for name on network: a
// failure, and when cancel is set one success less (the connection's own).
func recordFreeze(path, network, name string, cancel bool, now time.Time) {
	if name == "" || len(name) > maxStrategyName || network == "" {
		return
	}
	knownStrategies.Lock()
	defer knownStrategies.Unlock()
	loadKnownLocked(path)
	if !recordRatingLocked(network, name, false, now) {
		return
	}
	b := knownStrategies.ratings[network][name]
	day := ratingDayOf(now)
	for i := len(b) - 1; i >= 0; i-- {
		if b[i][0] != day {
			continue
		}
		if b[i][3] < ratingBucketMax {
			b[i][3]++
		}
		break
	}
	if cancel {
		// Today's bucket first, else the newest one that has a success.
		for i := len(b) - 1; i >= 0; i-- {
			if b[i][1] > 0 {
				b[i][1]--
				break
			}
		}
	}
	knownStrategies.ratingPending++
	if knownStrategies.ratingPending >= ratingWriteChanges || now.Sub(knownStrategies.ratingMarked) >= ratingWriteEvery {
		knownStrategies.ratingPending = 0
		knownStrategies.ratingMarked = now
		dirtyKnownLocked(path)
	}
}

// recordStrategyOnce is recordStrategy for results that belong to the whole
// network (the apps' probes): one per strategy and outcome per hour.
func recordStrategyOnce(path, network, name string, ok bool, now time.Time) {
	key := network + "|" + name
	if ok {
		key += "|+"
	} else {
		key += "|-"
	}
	hour := now.Unix() / int64(ratingDedupe/time.Second)
	knownStrategies.Lock()
	if knownStrategies.ratingSeen == nil || len(knownStrategies.ratingSeen) > 4*maxKnownNetworks*maxRatedStrategies {
		knownStrategies.ratingSeen = map[string]int64{}
	}
	if knownStrategies.ratingSeen[key] == hour {
		knownStrategies.Unlock()
		return
	}
	knownStrategies.ratingSeen[key] = hour
	knownStrategies.Unlock()
	recordStrategy(path, network, name, ok, now)
}

func recordRatingLocked(network, name string, ok bool, now time.Time) bool {
	day := ratingDayOf(now)
	r := knownStrategies.ratings
	if r == nil {
		r = map[string]map[string][]ratingBucket{}
		knownStrategies.ratings = r
	}
	strats := r[network]
	if strats == nil {
		for len(r) >= maxKnownNetworks {
			evictRatingLocked(day)
		}
		strats = map[string][]ratingBucket{}
		r[network] = strats
	}
	b, known := strats[name]
	if !known && len(strats) >= maxRatedStrategies {
		return false
	}
	b = ratingLive(b, day)
	i := slices.IndexFunc(b, func(x ratingBucket) bool { return x[0] == day })
	if i < 0 {
		b = append(b, ratingBucket{day, 0, 0, 0})
		i = len(b) - 1
	}
	col := 2
	if ok {
		col = 1
	}
	if b[i][col] < ratingBucketMax {
		b[i][col]++
	}
	strats[name] = b
	ratingVersion.Add(1)
	return true
}

// evictRatingLocked drops the network with the oldest activity.
func evictRatingLocked(day int32) {
	oldest, at := "", int32(0)
	for k, strats := range knownStrategies.ratings {
		latest := int32(-1 << 30)
		for _, b := range strats {
			for _, x := range b {
				latest = max(latest, x[0])
			}
		}
		if oldest == "" || latest < at || latest == at && k < oldest {
			oldest, at = k, latest
		}
	}
	delete(knownStrategies.ratings, oldest)
}

// pruneRatingsLocked drops buckets older than ratingDays and empty entries.
func pruneRatingsLocked(now time.Time) {
	day := ratingDayOf(now)
	for k, strats := range knownStrategies.ratings {
		for name, b := range strats {
			if live := ratingLive(b, day); len(live) > 0 {
				strats[name] = live
			} else {
				delete(strats, name)
			}
		}
		if len(strats) == 0 {
			delete(knownStrategies.ratings, k)
		}
	}
}

// loadRatingsLocked merges a state file's ratings, validating every value.
func loadRatingsLocked(in map[string]map[string][]ratingBucket, now time.Time) {
	day := ratingDayOf(now)
	for network, strats := range in {
		if network == "" || len(network) > 64 {
			continue
		}
		for name, b := range strats {
			if name == "" || len(name) > maxStrategyName {
				continue
			}
			if len(b) > ratingDays*2 {
				b = b[:ratingDays*2]
			}
			for _, x := range ratingLive(b, day) {
				if x[1] < 0 || x[2] < 0 {
					continue
				}
				mergeBucketLocked(network, name, ratingBucket{x[0], min(x[1], ratingBucketMax), min(x[2], ratingBucketMax), max(0, min(x[3], x[2], ratingBucketMax))}, day)
			}
		}
	}
	ratingVersion.Add(1)
}

// mergeBucketLocked keeps the larger count when the day is already known:
// loading the same file twice must not double the counts.
func mergeBucketLocked(network, name string, x ratingBucket, day int32) {
	r := knownStrategies.ratings
	if r == nil {
		r = map[string]map[string][]ratingBucket{}
		knownStrategies.ratings = r
	}
	strats := r[network]
	if strats == nil {
		for len(r) >= maxKnownNetworks {
			evictRatingLocked(day)
		}
		strats = map[string][]ratingBucket{}
		r[network] = strats
	}
	b, known := strats[name]
	if !known && len(strats) >= maxRatedStrategies {
		return
	}
	for i := range b {
		if b[i][0] == x[0] {
			b[i][1], b[i][2], b[i][3] = max(b[i][1], x[1]), max(b[i][2], x[2]), max(b[i][3], x[3])
			return
		}
	}
	strats[name] = append(b, x)
}

// Ordering rule. Only strategies with at least ratingMinResults results
// (successes + failures) on this network in the last 7 days take part; all
// others stay exactly where they are in list. The participants are put in
// rating order (best first) and fill, in that order, the slots the
// participants have in list. To keep the order from flipping on small
// differences, the participants start in their previous relative order (prev,
// the last order returned; list order when there is none) and a participant
// moves ahead of its neighbour only when its rating is higher by at least
// ratingMargin; this repeats until no neighbours swap.
const (
	ratingMinResults = 5
	ratingMargin     = 0.05
)

func orderByRating(path, network string, list []strategy, prev []string, now time.Time) []strategy {
	knownStrategies.Lock()
	loadKnownLocked(path)
	day := ratingDayOf(now)
	strats := knownStrategies.ratings[network]
	rates := make([]float64, len(list))
	var rated []int // indices into list, in list order
	for i, s := range list {
		r := rateBuckets(s.name, strats[s.name], day)
		rates[i] = r.Rating
		if r.OK+r.Fail >= ratingMinResults {
			rated = append(rated, i)
		}
	}
	knownStrategies.Unlock()
	slots := slices.Clone(rated)
	at := func(i int) int {
		if j := slices.Index(prev, list[i].name); j >= 0 {
			return j
		}
		return len(prev) + i
	}
	sort.SliceStable(rated, func(a, b int) bool { return at(rated[a]) < at(rated[b]) })
	for changed := true; changed; {
		changed = false
		for k := 1; k < len(rated); k++ {
			if rates[rated[k]]-rates[rated[k-1]] >= ratingMargin-1e-9 {
				rated[k], rated[k-1] = rated[k-1], rated[k]
				changed = true
			}
		}
	}
	out := slices.Clone(list)
	for k, slot := range slots {
		out[slot] = list[rated[k]]
	}
	return out
}

// orderedStrategiesLocked is t.strategies in rating order for this network.
// The result is cached until a rating, the day or the list changes. Caller
// holds t.mu.
func (t *Tunnel) orderedStrategiesLocked(now time.Time) []strategy {
	if len(t.strategies) == 0 {
		return nil
	}
	ver, day := ratingVersion.Load(), ratingDayOf(now)
	if t.ordered != nil && t.orderVer == ver && t.orderDay == day && len(t.orderSrc) == len(t.strategies) {
		same := true
		for i, s := range t.strategies {
			if t.orderSrc[i] != s.name {
				same = false
				break
			}
		}
		if same {
			return t.ordered
		}
	}
	var prev []string
	for _, x := range t.ordered {
		prev = append(prev, x.name)
	}
	out := orderByRating(t.cfg.StateFile, t.ratingNetwork(), t.strategies, prev, now)
	t.orderSrc = t.orderSrc[:0]
	for _, s := range t.strategies {
		t.orderSrc = append(t.orderSrc, s.name)
	}
	t.ordered, t.orderVer, t.orderDay = out, ver, day
	// The line is for a change of the first place, at most once a minute;
	// a change held back is logged by a later pass.
	if t.orderFirst == "" {
		t.orderFirst = t.strategies[0].name
	}
	if out[0].name != t.orderFirst && (t.orderLogAt.IsZero() || now.Sub(t.orderLogAt) >= time.Minute) {
		t.orderFirst, t.orderLogAt = out[0].name, now
		t.log.add("smart order: %s", t.orderText(out, now))
	}
	return out
}

func (t *Tunnel) orderText(list []strategy, now time.Time) string {
	knownStrategies.Lock()
	strats := knownStrategies.ratings[t.ratingNetwork()]
	day := ratingDayOf(now)
	s := ""
	for i, x := range list {
		if i > 0 {
			s += ", "
		}
		s += fmt.Sprintf("%s %.2f", x.name, rateBuckets(x.name, strats[x.name], day).Rating)
	}
	knownStrategies.Unlock()
	return s
}

// ratingNetwork is this tunnel's network key, computed once.
func (t *Tunnel) ratingNetwork() string {
	t.ratingOnce.Do(func() {
		t.ratingKey = networkKey(t.cfg)
		if t.cfg.StateFile == "" {
			// Nothing is saved: keep the counts to this tunnel.
			t.ratingKey += "#" + strconv.FormatUint(ratingInstances.Add(1), 10)
		}
	})
	return t.ratingKey
}

// rateStrategy counts a smart result for a site: at most once per strategy
// and outcome per hour for each site entry.
func (t *Tunnel) rateStrategy(entry *siteEntry, name string, ok bool) bool {
	if name == "" || name == "smart" {
		return false
	}
	now := t.timeNow()
	if entry != nil && !entry.rateDue(name, ok, now) {
		return false
	}
	recordStrategy(t.cfg.StateFile, t.ratingNetwork(), name, ok, now)
	return true
}

// rateFreeze counts a freeze or an early stall of a smart connection (see
// ratingFreezeCap). cancel: the connection's success was counted.
func (t *Tunnel) rateFreeze(entry *siteEntry, name string, cancel bool) bool {
	if name == "" || name == "smart" {
		return true
	}
	now := t.timeNow()
	if entry != nil && !freezeDue(t.ratingNetwork(), entry, now) {
		return false
	}
	recordFreeze(t.cfg.StateFile, t.ratingNetwork(), name, cancel, now)
	return true
}

// freezeDue reports whether this site may still count a weighted failure
// today on network, and counts it. The counts are kept in RAM by network,
// site and day, so a network change or a router restart inside the process
// does not reset them; they are never written to the state file.
func freezeDue(network string, e *siteEntry, now time.Time) bool {
	day := ratingDayOf(now)
	key := network + "|" + e.name
	knownStrategies.Lock()
	defer knownStrategies.Unlock()
	if knownStrategies.freezeN == nil || knownStrategies.freezeDay != day || len(knownStrategies.freezeN) > maxFreezeCaps {
		knownStrategies.freezeDay, knownStrategies.freezeN = day, map[string]int{}
	}
	if knownStrategies.freezeN[key] >= ratingFreezeCap {
		return false
	}
	knownStrategies.freezeN[key]++
	return true
}

const maxFreezeCaps = 8192

// rateDue reports whether (name, ok) was not counted for this entry in the
// last hour, and marks it counted.
func (e *siteEntry) rateDue(name string, ok bool, now time.Time) bool {
	key := name + "-"
	if ok {
		key = name + "+"
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if at, seen := e.rated[key]; seen && now.Sub(at) < ratingDedupe && !now.Before(at) {
		return false
	}
	if e.rated == nil {
		e.rated = map[string]time.Time{}
	}
	e.rated[key] = now
	return true
}

// StrategyReport is the part of the status that shows how each smart
// strategy has done on this and the other saved networks over the last 7
// days. Networks are short hash prefixes; there are no names or addresses.
type StrategyReport struct {
	Networks []StrategyNetwork `json:"networks"`
}

// StrategyNetwork has one line per strategy:
// "tlsfrag:1 ok=12 fail=1 rating=0.87 days=3", best first.
type StrategyNetwork struct {
	Network string   `json:"network"`
	Current bool     `json:"current,omitempty"`
	Lines   []string `json:"lines"`
}

const strategyReportOthers = 5

func freezeText(k int) string {
	if k <= 0 {
		return ""
	}
	return fmt.Sprintf(" freeze=%d", k)
}

// strategyReport builds the report section; nil when nothing is counted.
func (t *Tunnel) strategyReport(now time.Time) *StrategyReport {
	cur := t.ratingNetwork()
	knownStrategies.Lock()
	loadKnownLocked(t.cfg.StateFile)
	day := ratingDayOf(now)
	type netRow struct {
		key    string
		latest int32
		rates  []strategyRate
	}
	var rows []netRow
	for k, strats := range knownStrategies.ratings {
		row := netRow{key: k}
		for name, b := range strats {
			r := rateBuckets(name, b, day)
			if !r.HasSample {
				continue
			}
			row.rates = append(row.rates, r)
			for _, x := range b {
				row.latest = max(row.latest, x[0])
			}
		}
		if len(row.rates) > 0 {
			rows = append(rows, row)
		}
	}
	knownStrategies.Unlock()
	if len(rows) == 0 {
		return nil
	}
	slices.SortFunc(rows, func(a, b netRow) int {
		switch {
		case a.key == cur && b.key != cur:
			return -1
		case b.key == cur && a.key != cur:
			return 1
		case a.latest != b.latest:
			return int(b.latest - a.latest)
		}
		return cmp.Compare(a.key, b.key)
	})
	rep := &StrategyReport{}
	others := 0
	for _, row := range rows {
		if row.key != cur {
			if others == strategyReportOthers {
				continue
			}
			others++
		}
		slices.SortFunc(row.rates, func(a, b strategyRate) int {
			switch {
			case a.Rating > b.Rating:
				return -1
			case a.Rating < b.Rating:
				return 1
			}
			return cmp.Compare(a.Name, b.Name)
		})
		n := StrategyNetwork{Network: row.key[:min(8, len(row.key))], Current: row.key == cur}
		for _, r := range row.rates {
			n.Lines = append(n.Lines, fmt.Sprintf("%s ok=%d fail=%d rating=%.2f days=%d%s", r.Name, r.OK, r.Fail, r.Rating, r.Days, freezeText(r.Freeze)))
		}
		rep.Networks = append(rep.Networks, n)
	}
	return rep
}
