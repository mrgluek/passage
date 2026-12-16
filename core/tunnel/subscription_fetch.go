package tunnel

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	links "github.com/mrgluek/passage-link/link"
)

type SubscriptionDial = func(context.Context, string, string) (net.Conn, error)
type subscriptionPair struct {
	source string
	dial   int
}

const (
	subscriptionTunnelTimeout = 20 * time.Second
	subscriptionDirectStagger = 2 * time.Second
	subscriptionTunnelDelay   = 20 * time.Second
	subscriptionDirectBackoff = 30 * time.Minute
	subscriptionMaxRetryAfter = time.Hour
	// The plain direct try gets this much of the direct window; each later step at most subscriptionStepTimeout.
	subscriptionStepTimeout = 10 * time.Second
	// The compressed file is asked for first; it may take at most this much of
	// an attempt (and at most half of what is left). The windows above grow by
	// the same amount whenever it is asked for, so the first-format file keeps
	// its whole window. A source where the file is missing or unusable is not
	// asked for it again for subscriptionZMissingFor; one that answered and
	// then stalled for the shorter subscriptionZStalledFor, so a slow link does
	// not pay the compressed request on every refresh of a retry series.
	subscriptionZMissingFor = 30 * time.Minute
	subscriptionZStalledFor = 5 * time.Minute
	// When the compressed file of a source is not newer than what is stored,
	// the first-format file of that source is asked for as well, at most this
	// often per source and subscription (with a tag, so a repeat is a 304): a
	// source that kept an old compressed file cannot hide a newer first-format
	// one.
	subscriptionLegacyProbeEvery = 24 * time.Hour
)

// Variables so that tests can shrink the windows.
var (
	subscriptionPlainTimeout = 20 * time.Second
	subscriptionZTimeout     = 5 * time.Second
)

type subscriptionNetworkSource struct {
	network string
	source  string
}

// SubscriptionRefresher remembers successful pairs and source backoffs.
type SubscriptionRefresher struct {
	mu           sync.Mutex
	last         map[string]subscriptionPair
	directFailed map[subscriptionNetworkSource]time.Time
	retryAfter   map[string]time.Time
	// zMissing remembers (source, subscription) pairs without a usable
	// compressed file; legacyProbe when the first-format file was last compared.
	zMissing    map[string]time.Time
	legacyProbe map[string]subscriptionProbe

	directTimeout time.Duration
	directDial    SubscriptionDial
	// directSteps lists the dials tried after the plain one fails without any
	// answer; set per refresh, read under mu.
	directSteps func() []SubscriptionDial
}

type subscriptionProbe struct {
	until time.Time
	tag   string
}

// subscriptionZKey names one subscription at one source: the compressed file
// is published per subscription, so a miss for one says nothing about another.
func subscriptionZKey(source, id string) string { return strings.TrimRight(source, "/") + "|" + id }

type SubscriptionRefreshResult struct {
	Config  Config `json:"config"`
	Changed bool   `json:"changed"`
}

type subscriptionFetchResult struct {
	stats      subscriptionFetchStats
	pair       subscriptionPair
	blob       []byte
	etag, code string
	z          bool // blob is a compressed file
	// attempt and dial let the same source be asked again for the
	// first-format file when a compressed one opens but cannot be applied.
	attempt context.Context
	dial    SubscriptionDial
}

// subscriptionZStallKey names a stalled compressed request on one path to a
// source: a stall on one path says nothing about the other.
func subscriptionZStallKey(zKey string, tunnel bool) string {
	if tunnel {
		return zKey + "|tunnel"
	}
	return zKey + "|direct"
}

// Refresh staggers direct requests before starting the tunnel race.
func (r *SubscriptionRefresher) Refresh(ctx context.Context, cfg Config, dialers []SubscriptionDial) SubscriptionRefreshResult {
	r.mu.Lock()
	defer r.mu.Unlock()

	now := time.Now()
	maps.DeleteFunc(r.directFailed, func(_ subscriptionNetworkSource, until time.Time) bool { return !now.Before(until) })
	maps.DeleteFunc(r.retryAfter, func(_ string, until time.Time) bool { return !now.Before(until) })
	maps.DeleteFunc(r.zMissing, func(_ string, until time.Time) bool { return !now.Before(until) })
	maps.DeleteFunc(r.legacyProbe, func(_ string, p subscriptionProbe) bool {
		return !now.Before(p.until.Add(4 * subscriptionLegacyProbeEvery))
	})
	cfg.Subscriptions = slices.Clone(cfg.Subscriptions)
	out := SubscriptionRefreshResult{Config: cfg}
	busy := make(map[string]bool)
	network := networkKey(cfg)
	for index, sub := range cfg.Subscriptions {
		if ctx.Err() != nil {
			break
		}
		if !sub.Closed {
			r.refreshSubscription(ctx, &out, index, dialers, network, busy)
		}
	}
	return out
}

func (r *SubscriptionRefresher) refreshSubscription(ctx context.Context, out *SubscriptionRefreshResult, index int, dialers []SubscriptionDial, network string, busy map[string]bool) {
	sub := out.Config.Subscriptions[index]
	sub.SourceStats = sub.retainedSourceStats()
	started := time.Now()
	sub.LastTry = started.Unix()
	sub.LastError = "network"
	key := network + ":" + sub.ID
	last := r.last[key]
	directIndex := len(dialers)
	direct := r.directDial
	if direct == nil {
		direct = (&net.Dialer{}).DialContext
	}
	var steps []SubscriptionDial
	if r.directSteps != nil {
		steps = r.directSteps()
	}
	available := func(pair subscriptionPair) bool {
		source := strings.TrimRight(pair.source, "/")
		return !busy[source] && !started.Before(r.retryAfter[source])
	}
	tunnelPairs := slices.DeleteFunc(subscriptionPairs(sub.Sources, 0, directIndex, last), func(pair subscriptionPair) bool {
		return !available(pair)
	})
	// Direct sources that failed lately are left for last: tried only if the
	// tunnel tier gets no answer either, so a stale mark cannot lock a refresh out.
	var deferred []subscriptionPair
	directPairs := slices.DeleteFunc(subscriptionPairs(sub.Sources, directIndex, directIndex+1, subscriptionPair{last.source, directIndex}), func(pair subscriptionPair) bool {
		source := strings.TrimRight(pair.source, "/")
		if !available(pair) {
			return true
		}
		if len(tunnelPairs) > 0 && started.Before(r.directFailed[subscriptionNetworkSource{network, source}]) {
			deferred = append(deferred, pair)
			return true
		}
		return false
	})

	race, cancelRace := context.WithCancel(ctx)
	defer cancelRace()
	directTimeout := r.directTimeout
	if directTimeout <= 0 {
		directTimeout = 40*time.Second + time.Duration(1+len(steps))*zExtra()
	}
	directCtx, cancelDirect := context.WithTimeout(race, directTimeout)
	defer cancelDirect()
	cancelTunnel := func() {}
	defer func() { cancelTunnel() }()

	results := make(chan subscriptionFetchResult, len(directPairs)+len(tunnelPairs)+len(deferred))
	fetching := sub
	pending := 0
	launch := func(attempt context.Context, pair subscriptionPair, dial SubscriptionDial) {
		pending++
		zKey := subscriptionZKey(pair.source, fetching.ID)
		tunnel := pair.dial < directIndex
		skipZ := started.Before(r.zMissing[zKey]) || started.Before(r.zMissing[subscriptionZStallKey(zKey, tunnel)])
		probe := r.legacyProbe[zKey]
		go func() {
			stats := subscriptionFetchStats{tunnel: tunnel, skipZ: skipZ, probeDue: !started.Before(probe.until), probeTag: probe.tag}
			start := time.Now()
			var blob []byte
			var etag, code string
			if pair.dial < directIndex || len(steps) == 0 {
				blob, etag, code = fetchSubscriptionWithStats(attempt, fetching, pair.source, dial, &stats)
			} else {
				blob, etag, code = fetchSubscriptionLadder(attempt, fetching, pair.source, dial, steps, &stats)
			}
			stats.elapsed = time.Since(start)
			results <- subscriptionFetchResult{stats, pair, blob, etag, code, stats.z, attempt, dial}
		}()
	}
	// A source that gave a valid signed file directly is not asked again through the tunnel.
	answered := map[string]bool{}
	var directTimer, tunnelTimer *time.Timer
	var nextDirect, nextTunnel <-chan time.Time
	startTunnel := func() {
		nextTunnel, nextDirect = nil, nil
		var attempt context.Context
		attempt, cancelTunnel = context.WithTimeout(race, subscriptionTunnelTimeout+zExtra())
		for _, pair := range tunnelPairs {
			if !answered[strings.TrimRight(pair.source, "/")] {
				launch(attempt, pair, dialers[pair.dial])
			}
		}
	}
	cutoff := started.Add(subscriptionTunnelDelay)
	startDirect := func() {
		pair := directPairs[0]
		directPairs = directPairs[1:]
		launch(directCtx, pair, direct)
		nextDirect = nil
		if len(directPairs) > 0 && time.Until(cutoff) > subscriptionDirectStagger {
			if directTimer == nil {
				directTimer = time.NewTimer(subscriptionDirectStagger)
			} else {
				directTimer.Reset(subscriptionDirectStagger)
			}
			nextDirect = directTimer.C
		}
	}
	if len(directPairs) > 0 {
		startDirect()
		if len(tunnelPairs) > 0 {
			tunnelTimer = time.NewTimer(time.Until(cutoff))
			nextTunnel = tunnelTimer.C
			defer tunnelTimer.Stop()
		}
	} else if len(tunnelPairs) > 0 {
		startTunnel()
	}
	if directTimer != nil {
		defer directTimer.Stop()
	}

	succeeded, tunnelWon := false, false
	// "Unchanged" is an answer, but another source may hold a newer file, so
	// the first one is kept and accepted only if no source delivers one.
	var held *subscriptionFetchResult
	heldApplied := false
	accept := func(result subscriptionFetchResult, code string) {
		pair, stats := result.pair, result.stats
		sub.LastError = code
		sub.LastOK = time.Now().Unix()
		sub.ETag, sub.ETagSource, sub.ETagZ = result.etag, pair.source, result.z
		if r.last == nil || len(r.last) >= 128 {
			r.last = make(map[string]subscriptionPair)
		}
		r.last[key] = pair
		if result.z {
			zKey := subscriptionZKey(pair.source, sub.ID)
			delete(r.zMissing, zKey)
			delete(r.zMissing, subscriptionZStallKey(zKey, stats.tunnel))
		}
		succeeded, tunnelWon = true, stats.tunnel
		nextDirect, nextTunnel = nil, nil
		cancelRace()
	}
	record := func(result subscriptionFetchResult) {
		pending--
		pair, stats, code := result.pair, result.stats, result.code
		source := strings.TrimRight(pair.source, "/")
		directKey := subscriptionNetworkSource{network, source}
		sub.recordSourceFetch(pair.source, stats)
		zKey := subscriptionZKey(source, sub.ID)
		if stats.zMissing {
			r.holdZ(zKey, subscriptionZMissingFor)
		} else if stats.zStalled {
			r.holdZ(subscriptionZStallKey(zKey, stats.tunnel), subscriptionZStalledFor)
		}
		if stats.probed {
			if r.legacyProbe == nil {
				r.legacyProbe = make(map[string]subscriptionProbe)
			}
			r.legacyProbe[subscriptionZKey(source, sub.ID)] = subscriptionProbe{until: time.Now().Add(subscriptionLegacyProbeEvery), tag: stats.probeTagOut}
		}
		// A direct attempt that got no answer for a few seconds and was cut off
		// when the tunnel won counts as failed too, so the wait is not repeated.
		silent := tunnelWon && stats.failure == "canceled" && !stats.answered && stats.elapsed >= 2*subscriptionDirectStagger
		if !stats.tunnel && (silent || stats.failure == "net" || stats.failure == "timeout" || stats.failure == "refused") {
			if r.directFailed == nil {
				r.directFailed = make(map[subscriptionNetworkSource]time.Time)
			}
			r.directFailed[directKey] = time.Now().Add(subscriptionDirectBackoff)
		}
		if stats.busyStatus != 0 {
			busy[source] = true
			if !stats.retryAfter.IsZero() {
				if r.retryAfter == nil {
					r.retryAfter = make(map[string]time.Time)
				}
				if stats.retryAfter.After(r.retryAfter[source]) {
					r.retryAfter[source] = stats.retryAfter
				}
			}
			if nextTunnel != nil {
				tunnelPairs = slices.DeleteFunc(tunnelPairs, func(pair subscriptionPair) bool {
					return strings.TrimRight(pair.source, "/") == source
				})
				if len(tunnelPairs) == 0 {
					nextTunnel = nil
				}
			}
		}
		if succeeded {
			return
		}
		applied := false
		if code == "" {
			id, _ := hex.DecodeString(sub.ID)
			open := links.OpenSubFile
			if result.z {
				open = links.OpenSubFileZ
			}
			opened, err := open(result.blob, id, sub.ReadKey, ed25519.PublicKey(sub.Signer))
			if err != nil {
				sub.recordSourceFetch(pair.source, subscriptionFetchStats{failure: "bad", tunnel: stats.tunnel})
				sub.LastError = subscriptionError(err)
				return
			}
			candidate, err := ApplySubFileZ(out.Config, sub, opened.Bundle, result.z)
			if errors.Is(err, links.ErrNotNewer) {
				code = "unchanged"
			} else if err != nil && result.z && result.attempt.Err() == nil {
				// A compressed file that opens but cannot be applied here (it may
				// carry more than this configuration takes): the same source is
				// asked for the first-format file at once, and the compressed one
				// is left alone there for a while.
				r.holdZ(zKey, subscriptionZMissingFor)
				sub.LastError = subscriptionError(err)
				launch(result.attempt, pair, result.dial)
				return
			} else if err != nil {
				sub.recordSourceFetch(pair.source, subscriptionFetchStats{failure: "bad", tunnel: stats.tunnel})
				sub.LastError = subscriptionError(err)
				return
			} else {
				// The same revision applied again after an upgrade only records the
				// new schema when nothing visible changed, so the proxy is not restarted.
				sameRevision := sub.Revision == opened.Bundle.Revision
				unchanged := sameRevision && sameApplied(out.Config, candidate, index)
				out.Config = candidate
				sourceStats := sub.SourceStats
				sub = candidate.Subscriptions[index]
				sub.SourceStats = sourceStats
				if !unchanged {
					out.Changed = true
				}
				if sameRevision {
					// Not newer than what a source may still hold: keep asking the others.
					code = "unchanged"
					applied = true
				}
			}
		}
		if code != "" && code != "unchanged" {
			sub.LastError = code
			return
		}
		// Any valid answer, even one that is not used, counts as the source working.
		sub.recordSourceOK(pair.source, stats.tunnel, stats.elapsed)
		answered[source] = true
		if !stats.tunnel {
			delete(r.directFailed, directKey)
		}
		if code == "unchanged" {
			// The answer that applied the compressed file of the same revision
			// is the one whose tag and source are kept.
			if held == nil || applied || !held.z && result.z && !heldApplied {
				result.code = code
				held = &result
				heldApplied = heldApplied || applied
			}
			// A stale answer from one source says nothing about the others: the
			// tunnel tier and the deferred direct pass still run.
			return
		}
		accept(result, code)
	}
	drain := func() {
		for pending > 0 {
			select {
			case result := <-results:
				record(result)
			default:
				return
			}
		}
	}
	done := ctx.Done()
	loop := func() {
		for pending > 0 || nextDirect != nil || nextTunnel != nil {
			select {
			case result := <-results:
				record(result)
				// Every direct attempt has ended without an answer: nothing to wait for.
				if !succeeded && pending == 0 && nextDirect == nil && nextTunnel != nil && race.Err() == nil {
					startTunnel()
				}
			case <-nextDirect:
				drain()
				nextDirect = nil
				if !succeeded && directCtx.Err() == nil && time.Now().Before(cutoff) {
					startDirect()
				}
			case <-nextTunnel:
				drain()
				if nextTunnel != nil && race.Err() == nil {
					startTunnel()
				}
				nextTunnel = nil
			case <-done:
				done, nextDirect, nextTunnel = nil, nil, nil
			}
		}
	}
	loop()
	deferred = slices.DeleteFunc(deferred, func(pair subscriptionPair) bool {
		return !available(pair) || answered[strings.TrimRight(pair.source, "/")]
	})
	if !succeeded && len(deferred) > 0 && ctx.Err() == nil {
		directPairs, deferred = deferred, nil
		second, cancelSecond := context.WithTimeout(race, directTimeout)
		defer cancelSecond()
		directCtx = second
		cutoff = time.Now().Add(subscriptionTunnelDelay)
		startDirect()
		loop()
	}
	if !succeeded && held != nil {
		accept(*held, "unchanged")
	}
	sub.SourceStats = sub.retainedSourceStats()
	out.Config.Subscriptions[index] = sub
}

// holdZ keeps the compressed file from being asked for under key until the
// hold ends; a shorter hold never cuts a longer one.
func (r *SubscriptionRefresher) holdZ(key string, hold time.Duration) {
	if r.zMissing == nil {
		r.zMissing = make(map[string]time.Time)
	}
	if until := time.Now().Add(hold); until.After(r.zMissing[key]) {
		r.zMissing[key] = until
	}
}

func subscriptionPairs(sources []string, first, end int, last subscriptionPair) []subscriptionPair {
	var pairs []subscriptionPair
	for di := first; di < end; di++ {
		for _, source := range sources {
			pairs = append(pairs, subscriptionPair{source, di})
		}
	}
	for i := range pairs {
		if pairs[i] == last {
			copy(pairs[1:i+1], pairs[:i])
			pairs[0] = last
			break
		}
	}
	return pairs
}

// fetchSubscriptionLadder tries the plain dial, then each step in turn, but
// only while the network gave no answer at all: any reply, even an error
// status or a bad file, ends the ladder. The steps share the caller's
// deadline, so the whole ladder stays within it.
func fetchSubscriptionLadder(ctx context.Context, sub Subscription, source string, plain SubscriptionDial, steps []SubscriptionDial, stats *subscriptionFetchStats) ([]byte, string, string) {
	dials := append([]SubscriptionDial{plain}, steps...)
	var blob []byte
	var etag, code string
	for i, dial := range dials {
		limit := subscriptionStepTimeout
		if i == 0 {
			limit = subscriptionPlainTimeout
		}
		if !stats.skipZ {
			limit += zExtra()
		}
		step, cancel := context.WithTimeout(ctx, limit)
		*stats = subscriptionFetchStats{skipZ: stats.skipZ, probeDue: stats.probeDue, probeTag: stats.probeTag}
		blob, etag, code = fetchSubscriptionWithStats(step, sub, source, dial, stats)
		cancel()
		if code != "network" || stats.answered || ctx.Err() != nil {
			break
		}
	}
	return blob, etag, code
}

func fetchSubscription(ctx context.Context, sub Subscription, source string, dial SubscriptionDial) ([]byte, string, string) {
	return fetchSubscriptionWithStats(ctx, sub, source, dial, &subscriptionFetchStats{})
}

func fetchSubscriptionWithStats(ctx context.Context, sub Subscription, source string, dial SubscriptionDial, stats *subscriptionFetchStats) ([]byte, string, string) {
	u, err := url.Parse(source)
	if err != nil || u.Host == "" || (u.Scheme != "https" && !(subscriptionTestHTTP && u.Scheme == "http")) || u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(source, "#") || strings.Contains(source, "\\") {
		stats.failure = "http"
		return nil, "", "http"
	}
	id, err := hex.DecodeString(sub.ID)
	if err != nil || len(id) != 16 {
		stats.failure = "bad"
		return nil, "", "decrypt"
	}
	base := strings.TrimRight(source, "/") + "/" + sub.ID
	window := 40 * time.Second
	if !stats.skipZ {
		window += zExtra()
	}
	attempt, cancel := context.WithTimeout(ctx, window)
	defer cancel()
	var answered, connected atomic.Bool
	defer func() { stats.answered = stats.answered || answered.Load() }()
	// The transport detaches its dial context from request cancellation.
	transport := &http.Transport{DialContext: func(_ context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(attempt, network, address)
		if err != nil {
			return nil, err
		}
		connected.Store(true)
		return &subscriptionResponseConn{Conn: conn, answered: &answered}, nil
	}, DisableCompression: true, TLSClientConfig: &tls.Config{NextProtos: []string{"http/1.1"}}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if !stats.skipZ && !subscriptionTestNoZ {
		budget := subscriptionZTimeout
		if deadline, ok := attempt.Deadline(); ok {
			budget = min(budget, time.Until(deadline)/2)
		}
		zctx, cancelZ := context.WithTimeout(attempt, budget)
		file := fetchSubscriptionFile(zctx, client, sub, source, base+".z.bin", true, stats, &answered, "")
		outOfBudget := zctx.Err() != nil
		cancelZ()
		var revision uint64
		usable := false
		if file.code == "" {
			revision, usable = file.usable(sub)
		}
		switch {
		case usable && (revision > sub.Revision || sub.Schema < subscriptionSchema || !sub.AppliedZ):
			// New content, or the same revision that was applied from the
			// first-format file (or by an older app) and is applied from this one.
			stats.z = true
			return file.blob, file.etag, ""
		case usable || file.code == "unchanged":
			// Nothing new in the compressed file. A source that kept an old
			// one may hold a newer first-format file: compare, now and then.
			stats.z = true
			if blob, etag := probeSubscriptionLegacy(attempt, client, sub, source, base+".bin", stats, &answered); blob != nil {
				stats.z = false
				return blob, etag, ""
			}
			if usable {
				return file.blob, file.etag, ""
			}
			return nil, file.etag, "unchanged"
		case file.code == "http" && stats.busyStatus != 0:
			// A busy source: the first-format file would meet the same. Without
			// a time to come back, the busy answer may belong to the compressed
			// name only, so the next refresh asks for the first-format file.
			stats.zStalled = stats.retryAfter.IsZero()
			return nil, "", "http"
		case file.code == "network" && (attempt.Err() != nil || !outOfBudget && !answered.Load() && !connected.Load()):
			// The whole attempt ended, or the dial failed outright: a second
			// request would meet the same.
			return nil, "", "network"
		case file.code == "network":
			// The compressed request ran out of its own budget or failed, answered
			// or not: the first-format file still gets the whole original window
			// and the failure is not held against the source. The compressed
			// request is not repeated for a few minutes.
			stats.zStalled = true
		default:
			// Missing, too large or unusable: take the first-format file and
			// leave the compressed one alone at this source for a while.
			stats.zMissing = true
		}
		if attempt.Err() != nil {
			stats.failure = "canceled"
			stats.zMissing, stats.zStalled = false, false
			return nil, "", "network"
		}
		stats.failure, stats.busyStatus, stats.retryAfter = "", 0, time.Time{}
	}
	file := fetchSubscriptionFile(attempt, client, sub, source, base+".bin", false, stats, &answered, "")
	if file.code != "" && file.code != "unchanged" {
		// Only a source that gave the first-format file shows that the
		// compressed one is missing or slow there, not a path that fails.
		stats.zMissing, stats.zStalled = false, false
	}
	return file.blob, file.etag, file.code
}

type subscriptionFile struct {
	blob       []byte
	etag, code string
	status     int
}

// usable reports whether a compressed file opens and is not older than the
// stored revision; a file that is not usable is left for the first-format one.
func (f subscriptionFile) usable(sub Subscription) (uint64, bool) {
	id, err := hex.DecodeString(sub.ID)
	if err != nil {
		return 0, false
	}
	opened, err := links.OpenSubFileZ(f.blob, id, sub.ReadKey, ed25519.PublicKey(sub.Signer))
	if err != nil || errors.Is(links.CheckRevision(sub.Revision, opened.Bundle.Revision), links.ErrRollback) {
		return 0, false
	}
	return opened.Bundle.Revision, true
}

// zExtra is how much longer an attempt may last when the compressed file is
// asked for first.
func zExtra() time.Duration {
	if subscriptionTestNoZ {
		return 0
	}
	return subscriptionZTimeout
}

// probeSubscriptionLegacy asks for the first-format file next to a compressed
// file that has nothing new, when the last comparison at this source is old
// enough. It returns the file only if it is a newer revision than the stored
// one; any other outcome (not there, same revision, failure) is not an error:
// the compressed file stands.
func probeSubscriptionLegacy(attempt context.Context, client *http.Client, sub Subscription, source, address string, stats *subscriptionFetchStats, answered *atomic.Bool) ([]byte, string) {
	if !stats.probeDue || attempt.Err() != nil {
		return nil, ""
	}
	file := fetchSubscriptionFile(attempt, client, sub, source, address, false, stats, answered, stats.probeTag)
	stats.failure, stats.busyStatus, stats.retryAfter = "", 0, time.Time{}
	if file.code == "network" {
		// No answer: the comparison is due again next time, with the old tag.
		return nil, ""
	}
	stats.probed, stats.probeTagOut = true, ""
	if file.code == "unchanged" {
		stats.probeTagOut = file.etag
		return nil, ""
	}
	if file.code != "" {
		return nil, ""
	}
	id, err := hex.DecodeString(sub.ID)
	if err != nil {
		return nil, ""
	}
	opened, err := links.OpenSubFile(file.blob, id, sub.ReadKey, ed25519.PublicKey(sub.Signer))
	if err != nil {
		return nil, ""
	}
	if opened.Bundle.Revision > sub.Revision {
		return file.blob, file.etag
	}
	stats.probeTagOut = file.etag
	return nil, ""
}

// fetchSubscriptionFile makes one request. It answers with the body (at most
// the cap of its format) or a code; the tag is used for a conditional request
// only when it belongs to the same file.
func fetchSubscriptionFile(attempt context.Context, client *http.Client, sub Subscription, source, address string, z bool, stats *subscriptionFetchStats, answered *atomic.Bool, tag string) subscriptionFile {
	fail := func(code string) subscriptionFile { return subscriptionFile{code: code} }
	req, err := http.NewRequestWithContext(attempt, http.MethodGet, address, nil)
	if err != nil {
		stats.failure = "http"
		return fail("http")
	}
	if tag == "" && sub.ETag != "" && sub.ETagSource == source && sub.ETagZ == z && sub.Schema >= subscriptionSchema && (!z || sub.AppliedZ) {
		tag = sub.ETag
	}
	conditional := tag != ""
	if conditional {
		req.Header.Set("If-None-Match", tag)
	}
	stats.started = true
	resp, err := client.Do(req)
	stats.answered = stats.answered || resp != nil
	if err != nil {
		if errors.Is(attempt.Err(), context.Canceled) {
			stats.failure = "canceled"
		} else {
			stats.failure = subscriptionNetworkFailure(err)
		}
		return fail("network")
	}
	defer resp.Body.Close()
	etag := resp.Header.Get("ETag")
	if len(etag) > 4096 {
		etag = ""
	}
	if resp.StatusCode == http.StatusNotModified {
		if !conditional || sub.Revision == 0 {
			stats.failure = "http"
			return subscriptionFile{code: "http", status: resp.StatusCode}
		}
		if etag == "" {
			etag = tag
		}
		return subscriptionFile{etag: etag, code: "unchanged", status: resp.StatusCode}
	}
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 && resp.StatusCode <= 599 {
			stats.busyStatus = resp.StatusCode
			stats.retryAfter = subscriptionRetryAfter(resp.Header.Get("Retry-After"), time.Now())
		}
		// Read the small body so the connection can carry the next request.
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		stats.failure = "http"
		return subscriptionFile{code: "http", status: resp.StatusCode}
	}
	limit := int64(links.MaxSubFileBytes + links.SubFileOverhead)
	if z {
		limit = int64(links.MaxSubFileBytesZ + links.SubFileOverhead)
	}
	if resp.ContentLength > limit {
		stats.failure = "bad"
		return fail("size")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		if errors.Is(attempt.Err(), context.Canceled) {
			stats.failure = "canceled"
		} else {
			stats.failure = subscriptionNetworkFailure(err)
		}
		return fail("network")
	}
	if int64(len(raw)) > limit {
		stats.failure = "bad"
		return fail("size")
	}
	return subscriptionFile{blob: raw, etag: etag, status: resp.StatusCode}
}

func subscriptionNetworkFailure(err error) string {
	if errors.Is(err, context.Canceled) {
		return "canceled"
	}
	// The exits refuse destinations that are not on their lists: unlike a
	// network failure this says where the source can be reached instead.
	if errors.Is(err, errDestinationRefused) && !errors.Is(err, errDestinationUnreachable) {
		return "refused"
	}
	var timeout net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &timeout) && timeout.Timeout() {
		return "timeout"
	}
	return "net"
}

type subscriptionResponseConn struct {
	net.Conn
	answered *atomic.Bool
}

func (c *subscriptionResponseConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.answered.Store(true)
	}
	return n, err
}

func subscriptionRetryAfter(value string, now time.Time) time.Time {
	seconds, err := strconv.ParseUint(value, 10, 64)
	if err == nil || errors.Is(err, strconv.ErrRange) {
		return now.Add(time.Duration(min(seconds, uint64(subscriptionMaxRetryAfter/time.Second))) * time.Second)
	}
	if date, err := http.ParseTime(value); err == nil && date.After(now) {
		return now.Add(min(date.Sub(now), subscriptionMaxRetryAfter))
	}
	return time.Time{}
}
