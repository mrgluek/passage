package tunnel

import (
	"net"
	"net/netip"
	"sort"
	"sync"
	"time"
)

// A server does not stop in the middle of a TLS record on its own. The
// watch follows record boundaries in what a connection receives, and a
// stream that goes quiet inside a record, early in the connection, is
// frozen. A stream at rest between records (keep-alive, long poll) never is.
const (
	defaultFreezeQuiet = 10 * time.Second
	freezeMaxBytes     = 64 << 10
	freezeMaxAge       = time.Minute
	freezeMaxRecord    = 16<<10 + 2048 // a TLS record body, with the expansion allowed
	freezeLogInterval  = time.Minute
	freezeMaxKeys      = 64
	freezeReportTop    = 20
)

// Variable so tests can use a short quiet time.
var freezeQuiet = defaultFreezeQuiet

// freezeWatch is the per-connection state: a few integers and one timer.
type freezeWatch struct {
	mu        sync.Mutex
	started   time.Time
	off       bool // not TLS, past the limits, or done
	total     int64
	hdr       [5]byte
	hdrN      int
	remaining int // bytes of the current record body still to come
	timer     *time.Timer
	last      time.Time // of the last bytes
	onFreeze  func(kb int64)
}

func newFreezeWatch(onFreeze func(kb int64)) *freezeWatch {
	return &freezeWatch{started: time.Now(), onFreeze: onFreeze}
}

// feed takes bytes just read from the server.
func (f *freezeWatch) feed(b []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.off || len(b) == 0 {
		return
	}
	f.total += int64(len(b))
	for len(b) > 0 {
		if f.remaining > 0 {
			n := min(f.remaining, len(b))
			f.remaining -= n
			b = b[n:]
			continue
		}
		f.hdr[f.hdrN] = b[0]
		f.hdrN++
		b = b[1:]
		if f.hdrN >= 2 && f.hdr[1] != 0x03 || f.hdr[0] < 0x14 || f.hdr[0] > 0x17 {
			f.stopLocked()
			return
		}
		if f.hdrN == 5 {
			n := int(f.hdr[3])<<8 | int(f.hdr[4])
			if n > freezeMaxRecord {
				f.stopLocked()
				return
			}
			f.remaining, f.hdrN = n, 0
		}
	}
	if f.total > freezeMaxBytes || time.Since(f.started) > freezeMaxAge {
		f.stopLocked()
		return
	}
	f.last = time.Now()
	if f.remaining == 0 && f.hdrN == 0 {
		if f.timer != nil {
			f.timer.Stop()
		}
		return // at a record boundary: at rest is not a freeze
	}
	if f.timer == nil {
		f.timer = time.AfterFunc(freezeQuiet, f.fire)
		return
	}
	f.timer.Reset(freezeQuiet)
}

func (f *freezeWatch) fire() {
	f.mu.Lock()
	// A reset timer whose old expiry was already running sees fresh bytes.
	if f.off || time.Since(f.last) < freezeQuiet || f.remaining == 0 && f.hdrN == 0 {
		f.mu.Unlock()
		return
	}
	f.off = true
	kb := f.total / 1024
	f.mu.Unlock()
	f.onFreeze(kb)
}

func (f *freezeWatch) stopLocked() {
	f.off = true
	if f.timer != nil {
		f.timer.Stop()
	}
}

func (f *freezeWatch) stop() {
	f.mu.Lock()
	f.stopLocked()
	f.mu.Unlock()
}

// freezeTracker counts frozen connections for the report and the log. It
// holds no address: networks are /24 or /48 masks, groups are kind names.
type freezeTracker struct {
	mu     sync.Mutex
	total  int
	ways   map[string]int
	groups map[string]int
	nets   map[netip.Prefix]int
	kb     [4]int
	logged map[string]time.Time
	held   map[string]int
}

// FreezeNet is one network (masked) in a report.
type FreezeNet struct {
	Net   string `json:"net"`
	Count int    `json:"count"`
}

// FreezeSummary is the report's view of connections that stopped in the
// middle of a TLS record. KB buckets: size received at the freeze.
type FreezeSummary struct {
	Total    int            `json:"total"`
	Ways     map[string]int `json:"ways,omitempty"`
	Groups   map[string]int `json:"groups,omitempty"`
	Networks []FreezeNet    `json:"networks,omitempty"`
	KB       map[string]int `json:"kb,omitempty"`
}

var freezeBuckets = [...]string{"<4", "4-12", "12-20", "20-64"}

func freezeBucket(kb int64) int {
	switch {
	case kb < 4:
		return 0
	case kb < 12:
		return 1
	case kb < 20:
		return 2
	}
	return 3
}

func bump[K comparable](m *map[K]int, k K) {
	if *m == nil {
		*m = map[K]int{}
	}
	if _, ok := (*m)[k]; !ok && len(*m) >= freezeMaxKeys {
		return
	}
	(*m)[k]++
}

// freezeNet is the mask of the remote of c, when it is a plain address.
func freezeNet(c net.Conn) (netip.Prefix, bool) {
	ap, err := netip.ParseAddrPort(c.RemoteAddr().String())
	if err != nil {
		return netip.Prefix{}, false
	}
	return otherPrefix(ap.Addr()), true
}

// record counts one freeze and says whether the log line is due.
func (k *freezeTracker) record(group, way string, kb int64, net netip.Prefix, haveNet bool, now time.Time) (logIt bool, more int) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.total++
	bump(&k.ways, way)
	bump(&k.groups, group)
	if haveNet {
		bump(&k.nets, net)
	}
	k.kb[freezeBucket(kb)]++
	key := group + "/" + way
	if last, ok := k.logged[key]; ok && now.Sub(last) < freezeLogInterval {
		if k.held == nil {
			k.held = map[string]int{}
		}
		k.held[key]++
		return false, 0
	}
	if k.logged == nil {
		k.logged = map[string]time.Time{}
	}
	if len(k.logged) >= freezeMaxKeys {
		clear(k.logged)
		clear(k.held)
	}
	k.logged[key] = now
	more = k.held[key]
	delete(k.held, key)
	return true, more
}

func (k *freezeTracker) summary() *FreezeSummary {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.total == 0 {
		return nil
	}
	s := &FreezeSummary{Total: k.total, Ways: map[string]int{}, Groups: map[string]int{}, KB: map[string]int{}}
	for w, n := range k.ways {
		s.Ways[w] = n
	}
	for g, n := range k.groups {
		s.Groups[g] = n
	}
	for i, n := range k.kb {
		if n > 0 {
			s.KB[freezeBuckets[i]] = n
		}
	}
	for p, n := range k.nets {
		s.Networks = append(s.Networks, FreezeNet{Net: p.String(), Count: n})
	}
	sort.Slice(s.Networks, func(i, j int) bool {
		a, b := s.Networks[i], s.Networks[j]
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		return a.Net < b.Net
	})
	if len(s.Networks) > freezeReportTop {
		s.Networks = s.Networks[:freezeReportTop]
	}
	return s
}

// freezeGroupName is the group as reports and the log may show it.
func freezeGroupName(g *group) string {
	if g.kind == kindApp {
		return g.name
	}
	return kindNames[g.kind]
}

// noteFreeze counts a frozen connection and writes the log line when due.
func (t *Tunnel) noteFreeze(group, way string, kb int64, c net.Conn, viaTunnel bool) {
	var p netip.Prefix
	var ok bool
	if !viaTunnel && c != nil {
		p, ok = freezeNet(c)
	}
	now := t.timeNow()
	// A site freeze is logged by its siteNote line.
	if logIt, more := t.freezes.record(group, way, kb, p, ok, now); logIt && group != "site" {
		if more > 0 {
			t.log.add("frozen: %s %s after %d KB (+%d more)", group, way, kb, more)
		} else {
			t.log.add("frozen: %s %s after %d KB", group, way, kb)
		}
	}
}
