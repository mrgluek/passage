package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Destinations given as IP literals ("other") are not probed. The tracker
// counts how their connections end, per address for the user's own screen
// and per network (IPv4 /24, IPv6 /48) and port for reports and the log.
const (
	maxOtherAddrs    = 256 // tracked addresses; the oldest is dropped first
	maxOtherNets     = 128 // tracked networks
	otherReportTop   = 20  // networks listed in a report
	otherLogTop      = 5   // networks in a log line
	otherLogInterval = 5 * time.Minute
)

type otherOutcome int

const (
	otherOK otherOutcome = iota
	otherStalled
	otherFailed
	otherRefused
)

type otherCounts struct {
	OK      int       `json:"ok"`
	Stalled int       `json:"stalled"` // no first reply
	Failed  int       `json:"failed"`
	Refused int       `json:"refused"`
	Last    time.Time `json:"last"`
}

func (c *otherCounts) add(o otherOutcome, now time.Time) {
	switch o {
	case otherOK:
		c.OK++
	case otherStalled:
		c.Stalled++
	case otherFailed:
		c.Failed++
	case otherRefused:
		c.Refused++
	}
	c.Last = now
}

func (c otherCounts) total() int { return c.OK + c.Stalled + c.Failed + c.Refused }

type otherNetKey struct {
	prefix netip.Prefix
	port   uint16
}

type otherTracker struct {
	mu        sync.Mutex
	addrs     map[netip.AddrPort]*otherCounts
	nets      map[otherNetKey]*otherCounts
	loggedSig string
	loggedAt  time.Time
}

// OtherNet is one network and port in a report. It never holds an address.
type OtherNet struct {
	Net  string `json:"net"` // 192.0.2.0/24 or 2001:db8::/48
	Port int    `json:"port"`
	otherCounts
}

// OtherSummary is the report's view of the "other" group: the busiest
// networks, and how many more there were.
type OtherSummary struct {
	Networks []OtherNet `json:"networks"`
	More     int        `json:"more,omitempty"`
}

// OtherAddr is one address for the user's own screen only.
type OtherAddr struct {
	Addr string `json:"addr"`
	Port int    `json:"port"`
	otherCounts
}

func otherPrefix(ip netip.Addr) netip.Prefix {
	ip = ip.Unmap().WithZone("")
	bits := 48
	if ip.Is4() {
		bits = 24
	}
	p, _ := ip.Prefix(bits)
	return p
}

// recordOther notes how a connection to addr (an IP literal) ended.
func (t *Tunnel) recordOther(addr string, o otherOutcome) {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return
	}
	ap = netip.AddrPortFrom(ap.Addr().Unmap().WithZone(""), ap.Port())
	t.others.record(ap, o, t.timeNow())
}

func (k *otherTracker) record(ap netip.AddrPort, o otherOutcome, now time.Time) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.addrs == nil {
		k.addrs = map[netip.AddrPort]*otherCounts{}
		k.nets = map[otherNetKey]*otherCounts{}
	}
	a := k.addrs[ap]
	if a == nil {
		if len(k.addrs) >= maxOtherAddrs {
			evictOldest(k.addrs)
		}
		a = &otherCounts{}
		k.addrs[ap] = a
	}
	a.add(o, now)
	key := otherNetKey{otherPrefix(ap.Addr()), ap.Port()}
	n := k.nets[key]
	if n == nil {
		if len(k.nets) >= maxOtherNets {
			evictOldest(k.nets)
		}
		n = &otherCounts{}
		k.nets[key] = n
	}
	n.add(o, now)
}

func evictOldest[K comparable](m map[K]*otherCounts) {
	var oldest K
	var at time.Time
	first := true
	for key, c := range m {
		if first || c.Last.Before(at) {
			oldest, at, first = key, c.Last, false
		}
	}
	delete(m, oldest)
}

// summary lists up to top networks by count; the rest are counted.
func (k *otherTracker) summary(top int) *OtherSummary {
	k.mu.Lock()
	defer k.mu.Unlock()
	if len(k.nets) == 0 {
		return nil
	}
	rows := make([]OtherNet, 0, len(k.nets))
	for key, c := range k.nets {
		rows = append(rows, OtherNet{Net: key.prefix.String(), Port: int(key.port), otherCounts: *c})
	}
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		switch {
		case a.total() != b.total():
			return a.total() > b.total()
		case !a.Last.Equal(b.Last):
			return a.Last.After(b.Last)
		case a.Net != b.Net:
			return a.Net < b.Net
		}
		return a.Port < b.Port
	})
	s := &OtherSummary{}
	if len(rows) > top {
		s.More = len(rows) - top
		rows = rows[:top]
	}
	for i := range rows {
		rows[i].Last = rows[i].Last.UTC()
	}
	s.Networks = rows
	return s
}

// OtherAddresses lists the tracked addresses, busiest first. They are for
// the user's own screen: never put them in a report or the log.
func (t *Tunnel) OtherAddresses() []OtherAddr {
	k := &t.others
	k.mu.Lock()
	defer k.mu.Unlock()
	rows := make([]OtherAddr, 0, len(k.addrs))
	for ap, c := range k.addrs {
		rows = append(rows, OtherAddr{Addr: ap.Addr().String(), Port: int(ap.Port()), otherCounts: *c})
	}
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		switch {
		case a.total() != b.total():
			return a.total() > b.total()
		case !a.Last.Equal(b.Last):
			return a.Last.After(b.Last)
		case a.Addr != b.Addr:
			return a.Addr < b.Addr
		}
		return a.Port < b.Port
	})
	for i := range rows {
		rows[i].Last = rows[i].Last.UTC()
	}
	return rows
}

// logOther writes the summary to the log when it changed, at most every
// otherLogInterval.
func (t *Tunnel) logOther(now time.Time) {
	k := &t.others
	k.mu.Lock()
	due := !k.loggedAt.IsZero() && now.Sub(k.loggedAt) < otherLogInterval
	k.mu.Unlock()
	if due {
		return
	}
	s := k.summary(otherLogTop)
	if s == nil {
		return
	}
	var parts []string
	for _, n := range s.Networks {
		parts = append(parts, fmt.Sprintf("%s:%d ok %d, no reply %d, failed %d, refused %d", n.Net, n.Port, n.OK, n.Stalled, n.Failed, n.Refused))
	}
	line := strings.Join(parts, "; ")
	if s.More > 0 {
		line += fmt.Sprintf("; %d more networks", s.More)
	}
	k.mu.Lock()
	same := line == k.loggedSig
	k.loggedSig, k.loggedAt = line, now
	k.mu.Unlock()
	if !same {
		t.log.addAt(now, "other destinations: %s", line)
	}
}

// otherOutcomeOf maps a failed dial to refused or failed.
func otherOutcomeOf(err error) otherOutcome {
	var route *routeFailure
	if errors.As(err, &route) {
		return otherFailed // the route's own failure, not an answer from the destination
	}
	if errors.Is(err, errDestinationRefused) || errors.Is(err, syscall.ECONNREFUSED) {
		return otherRefused
	}
	return otherFailed
}

// logDest is addr as the log may show it: an IP literal becomes its network,
// and an app group's address its label.
func logDest(g *group, addr string) string {
	if g.kind == kindApp {
		return g.name
	}
	if g.kind != kindOther {
		return addr
	}
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return "[addr]"
	}
	return fmt.Sprintf("%s:%d", otherPrefix(ap.Addr()), ap.Port())
}

// logErr is err's text as the log may show it. A dial error of an "other"
// destination or an app group can carry the resolved address, so those show
// only a kind of failure.
func logErr(g *group, addr string, err error) string {
	if g.kind != kindOther && g.kind != kindApp {
		return err.Error()
	}
	var ne net.Error
	var route *routeFailure
	switch {
	case errors.As(err, &route):
		return route.Error() // the route's failure, not the destination's; carries no address
	case errors.Is(err, errDestinationRefused) || errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused"
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()):
		return "timeout"
	case errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH):
		return "unreachable"
	case errors.Is(err, errNoIPv6Route):
		return "no IPv6 route"
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return "name not resolved"
	}
	return "failed"
}
