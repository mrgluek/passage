// Package exitpolicy decides which destinations a tunnel exit may dial.
package exitpolicy

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/mrgluek/passage/core/internal/exitdial"
)

// Rule allows a host name, a ".suffix" or a CIDR range on the listed ports.
type Rule struct {
	Host  string   `json:"host,omitempty"`
	CIDR  string   `json:"cidr,omitempty"`
	Ports []uint16 `json:"ports"`
}

const (
	cidrLookupTimeout = 2 * time.Second
	dialTimeout       = 8 * time.Second
	cacheTTL          = 2 * time.Minute
	refusedTTL        = 5 * time.Second
	cacheSize         = 1024
	maxLookups        = 32
	// The limits below exist so that a typo cannot open a huge range or an
	// unreviewed list. What is checked when the rules load: at most 1024
	// rules; native IPv4 ranges no wider than /14 and IPv6 ranges no wider
	// than /32 (IPv6 ranges that reach into the IPv4-mapped range are
	// refused); ranges written in their masked form; no range that overlaps a
	// special-use range; host rules that are valid names whose last label is
	// not all digits, with at least two labels for a suffix; ports other than
	// 0 and 25. A suffix rule is not checked against the public suffix list:
	// ".co.uk" allows every name under it, so write suffixes of your own
	// domains only. At dial time, every address must pass Public (global unicast,
	// not private, loopback, link-local, CGNAT or special-use), and a name that
	// is not listed or does not resolve into a listed range fails closed.
	maxRules = 1024
	minBits4 = 14
	minBits6 = 32
)

var (
	cgnat  = netip.MustParsePrefix("100.64.0.0/10")
	mapped = netip.MustParsePrefix("::ffff:0:0/96")
)

// special lists ranges that are global unicast to the standard library but
// are not public destinations: this-network, reserved, benchmarking, protocol
// assignments, documentation, 6to4 relay anycast, NAT64 (well-known and
// local-use), discard-only, 6to4, IPv4-compatible and site-local.
var special = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("3fff::/20"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("::/96"),
	netip.MustParsePrefix("fec0::/10"),
}

// Public reports whether ip is a global unicast address outside private and
// special-use ranges.
func Public(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || cgnat.Contains(ip) {
		return false
	}
	for _, s := range special {
		if s.Contains(ip) {
			return false
		}
	}
	return true
}

// validHostRule checks a host rule: a name, or a ".suffix" with at least two labels.
func validHostRule(h string) error {
	name := strings.TrimSuffix(strings.ToLower(h), ".")
	suffix := strings.HasPrefix(name, ".")
	name = strings.TrimPrefix(name, ".")
	if _, err := netip.ParseAddr(name); err == nil {
		return errors.New("invalid destination host: IP address")
	}
	if name == "" || len(name) > 253 {
		return errors.New("invalid destination host")
	}
	labels := strings.Split(name, ".")
	if suffix && len(labels) < 2 {
		return errors.New("invalid destination host: suffix needs two labels")
	}
	// No top-level domain is all digits: such a rule would match addresses.
	if last := labels[len(labels)-1]; strings.Trim(last, "0123456789") == "" {
		return errors.New("invalid destination host: numeric last label")
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return errors.New("invalid destination host")
		}
		for _, c := range []byte(l) {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return errors.New("invalid destination host")
			}
		}
	}
	return nil
}

// validRange checks a CIDR rule.
func validRange(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return p, errors.New("invalid destination range")
	}
	if p.Addr().Is6() && p.Overlaps(mapped) {
		return p, errors.New("invalid destination range: IPv4-mapped IPv6 ranges are not allowed, write an IPv4 range")
	}
	if p.Addr().Is4() && p.Bits() < minBits4 || p.Addr().Is6() && p.Bits() < minBits6 {
		return p, errors.New("invalid destination range: too wide")
	}
	if m := p.Masked(); p != m {
		return p, errors.New("invalid destination range: host bits set, masked form is " + m.String())
	}
	for _, s := range special {
		if p.Overlaps(s) {
			return p, errors.New("invalid destination range: overlaps special-use range " + s.String())
		}
	}
	return p, nil
}

type entry struct {
	addrs   []netip.Addr
	expires time.Time
}

type policy struct {
	rules    []Rule
	prefixes []netip.Prefix
	lookup   func(context.Context, string) ([]netip.Addr, error)
	connect  func(context.Context, []netip.Addr, uint16) (net.Conn, error)
	now      func() time.Time
	slots    chan struct{}
	mu       sync.Mutex
	cache    map[string]entry
}

// New validates rules and returns the dial function for the exits.
// The status is 0 on success, 1 when refused and 2 when the dial failed.
func New(rules []Rule) (func(string, uint16) (net.Conn, byte), error) {
	p, err := newPolicy(rules)
	if err != nil {
		return nil, err
	}
	p.lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	}
	p.connect = exitdial.Dial
	return p.dial, nil
}

func newPolicy(rules []Rule) (*policy, error) {
	if len(rules) == 0 || len(rules) > maxRules {
		return nil, errors.New("configure allowed destinations")
	}
	prefixes := make([]netip.Prefix, len(rules))
	for i, r := range rules {
		if (r.Host == "") == (r.CIDR == "") || len(r.Ports) == 0 {
			return nil, errors.New("invalid destination rule")
		}
		if r.CIDR != "" {
			p, err := validRange(r.CIDR)
			if err != nil {
				return nil, errors.New(err.Error() + ": " + r.CIDR)
			}
			prefixes[i] = p
		} else if err := validHostRule(r.Host); err != nil {
			return nil, errors.New(err.Error() + ": " + r.Host)
		}
		for _, p := range r.Ports {
			if p == 0 || p == 25 {
				return nil, errors.New("invalid destination port")
			}
		}
	}
	return &policy{rules: rules, prefixes: prefixes, now: time.Now, slots: make(chan struct{}, maxLookups), cache: map[string]entry{}}, nil
}

func hasPort(ports []uint16, port uint16) bool {
	for _, p := range ports {
		if p == port {
			return true
		}
	}
	return false
}

func (p *policy) dial(host string, port uint16) (net.Conn, byte) {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	ip, _ := netip.ParseAddr(host)
	nameOK, literalOK, cidrPort := false, false, false
	for i, r := range p.rules {
		if !hasPort(r.Ports, port) {
			continue
		}
		if r.CIDR != "" {
			cidrPort = true
			literalOK = literalOK || ip.IsValid() && p.prefixes[i].Contains(ip)
			continue
		}
		name := strings.TrimSuffix(strings.ToLower(r.Host), ".")
		if strings.HasPrefix(name, ".") {
			nameOK = nameOK || host == name[1:] || strings.HasSuffix(host, name)
		} else {
			nameOK = nameOK || name != "" && host == name
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	defer cancel()
	var addrs []netip.Addr
	switch {
	case nameOK || literalOK:
		var err error
		addrs, err = p.lookup(ctx, host)
		if err != nil {
			return nil, 2
		}
		for _, a := range addrs {
			if !Public(a) {
				return nil, 1
			}
		}
	case cidrPort && !ip.IsValid():
		addrs = p.resolveInRange(ctx, host, port)
		if addrs == nil {
			return nil, 1
		}
	default:
		return nil, 1
	}
	// Dial only the checked addresses; the name is never resolved again.
	conn, err := p.connect(ctx, addrs, port)
	if err != nil {
		return nil, 2
	}
	return conn, 0
}

// resolveInRange returns the addresses of host when every one is public and
// inside a CIDR rule for port, or nil. Answers are cached for a short time.
func (p *policy) resolveInRange(ctx context.Context, host string, port uint16) []netip.Addr {
	if addrs, ok := p.cached(host); ok {
		return p.inRange(addrs, port)
	}
	select {
	case p.slots <- struct{}{}:
		defer func() { <-p.slots }()
	default:
		return nil
	}
	lctx, cancel := context.WithTimeout(ctx, cidrLookupTimeout)
	defer cancel()
	addrs, err := p.lookup(lctx, host)
	if err != nil || lctx.Err() != nil || len(addrs) == 0 {
		p.store(host, nil, refusedTTL)
		return nil
	}
	p.store(host, addrs, cacheTTL)
	return p.inRange(addrs, port)
}

func (p *policy) cached(host string) ([]netip.Addr, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	e, ok := p.cache[host]
	if !ok || !p.now().Before(e.expires) {
		delete(p.cache, host)
		return nil, false
	}
	return e.addrs, true
}

func (p *policy) store(host string, addrs []netip.Addr, ttl time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	if _, ok := p.cache[host]; !ok && len(p.cache) >= cacheSize {
		for k, e := range p.cache {
			if !now.Before(e.expires) {
				delete(p.cache, k)
			}
		}
	}
	for k := range p.cache {
		if _, ok := p.cache[host]; ok || len(p.cache) < cacheSize {
			break
		}
		delete(p.cache, k)
	}
	p.cache[host] = entry{addrs: addrs, expires: now.Add(ttl)}
}

func (p *policy) inRange(addrs []netip.Addr, port uint16) []netip.Addr {
	if len(addrs) == 0 || len(addrs) > 64 {
		return nil
	}
	for _, a := range addrs {
		a = a.Unmap()
		ok := false
		for i, r := range p.rules {
			if r.CIDR != "" && hasPort(r.Ports, port) && p.prefixes[i].Contains(a) {
				ok = true
				break
			}
		}
		if !ok || !Public(a) {
			return nil
		}
	}
	return addrs
}
