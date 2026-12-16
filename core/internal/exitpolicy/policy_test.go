package exitpolicy

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type fixture struct {
	p       *policy
	lookups atomic.Int32
	dialed  [][]netip.Addr
	answers map[string][]netip.Addr
	delay   time.Duration
}

func newFixture(t *testing.T, rules []Rule) *fixture {
	t.Helper()
	p, err := newPolicy(rules)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{p: p, answers: map[string][]netip.Addr{}}
	p.lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
		f.lookups.Add(1)
		if f.delay > 0 {
			select {
			case <-time.After(f.delay):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		a, ok := f.answers[host]
		if !ok {
			return nil, errors.New("no such host")
		}
		return a, nil
	}
	p.connect = func(_ context.Context, a []netip.Addr, _ uint16) (net.Conn, error) {
		f.dialed = append(f.dialed, a)
		c, _ := net.Pipe()
		return c, nil
	}
	return f
}

func addrs(s ...string) []netip.Addr {
	var out []netip.Addr
	for _, v := range s {
		out = append(out, netip.MustParseAddr(v))
	}
	return out
}

var rangeRules = []Rule{
	{CIDR: "61.40.0.0/24", Ports: []uint16{443}},
	{Host: ".example.org", Ports: []uint16{443}},
	{Host: "mail.example.net", Ports: []uint16{993}},
}

func TestNameInsideRangeIsDialedAtCheckedAddress(t *testing.T) {
	f := newFixture(t, rangeRules)
	f.answers["web.example.test"] = addrs("61.40.0.99", "61.40.0.41")
	c, st := f.p.dial("Web.Example.Test.", 443)
	if c == nil || st != 0 {
		t.Fatalf("refused: %d", st)
	}
	c.Close()
	if len(f.dialed) != 1 || len(f.dialed[0]) != 2 || f.dialed[0][0].String() != "61.40.0.99" {
		t.Fatalf("dialed %v", f.dialed)
	}
}

func TestMixedOrEmptyAnswerRefused(t *testing.T) {
	f := newFixture(t, rangeRules)
	f.answers["mixed.example.test"] = addrs("61.40.0.99", "61.200.0.34")
	f.answers["empty.example.test"] = nil
	f.answers["v6.example.test"] = addrs("61.40.0.99", "2001:db8::1")
	for _, h := range []string{"mixed.example.test", "empty.example.test", "v6.example.test", "unknown.example.test"} {
		if c, st := f.p.dial(h, 443); c != nil || st != 1 {
			t.Fatalf("%s: status %d", h, st)
		}
	}
	if len(f.dialed) != 0 {
		t.Fatal("dialed a refused name")
	}
	if f.lookups.Load() != 4 {
		t.Fatalf("%d lookups", f.lookups.Load())
	}
}

func TestNameRuleOnAnotherPortUsesRangeCheck(t *testing.T) {
	f := newFixture(t, []Rule{{Host: "mail.example.net", Ports: []uint16{993}}, {CIDR: "61.40.0.0/24", Ports: []uint16{443}}})
	f.answers["mail.example.net"] = addrs("61.200.0.34")
	if c, st := f.p.dial("mail.example.net", 443); c != nil || st != 1 || f.lookups.Load() != 1 {
		t.Fatalf("status %d, %d lookups", st, f.lookups.Load())
	}
	f.p.cache = map[string]entry{}
	f.answers["mail.example.net"] = addrs("61.40.0.9")
	c, st := f.p.dial("mail.example.net", 443)
	if c == nil || st != 0 {
		t.Fatalf("status %d", st)
	}
	c.Close()
}

func TestRangeIsPerPort(t *testing.T) {
	f := newFixture(t, rangeRules)
	f.answers["web.example.test"] = addrs("61.40.0.99")
	if c, st := f.p.dial("web.example.test", 80); c != nil || st != 1 {
		t.Fatal("other port allowed")
	}
	if f.lookups.Load() != 0 {
		t.Fatal("lookup for a port without CIDR rule")
	}
}

func TestNameRuleWinsWithoutRangeLookup(t *testing.T) {
	f := newFixture(t, rangeRules)
	f.answers["a.example.org"] = addrs("61.200.0.34")
	c, st := f.p.dial("a.example.org", 443)
	if c == nil || st != 0 {
		t.Fatalf("status %d", st)
	}
	c.Close()
	// A name-rule host resolving into private space stays refused.
	f.answers["b.example.org"] = addrs("10.0.0.1")
	if c, st := f.p.dial("b.example.org", 443); c != nil || st != 1 {
		t.Fatal("private address allowed")
	}
	if len(f.p.cache) != 0 {
		t.Fatal("name rule path used the range cache")
	}
}

func TestPrivateAddressInsideRuleRefused(t *testing.T) {
	f := newFixture(t, []Rule{{CIDR: "10.0.0.0/16", Ports: []uint16{443}}})
	f.answers["internal.example.com"] = addrs("10.0.0.5")
	if c, st := f.p.dial("internal.example.com", 443); c != nil || st != 1 {
		t.Fatal("private range allowed")
	}
}

func TestCacheAvoidsSecondLookup(t *testing.T) {
	f := newFixture(t, rangeRules)
	now := time.Unix(1000, 0)
	f.p.now = func() time.Time { return now }
	f.answers["web.example.test"] = addrs("61.40.0.99")
	for i := 0; i < 3; i++ {
		c, st := f.p.dial("web.example.test", 443)
		if c == nil || st != 0 {
			t.Fatal("refused")
		}
		c.Close()
	}
	if f.lookups.Load() != 1 {
		t.Fatalf("%d lookups", f.lookups.Load())
	}
	now = now.Add(cacheTTL + time.Second)
	f.answers["web.example.test"] = addrs("61.200.0.34")
	if c, st := f.p.dial("web.example.test", 443); c != nil || st != 1 {
		t.Fatal("stale answer used")
	}
	if f.lookups.Load() != 2 {
		t.Fatal("expired entry not refreshed")
	}
}

func TestRefusedAnswerIsCachedBriefly(t *testing.T) {
	f := newFixture(t, rangeRules)
	f.answers["bad.example.test"] = addrs("61.200.0.34")
	for i := 0; i < 5; i++ {
		f.p.dial("bad.example.test", 443)
	}
	f.p.dial("nx.example.test", 443)
	f.p.dial("nx.example.test", 443)
	if f.lookups.Load() != 2 {
		t.Fatalf("%d lookups", f.lookups.Load())
	}
}

func TestLookupTimeoutRefusedWithinBound(t *testing.T) {
	f := newFixture(t, rangeRules)
	f.delay = time.Minute
	start := time.Now()
	c, st := f.p.dial("slow.example.test", 443)
	if c != nil || st != 1 {
		t.Fatalf("status %d", st)
	}
	if d := time.Since(start); d > cidrLookupTimeout+time.Second {
		t.Fatalf("took %v", d)
	}
	if f.lookups.Load() != 1 || len(f.dialed) != 0 {
		t.Fatal("expected one lookup and no dial")
	}
}

func TestLookAlikeNamesDoNotMatch(t *testing.T) {
	f := newFixture(t, rangeRules)
	for _, h := range []string{"example.org.evil.net", "notexample.org", "mail.example.net.evil", "xmail.example.net"} {
		f.answers[h] = addrs("61.200.0.34")
		if c, st := f.p.dial(h, 443); c != nil || st != 1 {
			t.Fatalf("%s allowed", h)
		}
	}
	if c, st := f.p.dial("mail.example.net", 25); c != nil || st != 1 {
		t.Fatal("port 25 allowed")
	}
}

func TestLiteralsAsBefore(t *testing.T) {
	f := newFixture(t, rangeRules)
	f.answers["61.40.0.41"] = addrs("61.40.0.41")
	c, st := f.p.dial("61.40.0.41", 443)
	if c == nil || st != 0 {
		t.Fatalf("status %d", st)
	}
	c.Close()
	for _, h := range []string{"127.0.0.1", "61.200.0.34", "::1"} {
		if c, st := f.p.dial(h, 443); c != nil || st != 1 {
			t.Fatalf("%s allowed", h)
		}
	}
}

func TestCacheIsBounded(t *testing.T) {
	f := newFixture(t, rangeRules)
	for i := 0; i < cacheSize*2; i++ {
		f.p.store(string(rune('a'+i%26))+time.Duration(i).String(), nil, time.Hour)
	}
	if len(f.p.cache) > cacheSize {
		t.Fatalf("%d entries", len(f.p.cache))
	}
}

func TestLookupSlotsBounded(t *testing.T) {
	f := newFixture(t, rangeRules)
	for i := 0; i < maxLookups; i++ {
		f.p.slots <- struct{}{}
	}
	if c, st := f.p.dial("web.example.test", 443); c != nil || st != 1 || f.lookups.Load() != 0 {
		t.Fatal("lookup ran without a free slot")
	}
}

func TestValidation(t *testing.T) {
	for _, rules := range [][]Rule{nil, {{CIDR: "0.0.0.0/0", Ports: []uint16{443}}}, {{Host: "mail.example.org", Ports: []uint16{25}}}, {{Host: "mail.example.org", CIDR: "61.40.0.0/24", Ports: []uint16{443}}}} {
		if _, err := New(rules); err == nil {
			t.Fatal("invalid policy accepted")
		}
	}
	for _, s := range []string{"127.0.0.1", "::1", "10.0.0.1", "169.254.169.254", "100.64.0.1", "::ffff:192.168.1.1"} {
		if Public(netip.MustParseAddr(s)) {
			t.Fatalf("%s is public", s)
		}
	}
}

func TestRuleCountAndRangeLimits(t *testing.T) {
	many := func(n int) []Rule {
		r := make([]Rule, n)
		for i := range r {
			if i%2 == 0 {
				r[i] = Rule{Host: "h" + strconv.Itoa(i) + ".example.org", Ports: []uint16{443}}
			} else {
				r[i] = Rule{CIDR: "61.40.0.0/24", Ports: []uint16{443}}
			}
		}
		return r
	}
	for _, n := range []int{303, 1024} {
		if _, err := New(many(n)); err != nil {
			t.Fatalf("%d rules refused: %v", n, err)
		}
	}
	if _, err := New(many(1025)); err == nil {
		t.Fatal("1025 rules accepted")
	}
	for cidr, ok := range map[string]bool{
		"61.40.0.0/14": true, "61.40.0.0/16": true, "60.0.0.0/13": false,
		"2600::/32": true, "2600::/31": false, "0.0.0.0/0": false,
	} {
		_, err := New([]Rule{{CIDR: cidr, Ports: []uint16{443}}})
		if (err == nil) != ok {
			t.Fatalf("%s: accepted=%v, want %v", cidr, err == nil, ok)
		}
	}
}

// A large list: 183 ranges and 120 names, with port lists.
func largeShape() []Rule {
	var r []Rule
	for i := 0; i < 183; i++ {
		c := "58." + strconv.Itoa(i) + ".0.0/24"
		if i == 0 {
			c = "61.40.0.0/14"
		}
		r = append(r, Rule{CIDR: c, Ports: []uint16{80, 443, 8443}})
	}
	for i := 0; i < 120; i++ {
		h := "host" + strconv.Itoa(i) + ".example.org"
		if i%3 == 0 {
			h = ".sub" + strconv.Itoa(i) + ".example.net"
		}
		r = append(r, Rule{Host: h, Ports: []uint16{443, 993}})
	}
	return r
}

func TestLargeShapePolicyLoads(t *testing.T) {
	f := newFixture(t, largeShape())
	f.answers["host1.example.org"] = addrs("61.40.0.7")
	if c, st := f.p.dial("host1.example.org", 443); st != 0 {
		t.Fatalf("status %d", st)
	} else {
		c.Close()
	}
	if _, st := f.p.dial("unlisted.example.com", 443); st != 1 {
		t.Fatalf("unlisted status %d", st)
	}
	var cidrs, hosts int
	for _, r := range largeShape() {
		if r.CIDR != "" {
			cidrs++
		} else {
			hosts++
		}
	}
	if cidrs != 183 || hosts != 120 {
		t.Fatalf("shape %d/%d", cidrs, hosts)
	}
	// Through the /14 rule (port from a list) and through a suffix rule.
	for lit, ok := range map[string]bool{"61.43.255.255": true, "61.44.0.0": false, "61.39.255.255": false} {
		f.answers[lit] = addrs(lit)
		c, st := f.p.dial(lit, 8443)
		if (c != nil) != ok || (st == 0) != ok {
			t.Fatalf("%s: status %d", lit, st)
		}
		if c != nil {
			c.Close()
		}
	}
	if _, st := f.p.dial("61.43.255.255", 8080); st != 1 {
		t.Fatalf("port outside the list: status %d", st)
	}
	f.answers["x.sub0.example.net"] = addrs("61.200.0.9")
	c, st := f.p.dial("x.sub0.example.net", 993)
	if c == nil || st != 0 {
		t.Fatalf("suffix rule: status %d", st)
	}
	c.Close()
	if _, st := f.p.dial("x.sub0.example.net", 80); st != 1 {
		t.Fatalf("suffix rule on a port outside its list: status %d", st)
	}
}

func TestLargePolicyLookups(t *testing.T) {
	rules := make([]Rule, 1024)
	for i := range rules {
		rules[i] = Rule{Host: "h" + strconv.Itoa(i) + ".example.org", Ports: []uint16{443}}
	}
	f := newFixture(t, rules)
	f.answers["h1023.example.org"] = addrs("61.40.0.7")
	for i := 0; i < 500; i++ {
		c, st := f.p.dial("h1023.example.org", 443)
		if st != 0 {
			t.Fatalf("status %d", st)
		}
		c.Close()
	}
	if f.lookups.Load() != 500 || len(f.dialed) != 500 {
		t.Fatalf("%d lookups, %d dials", f.lookups.Load(), len(f.dialed))
	}
	if _, st := f.p.dial("h1024.example.org", 443); st != 1 {
		t.Fatalf("unlisted name status %d", st)
	}
}

func TestRefusedRanges(t *testing.T) {
	for _, cidr := range []string{
		"::ffff:0.0.0.0/96", "::ffff:0:0/96", "::ffff:61.0.0.0/104", "::ffff:61.40.0.0/110",
		"0.0.0.0/8", "0.1.0.0/16", "240.0.0.0/4", "240.0.0.0/14", "198.18.0.0/15", "198.19.0.0/16",
		"192.0.0.0/24", "192.0.0.0/22", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
		"203.0.112.0/22", "64:ff9b::/96", "64:ff9b::/32", "2002::/16", "2002::/32", "::/32",
		"fec0::/32", "fe80::/10", "192.88.99.0/24", "192.88.96.0/22", "64:ff9b:1::/48", "64:ff9b:1:2::/64",
		"100::/64", "100::/32", "2001:db8::/32", "2001:db8:1::/48", "3fff::/20", "3fff:100::/32",
		// Wider IPv6 ranges that take in the IPv4-mapped range.
		"::fffe:0:0/95", "::8000:0:0/81", "::ff00:0:0/88",
	} {
		_, err := New([]Rule{{CIDR: cidr, Ports: []uint16{443}}})
		if err == nil {
			t.Errorf("%s accepted", cidr)
		}
	}
	for _, cidr := range []string{"192.0.3.0/24", "198.20.0.0/16", "198.17.0.0/16", "203.0.114.0/24", "192.88.100.0/24", "2001:db9::/32", "2600::/32", "4000::/32"} {
		if _, err := New([]Rule{{CIDR: cidr, Ports: []uint16{443}}}); err != nil {
			t.Errorf("%s refused: %v", cidr, err)
		}
	}
}

func TestMappedRangeMessage(t *testing.T) {
	_, err := New([]Rule{{CIDR: "::ffff:0.0.0.0/96", Ports: []uint16{443}}})
	if err == nil || !strings.Contains(err.Error(), "IPv4-mapped") {
		t.Fatalf("error %v", err)
	}
}

func TestRangeMustBeMasked(t *testing.T) {
	_, err := New([]Rule{{CIDR: "61.41.1.2/14", Ports: []uint16{443}}})
	if err == nil || !strings.Contains(err.Error(), "61.40.0.0/14") {
		t.Fatalf("error %v", err)
	}
	if _, err := New([]Rule{{CIDR: "2600::1/32", Ports: []uint16{443}}}); err == nil {
		t.Fatal("IPv6 range with host bits accepted")
	}
	if _, err := New([]Rule{{CIDR: "61.40.0.0/14", Ports: []uint16{443}}}); err != nil {
		t.Fatal(err)
	}
}

func TestSpecialUseAddressesNotPublic(t *testing.T) {
	for _, s := range []string{
		"0.1.2.3", "240.0.0.1", "255.255.255.255", "198.18.0.1", "198.19.255.255", "192.0.0.8", "192.0.2.1",
		"198.51.100.1", "203.0.113.1", "64:ff9b::a00:1", "2002:a00:1::1", "::10.0.0.1", "fec0::1", "::ffff:198.18.0.1",
		"192.88.99.1", "64:ff9b:1::a9fe:a9fe", "100::1", "2001:db8::1", "3fff::1",
	} {
		if Public(netip.MustParseAddr(s)) {
			t.Errorf("%s is public", s)
		}
	}
	for _, s := range []string{"8.8.8.8", "61.40.0.1", "198.17.255.255", "198.20.0.1", "192.0.1.1", "2600::1", "2001:db9::1"} {
		if !Public(netip.MustParseAddr(s)) {
			t.Errorf("%s is not public", s)
		}
	}
}

func TestHostRuleResolvingToSpecialUseFailsClosed(t *testing.T) {
	f := newFixture(t, []Rule{{Host: "web.example.org", Ports: []uint16{443}}})
	for _, a := range []string{"198.18.0.5", "240.1.1.1", "0.9.9.9", "64:ff9b::a00:1", "2002:a00:1::1", "64:ff9b:1::a9fe:a9fe"} {
		f.answers["web.example.org"] = addrs(a)
		if c, st := f.p.dial("web.example.org", 443); c != nil || st != 1 {
			t.Fatalf("%s dialed, status %d", a, st)
		}
	}
}

func TestHostRuleValidation(t *testing.T) {
	for h, ok := range map[string]bool{
		"mail.example.org": true, ".example.org": true, "Mail.Example.ORG.": true, "localhost": true,
		"a-b.example.org": true, "xn--e1afmkfd.example.org": true, "_dmarc.example.org": true,
		".com": false, ".": false, "..": false, ".org.": false, "com.": true, "a..b.example.org": false,
		"-a.example.org": false, "a-.example.org": false, "exa mple.org": false, "example.org/x": false,
		"example.org:443": false, "*.example.org": false, "ex\x00ample.org": false, "пример.example.org": false,
		"8.8.8.8": false, ".8.8.8.8": false, "::1": false, "[::1]": false, "2001:db8::1": false,
		"61.40.0.1.": false, strings.Repeat("a", 64) + ".example.org": false,
		".4.4": false, ".8.4.4": false, "1.2.3": false, "host.123": false, ".example.123": false, "a.b2": true, "host.example.org1": true,
		strings.Repeat("a.", 130) + "org": false,
	} {
		_, err := New([]Rule{{Host: h, Ports: []uint16{443}}})
		if (err == nil) != ok {
			t.Errorf("%q: accepted=%v, want %v (%v)", h, err == nil, ok, err)
		}
	}
}

func TestBoundaryRuleSets(t *testing.T) {
	mk := func(n int) []Rule {
		r := make([]Rule, n)
		for i := range r {
			r[i] = Rule{Host: "h" + strconv.Itoa(i) + ".example.org", Ports: []uint16{443}}
		}
		return r
	}
	for n, ok := range map[int]bool{1: true, 1023: true, 1024: true, 1025: false, 0: false} {
		if _, err := New(mk(n)); (err == nil) != ok {
			t.Errorf("%d rules: accepted=%v, want %v", n, err == nil, ok)
		}
	}
	for cidr, ok := range map[string]bool{
		"61.40.0.0/14": true, "61.40.0.0/13": false, "60.0.0.0/13": false, "60.0.0.0/14": true,
		"2600::/32": true, "2600::/31": false, "2600::/16": false,
	} {
		if _, err := New([]Rule{{CIDR: cidr, Ports: []uint16{443}}}); (err == nil) != ok {
			t.Errorf("%s: accepted=%v, want %v", cidr, err == nil, ok)
		}
	}
}

func TestWideRangeStraddlingPrivateSpace(t *testing.T) {
	f := newFixture(t, []Rule{{CIDR: "192.168.0.0/14", Ports: []uint16{443}}})
	f.answers["192.168.1.1"] = addrs("192.168.1.1")
	if c, st := f.p.dial("192.168.1.1", 443); c != nil || st != 1 {
		t.Fatalf("private address: status %d", st)
	}
	f.answers["192.169.1.1"] = addrs("192.169.1.1")
	c, st := f.p.dial("192.169.1.1", 443)
	if c == nil || st != 0 {
		t.Fatalf("public address in the range refused: %d", st)
	}
	c.Close()
	f.answers["mixed.example.test"] = addrs("192.169.1.1", "192.168.0.1")
	if c, st := f.p.dial("mixed.example.test", 443); c != nil || st != 1 {
		t.Fatalf("mixed answer: status %d", st)
	}
}

func BenchmarkDial1024Rules(b *testing.B) {
	rules := make([]Rule, 1024)
	for i := range rules {
		rules[i] = Rule{Host: "h" + strconv.Itoa(i) + ".example.org", Ports: []uint16{443}}
	}
	p, err := newPolicy(rules)
	if err != nil {
		b.Fatal(err)
	}
	p.lookup = func(context.Context, string) ([]netip.Addr, error) { return addrs("61.40.0.7"), nil }
	p.connect = func(context.Context, []netip.Addr, uint16) (net.Conn, error) { c, _ := net.Pipe(); return c, nil }
	for i := 0; i < b.N; i++ {
		c, _ := p.dial("h1023.example.org", 443)
		c.Close()
	}
}

// An IPv4-mapped literal reaches no IPv4 address through an IPv6 rule.
func TestMappedLiteralThroughAnIPv6Rule(t *testing.T) {
	f := newFixture(t, []Rule{{CIDR: "2600::/32", Ports: []uint16{443}}})
	f.answers["::ffff:61.40.0.1"] = addrs("::ffff:61.40.0.1")
	if c, st := f.p.dial("::ffff:61.40.0.1", 443); c != nil || st != 1 {
		t.Fatalf("status %d", st)
	}
}
