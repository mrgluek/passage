package tunnel

import (
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"

	links "github.com/mrgluek/passage-link/link"
)

// AppGroup lists destinations of apps that connect by address and the kind of
// route that carries them.
type AppGroup = links.AppGroup

// maxAppTargets bounds all app targets of a run, whatever the subscriptions bring.
const maxAppTargets = 400

// cleanApps keeps the groups this release understands and the targets that
// validate. Groups with one label merge; the stronger kind (tunnel-only) wins.
// The result is sorted by label, targets sorted and unique.
func cleanApps(groups []AppGroup) []AppGroup {
	byLabel := map[string]*AppGroup{}
	total := 0
	for _, g := range groups {
		if g.Via != links.AppViaTunnel && g.Via != links.AppViaTunnelOnly || links.ValidateAppLabel(g.Label) != nil {
			continue
		}
		out := byLabel[g.Label]
		if out == nil {
			out = &AppGroup{Label: g.Label, Via: g.Via}
			byLabel[g.Label] = out
		}
		if g.Via == links.AppViaTunnelOnly {
			out.Via = g.Via
		}
		for _, e := range g.Targets {
			if _, err := links.ParseAppTarget(e); err != nil || slices.Contains(out.Targets, e) || total >= maxAppTargets {
				continue
			}
			out.Targets = append(out.Targets, e)
			total++
		}
	}
	var out []AppGroup
	for _, g := range byLabel {
		if len(g.Targets) > 0 {
			sort.Strings(g.Targets)
			out = append(out, *g)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Label < out[j].Label })
	return out
}

func sameApps(a, b []AppGroup) bool {
	return slices.EqualFunc(a, b, func(x, y AppGroup) bool {
		return x.Label == y.Label && x.Via == y.Via && slices.Equal(x.Targets, y.Targets)
	})
}

// AppGroups merges the app groups of every subscription.
func (c Config) AppGroups() []AppGroup {
	var all []AppGroup
	for _, s := range c.Subscriptions {
		all = append(all, s.Apps...)
	}
	return cleanApps(all)
}

type appNet struct {
	prefix netip.Prefix
	ports  []uint16
}

// appRule is one app group, compiled for matching.
type appRule struct {
	label string
	only  bool // tunnel-only: never direct
	nets  []appNet
	names map[string][]uint16
}

type appSet struct{ rules []*appRule } // tunnel-only rules first, then by label

func newAppSet(groups []AppGroup) *appSet {
	s := &appSet{}
	for _, g := range cleanApps(groups) {
		r := &appRule{label: g.Label, only: g.Via == links.AppViaTunnelOnly, names: map[string][]uint16{}}
		for _, e := range g.Targets {
			t, err := links.ParseAppTarget(e)
			if err != nil {
				continue
			}
			if t.Prefix.IsValid() {
				r.nets = append(r.nets, appNet{t.Prefix, t.Ports})
			} else {
				r.names[t.Host] = append(r.names[t.Host], t.Ports...)
			}
		}
		s.rules = append(s.rules, r)
	}
	sort.SliceStable(s.rules, func(i, j int) bool { return s.rules[i].only && !s.rules[j].only })
	return s
}

// names reports whether a rule names host or a parent domain of it, on any port.
func (s *appSet) names(host string) bool {
	for host != "" {
		for _, r := range s.rules {
			if _, ok := r.names[host]; ok {
				return true
			}
		}
		_, host, _ = strings.Cut(host, ".")
	}
	return false
}

// match finds the rule covering a CONNECT destination: an IP literal inside a
// listed range on a listed port, or a name equal to or under a listed name.
func (s *appSet) match(addr string) *appRule {
	if s == nil || len(s.rules) == 0 {
		return nil
	}
	host, portText, err := net.SplitHostPort(addr)
	if err != nil {
		return nil
	}
	p, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return nil
	}
	port := uint16(p)
	ip, err := netip.ParseAddr(host)
	if err == nil {
		ip = ip.Unmap()
		for _, r := range s.rules {
			for _, n := range r.nets {
				if n.prefix.Contains(ip) && slices.Contains(n.ports, port) {
					return r
				}
			}
		}
		return nil
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	var best *appRule // the most specific name wins, but tunnel-only at any level beats it
	for host != "" {
		for _, r := range s.rules {
			if ports, ok := r.names[host]; ok && slices.Contains(ports, port) {
				if r.only {
					return r
				}
				if best == nil {
					best = r
				}
			}
		}
		i := strings.IndexByte(host, '.')
		if i < 0 {
			break
		}
		host = host[i+1:]
	}
	return best
}
