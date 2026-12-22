package main

import (
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/mrgluek/passage/core/internal/sysdns"
)

const networkSettle = 3 * time.Second

type networkRoute struct {
	name, gateway, address string
	index                  int
	metric                 uint64
	ipv6                   bool
}

type networkState struct {
	dns   []string
	paths string
	// virtualDNS are the servers in dns that only virtual adapters have.
	virtualDNS []string
	routes     []networkRoute
}

func (s networkState) key() string {
	dns := slices.Clone(s.dns)
	slices.Sort(dns)
	return strings.Join(slices.Compact(dns), ",") + "|" + s.paths
}

type networkChange struct {
	current, pending string
	since            time.Time
	// state is the state behind current, and next the one behind pending.
	// Without state (key only) every change is a restart.
	state, next networkState
	has         bool
	// offline while there is no default route; returned once one is back.
	offline, returned bool
	// parts names what changed in the last settled change.
	parts []string
}

type netAction int

const (
	netNone    netAction = iota
	netSoft              // same path: nudge the router, keep it running
	netRestart           // new path or resolvers: restart the router
)

func (n *networkChange) observe(key string, now time.Time) bool {
	return n.step(key, networkState{}, false, now) == netRestart
}

// step is observe with the structured state; it returns what to do once
// the new key has held for networkSettle.
func (n *networkChange) step(key string, state networkState, known bool, now time.Time) netAction {
	if key == n.current {
		n.pending, n.since = "", time.Time{}
		return netNone
	}
	if key != n.pending {
		n.pending, n.since, n.next = key, now, state
		return netNone
	}
	if now.Sub(n.since) < networkSettle {
		return netNone
	}
	action := netRestart
	if known && n.has {
		action, n.parts = classifyNetwork(n.state, n.next)
	} else {
		n.parts = []string{"unknown"}
	}
	n.current, n.pending, n.since = key, "", time.Time{}
	n.state, n.next, n.has = n.next, networkState{}, known
	return action
}

func physicalInterfaceName(name string) bool {
	name = strings.ToLower(name)
	for _, prefix := range []string{"loopback", "utun", "tun", "tap", "wg", "tailscale", "docker", "br-", "veth", "virbr", "vmnet", "vbox", "bridge", "vethernet"} {
		if strings.HasPrefix(name, prefix) {
			return false
		}
	}
	return true
}

func interfaceRoute(index int, gateway string, metric uint64, ipv6 bool) (networkRoute, bool) {
	iface, err := net.InterfaceByIndex(index)
	if err != nil {
		return networkRoute{}, false
	}
	addresses, err := iface.Addrs()
	if err != nil {
		return networkRoute{}, false
	}
	return interfaceRouteFor(*iface, addresses, gateway, metric, ipv6)
}

func interfaceRouteFor(iface net.Interface, addresses []net.Addr, gateway string, metric uint64, ipv6 bool) (networkRoute, bool) {
	if iface.Flags&net.FlagUp == 0 || iface.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 || !physicalInterfaceName(iface.Name) {
		return networkRoute{}, false
	}
	var ips []string
	for _, addr := range addresses {
		ip, _, err := net.ParseCIDR(addr.String())
		if err == nil && ip.IsGlobalUnicast() && (ip.To4() == nil) == ipv6 {
			address := ip.String()
			if ipv6 {
				address = ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
			}
			ips = append(ips, address)
		}
	}
	slices.Sort(ips)
	address := ""
	if len(ips) > 0 {
		address = ips[0]
	}
	return networkRoute{name: iface.Name, index: iface.Index, gateway: gateway, address: address, metric: metric, ipv6: ipv6}, true
}

func primaryRoutes(routes []networkRoute) []networkRoute {
	var out []networkRoute
	for _, ipv6 := range []bool{false, true} {
		var best *networkRoute
		for i := range routes {
			r := &routes[i]
			if r.ipv6 != ipv6 || !physicalInterfaceName(r.name) {
				continue
			}
			if best == nil || r.metric < best.metric || r.metric == best.metric && (r.index < best.index || r.index == best.index && routeKey(*r) < routeKey(*best)) {
				best = r
			}
		}
		if best != nil {
			out = append(out, *best)
		}
	}
	return out
}

func routeKey(r networkRoute) string {
	return fmt.Sprintf("%t/%d/%s/%s", r.ipv6, r.index, r.gateway, r.address)
}

func readNetwork() (networkState, bool) {
	return readNetworkWith(defaultRoutes, networkResolvers, sysdns.Resolvers)
}

func readNetworkWith(readRoutes func() ([]networkRoute, error), resolvers func([]networkRoute) (all, virtualOnly []string), fallback func() []string) (networkState, bool) {
	routes, err := readRoutes()
	if err != nil {
		return networkStateFor(fallback(), nil), false
	}
	routes = primaryRoutes(routes)
	dns, virtual := resolvers(routes)
	if len(dns) == 0 {
		dns, virtual = fallback(), nil
	}
	state := networkStateFor(dns, routes)
	state.virtualDNS = virtual
	return state, true
}

func networkStateFor(dns []string, routes []networkRoute) networkState {
	var keys []string
	primary := primaryRoutes(routes)
	for _, r := range primary {
		keys = append(keys, routeKey(r))
	}
	return networkState{dns: dns, paths: strings.Join(keys, ","), routes: primary}
}

func newNetworkChange(state networkState) networkChange {
	return networkChange{current: state.key(), state: state, has: true}
}

func family(ipv6 bool) string {
	if ipv6 {
		return "v6"
	}
	return "v4"
}

func routeOf(routes []networkRoute, ipv6 bool) (networkRoute, bool) {
	for _, r := range routes {
		if r.ipv6 == ipv6 {
			return r, true
		}
	}
	return networkRoute{}, false
}

func dnsSet(dns []string) []string {
	out := slices.Clone(dns)
	slices.Sort(out)
	return slices.Compact(out)
}

// classifyNetwork names the parts that differ (never their values) and says
// what to do. Only the resolvers of virtual adapters, or only an address on
// the same interface and gateway, change softly; a new default route
// interface or gateway, or other resolvers, restart the router.
func classifyNetwork(old, now networkState) (netAction, []string) {
	var parts []string
	hard := false
	physical := func(s networkState) []string {
		return dnsSet(slices.DeleteFunc(slices.Clone(s.dns), func(d string) bool { return slices.Contains(s.virtualDNS, d) }))
	}
	if !slices.Equal(dnsSet(old.dns), dnsSet(now.dns)) {
		// With no physical resolver at all (a Hyper-V external switch carries them
		// all) a virtual change is a real one.
		if len(physical(old)) > 0 && slices.Equal(physical(old), physical(now)) {
			parts = append(parts, "dns (virtual adapters)")
		} else {
			parts = append(parts, "dns")
			hard = true
		}
	}
	for _, ipv6 := range []bool{false, true} {
		o, oldOK := routeOf(old.routes, ipv6)
		r, nowOK := routeOf(now.routes, ipv6)
		f := family(ipv6)
		switch {
		case !oldOK && !nowOK:
		case oldOK != nowOK || o.index != r.index:
			parts = append(parts, "interface "+f)
			hard = true
		case o.gateway != r.gateway:
			parts = append(parts, "gateway "+f)
			hard = true
		case o.address != r.address:
			parts = append(parts, "address "+f)
		}
	}
	switch {
	case len(parts) == 0:
		// The key changed but no named part did: be safe.
		return netRestart, []string{"unknown"}
	case hard:
		return netRestart, parts
	}
	return netSoft, parts
}

func (a *App) networkChanged(now time.Time) netAction {
	state, ok := readNetwork()
	return a.network.observeAction(state, ok, now)
}

func (n *networkChange) observeState(state networkState, ok bool, now time.Time) bool {
	return n.observeAction(state, ok, now) == netRestart
}

func (n *networkChange) observeAction(state networkState, ok bool, now time.Time) netAction {
	if ok {
		n.returned = n.returned || n.offline && state.paths != ""
		n.offline = state.paths == ""
	}
	if ok && len(state.dns) == 0 && state.paths == "" {
		// No network at all: nothing to restart for. The next usable state is
		// compared with the last one that was running.
		return netNone
	}
	if !ok {
		// A route-read failure leaves only the resolver set to compare.
		_, state.paths, _ = strings.Cut(n.current, "|")
		state.routes = n.state.routes
	}
	return n.step(state.key(), state, true, now)
}

// networkChangeLine is the log line for a settled change: part names only.
func networkChangeLine(action netAction, parts []string) string {
	line := "network change: " + strings.Join(parts, ", ")
	if action == netSoft {
		line += "; no restart"
	}
	return line
}
