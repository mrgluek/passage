package statustext

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/mrgluek/passage/core/tunnel"
)

// OneLine is the routes, the network and the tunnel in one line.
func OneLine(t Tr, s tunnel.Status) string {
	return strings.Join(nonEmpty(RoutesLine(t, s), NetworkLine(t, s), TunnelState(t, s)), " · ")
}

// NetworkLine is the network as the last check saw it. Only auto checks
// the network, so with a fixed route there is nothing to show.
func NetworkLine(t Tr, s tunnel.Status) string {
	if s.Mode != tunnel.ModeAuto {
		return ""
	}
	switch s.State {
	case "direct":
		return t.F("net_open")
	case "blocked":
		return t.F("net_restricted")
	case "relays-down":
		return t.F("net_relays_down")
	case "offline":
		return t.F("net_offline")
	}
	return t.F("net_unchecked")
}

// RoutesLine is "Route: direct" until relays have been seen, then "Mail:
// direct" (or "Mail: direct (2), tunnel (1)" when relays differ), plus
// "Tg: tunnel" once Telegram has been used.
func RoutesLine(t Tr, s tunnel.Status) string {
	only := OnlyType(s)
	var names []string
	counts := map[string]int{}
	for _, name := range RelayNames(s) {
		g := s.Groups[name]
		n := RouteName(t, g.Route, cmp.Or(g.Via, only))
		if counts[n] == 0 {
			names = append(names, n)
		}
		counts[n]++
	}
	tg, hasTg := s.Groups["telegram"]
	hasTg = hasTg && len(tg.Targets) > 0
	if len(names) == 0 && !hasTg {
		return t.F("notification_route", RouteName(t, s.Route, cmp.Or(s.Via, only)))
	}
	var parts []string
	if len(names) == 1 {
		parts = append(parts, t.F("group_mail", names[0]))
	} else if len(names) > 1 {
		list := make([]string, len(names))
		for i, n := range names {
			list[i] = fmt.Sprintf("%s (%d)", n, counts[n])
		}
		parts = append(parts, t.F("group_mail", strings.Join(list, ", ")))
	}
	if hasTg {
		parts = append(parts, t.F("group_telegram", RouteName(t, tg.Route, cmp.Or(tg.Via, only))))
	}
	return strings.Join(parts, " · ")
}

// OnlyType is the route type a tunnel connection must use: the chosen one,
// or the only type set up.
func OnlyType(s tunnel.Status) string {
	if s.Mode == "my" {
		return "my"
	}
	if slices.Contains(tunnel.RouteKinds, s.Mode) {
		return s.Mode
	}
	if id, ok := strings.CutPrefix(s.Mode, "route:"); ok {
		for _, r := range s.Tunnels {
			if r.ID == id {
				return r.Type
			}
		}
	}
	var types []string
	for _, r := range s.Tunnels {
		if !slices.Contains(types, r.Type) {
			types = append(types, r.Type)
		}
	}
	if len(types) == 1 {
		return types[0]
	}
	return ""
}

func RelayNames(s tunnel.Status) []string {
	var out []string
	for name, g := range s.Groups {
		if g.Kind == "relay" {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// TunnelState is each tunnel route's state ("Iroh: connected"), or
// "tunnel: no link".
func TunnelState(t Tr, s tunnel.Status) string {
	if len(s.Tunnels) == 0 {
		return t.F("tunnel_label", t.F("tunnel_no_link"))
	}
	types := map[string]int{}
	for _, r := range s.Tunnels {
		types[r.Type]++
	}
	parts := make([]string, len(s.Tunnels))
	for i, r := range s.Tunnels {
		name := RouteLabel(t, r.Type)
		if types[r.Type] > 1 {
			name = r.ID
		}
		parts[i] = t.F("tunnel_route", name, RouteStateName(t, r.State, r.ID, s.Mode))
	}
	return strings.Join(parts, ", ")
}

func RouteStateName(t Tr, state, id, mode string) string {
	if pinned, ok := strings.CutPrefix(mode, "route:"); ok {
		if id != pinned {
			return t.F("route_state_not_used")
		}
		if state != "up" && state != "failed" {
			return t.F("route_state_pinned")
		}
	}
	switch state {
	case "up":
		return t.F("route_state_up")
	case "failed":
		return t.F("route_state_failed")
	case "idle":
		return t.F("route_state_idle")
	}
	return state
}

// RouteLabel is a route type for people: wss -> WSS.
func RouteLabel(t Tr, kind string) string {
	switch kind {
	case "my":
		return t.F("route_my")
	case "http":
		return "HTTP"
	case "wss":
		return "WSS"
	case "turn":
		return "TURN"
	case "iroh":
		return "Iroh"
	case "soar":
		return "Soar"
	}
	return kind
}

// RouteName is the route for people; a tunnel shows the route type that
// carries it, when known.
func RouteName(t Tr, route, via string) string {
	switch route {
	case "direct":
		return t.F("route_direct")
	case "tunnel":
		if via == "" {
			return t.F("route_tunnel")
		}
		return RouteLabel(t, via)
	case "smart":
		return t.F("route_smart")
	}
	return route
}

func HealthTitleKey(health tunnel.Health) string {
	switch health.State {
	case "starting":
		return "h_title_connecting"
	case "problem":
		switch health.Reason {
		case "no_internet", "server_down", "no_route", "slow":
			return "h_title_" + health.Reason
		default:
			return "h_title_slow"
		}
	case "working", "limited":
		return "h_title_working"
	default:
		return "h_title_on"
	}
}

// Bytes is a byte count for people: 12 B, 1.5 KB, 3.2 MB.
func Bytes(n int64) string {
	switch {
	case n < 1024:
		return fmt.Sprintf("%d B", n)
	case n < 1024*1024:
		return fmt.Sprintf("%.1f KB", float64(n)/1024)
	}
	return fmt.Sprintf("%.1f MB", float64(n)/(1024*1024))
}

func nonEmpty(parts ...string) []string {
	return slices.DeleteFunc(parts, func(s string) bool { return s == "" })
}
