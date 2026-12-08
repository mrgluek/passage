package statustext

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/mrgluek/passage/core/tunnel"
)

// ChannelLines also returns when each visible group first appeared.
func ChannelLines(t Tr, s tunnel.Status, now time.Time, previous map[string]time.Time) (string, map[string]time.Time) {
	shown := map[string]time.Time{}
	kinds := map[string][]tunnel.GroupStatus{}
	names := make([]string, 0, len(s.Groups))
	for name := range s.Groups {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		g := s.Groups[name]
		first, kept := previous[name]
		used := g.LastConn != nil && !g.LastConn.IsZero()
		visible := used && now.Sub(*g.LastConn) <= 15*time.Minute
		if g.Kind == "telegram" {
			visible = used || len(g.Targets) > 0
		}
		if kept && now.Sub(first) < 5*time.Minute {
			visible = true
		}
		if !visible {
			continue
		}
		if !kept {
			first = now
		}
		shown[name] = first
		kind := g.Kind
		if kind == "relay" && g.App != "" {
			kind = g.App
		}
		if kind == "app" {
			kind = name // "app:label", after the built-in kinds
		}
		kinds[kind] = append(kinds[kind], g)
	}
	order := []string{"relay", "telegram", "whatsapp", "signal", "other"}
	for _, name := range names { // app groups by label
		if strings.HasPrefix(name, "app:") && len(kinds[name]) > 0 {
			order = append(order, name)
		}
	}
	count := 0
	for _, kind := range order {
		if len(kinds[kind]) > 0 {
			count++
		}
	}
	var parts []string
	for _, kind := range order {
		if len(kinds[kind]) == 0 {
			continue
		}
		var routes []string
		for _, g := range kinds[kind] {
			via := cmp.Or(g.Via, OnlyType(s))
			route := channelRoute(t, s.Mode, g.Route, g.RouteID, via)
			if count >= 3 {
				route = channelRouteShort(t, s.Mode, g.Route, g.RouteID, via)
			}
			if !slices.Contains(routes, route) {
				routes = append(routes, route)
			}
		}
		joined := strings.Join(routes, t.F("channel_and"))
		if label, ok := strings.CutPrefix(kind, "app:"); ok {
			parts = append(parts, t.F("group_app", label, joined))
			continue
		}
		key := map[string]string{"relay": "group_mail", "telegram": "group_telegram", "whatsapp": "group_whatsapp", "signal": "group_signal", "other": "group_other"}[kind]
		parts = append(parts, t.F(key, joined))
	}
	if len(parts) == 0 {
		route := channelRoute(t, s.Mode, s.Route, "", cmp.Or(s.Via, OnlyType(s)))
		if route == "" {
			return "", shown
		}
		return t.F("notification_route", route), shown
	}
	return strings.Join(parts, " · "), shown
}

func channelRoute(t Tr, mode, route, id, via string) string {
	switch route {
	case "direct":
		return t.F("route_direct")
	case "smart":
		return t.F("channel_smart")
	}
	if pinned, ok := strings.CutPrefix(mode, "route:"); ok {
		id = pinned
	}
	if via == "my" {
		return t.F("channel_my")
	}
	if route == "" && id == "" && via == "" {
		return ""
	}
	switch {
	case id != "" && via != "":
		return t.F("channel_tunnel", via, id)
	case via != "":
		return t.F("channel_tunnel_type", via)
	case id != "":
		return t.F("channel_tunnel_id", id)
	}
	return t.F("channel_tunnel_plain")
}

func channelRouteShort(t Tr, mode, route, id, via string) string {
	switch route {
	case "direct":
		return t.F("route_direct")
	case "smart":
		return t.F("channel_smart")
	}
	if pinned, ok := strings.CutPrefix(mode, "route:"); ok {
		id = pinned
	}
	if route == "my" || mode == "my" || via == "my" || id == "my" {
		return "my"
	}
	return cmp.Or(id, via, t.F("route_tunnel"))
}
