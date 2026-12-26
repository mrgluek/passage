package main

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/getlantern/soar"
	"github.com/mrgluek/passage/core/internal/statustext"
	"github.com/mrgluek/passage/core/tunnel"
)

// The router's status for people, as the Android app's StatusText.

func stateName(t tr, state string) string {
	switch state {
	case "direct", "blocked", "offline", "unknown":
		return t.F("state_" + state)
	case "relays-down":
		return t.F("state_relays_down")
	}
	return state
}

// fullStatus is the whole status for the window.
func fullStatus(t tr, s tunnel.Status) string {
	var b strings.Builder
	line := func(format string, args ...any) { b.WriteString(t.F(format, args...) + "\n") }
	line("status_route", strings.ToUpper(statustext.RouteName(t, s.Route, s.Via)), clock(s.RouteSince), s.Mode)
	line("status_network", stateName(t, s.State))
	if !s.LastProbe.IsZero() {
		r := s.LastResult
		canary := ""
		if r.CanaryChecked {
			canary = t.F("status_canary_bad")
			if r.CanaryOK {
				canary = t.F("status_canary_ok")
			}
		}
		line("status_last_check", clock(s.LastProbe), r.RelayOK, r.Relays, canary)
	}
	if relays := statustext.RelayNames(s); len(relays) == 0 {
		line("status_probe_hosts", t.F("none_yet"))
	} else {
		line("status_relays")
		for _, name := range relays {
			g := s.Groups[name]
			line("status_relay", name, statustext.RouteName(t, g.Route, g.Via), stateName(t, g.State))
		}
	}
	if s.Zone == "" && s.RouteCount == 0 {
		line("status_no_tunnel")
	} else {
		line("status_session", statustext.TunnelState(t, s), s.Resolvers)
		if s.TunnelIPv6 {
			line("server_ipv6_on")
		} else {
			line("server_ipv6_off")
		}
	}
	line("status_net_dns", cmp.Or(strings.Join(s.Network, ", "), t.F("none")))
	if s.DNSIntercepted {
		if s.DNSEgress != "" {
			line("status_intercepted_via", s.DNSEgress)
		} else {
			line("status_intercepted")
		}
	}
	line("status_open_conns", s.Active["direct"]+s.Active["smart"], s.Active["tunnel"])
	for _, r := range []struct{ route, label string }{{"direct", "status_direct"}, {"smart", "status_smart"}, {"tunnel", "status_tunnel"}} {
		if st, ok := s.Stats[r.route]; ok {
			line("status_route_stats", t.F(r.label), st.Conns, st.Fails, bytes(st.Up), bytes(st.Down))
		}
	}
	if lines := otherNetworkLines(t, s.OtherNetworks); len(lines) > 0 {
		b.WriteString("\n" + strings.Join(lines, "\n") + "\n")
	}
	if len(s.Paths) > 0 {
		b.WriteString("\n" + t.F("status_paths") + "\n")
		writePaths(&b, s.Paths)
	}
	if len(s.Events) > 0 {
		b.WriteString("\n" + t.F("status_events") + "\n")
		for _, e := range s.Events {
			fmt.Fprintf(&b, "  %s %s\n", clock(e.Time), e.Msg)
		}
	}
	return b.String()
}

// writePaths is one row per resolver path, working ones first. The port
// is implied by the transport; "len" is the path's query-name cap.
func writePaths(b *strings.Builder, paths []soar.PathStat) {
	rows := slices.Clone(paths)
	working := func(p soar.PathStat) int {
		if p.Verified && !p.Suspended {
			return 1
		}
		return 0
	}
	slices.SortStableFunc(rows, func(a, b soar.PathStat) int {
		return cmp.Or(cmp.Compare(working(b), working(a)), cmp.Compare(b.Successes, a.Successes))
	})
	w := 8
	for _, p := range rows {
		w = max(w, len(shortResolver(p.Resolver)))
	}
	format := fmt.Sprintf("%%-3s %%-4s %%-%ds %%4s %%4s %%5s %%3s\n", w)
	fmt.Fprintf(b, format, "via", "st", "resolver", "rtt", "loss", "ok", "len")
	for _, p := range rows {
		mark := "?"
		if p.Suspended {
			mark = "susp"
		} else if p.Verified {
			mark = "ok"
		}
		rtt, nameLen := "-", "-"
		if ms := p.RTT.Milliseconds(); ms > 0 {
			rtt = fmt.Sprint(ms)
		}
		if p.NameLen > 0 {
			nameLen = fmt.Sprint(p.NameLen)
		}
		fmt.Fprintf(b, format, p.Transport, mark, shortResolver(p.Resolver), rtt,
			fmt.Sprintf("%d%%", int(p.Loss*100)), fmt.Sprint(p.Successes), nameLen)
	}
}

var resolverPort = regexp.MustCompile(`^\[?(.*?)\]?:(53|853)$`)

// shortResolver drops the port, which the transport column implies.
func shortResolver(r string) string {
	if m := resolverPort.FindStringSubmatch(r); m != nil {
		return m[1]
	}
	return r
}

// diagnosis is the network test as a table for the report: one row per
// target, a listed site by its number only.
func diagnosis(t tr, d tunnel.Diagnosis) string { return diagnosisTable(t, d, false) }

// diagnosisLocal is the table for the user's own screen: listed sites by name.
func diagnosisLocal(t tr, d tunnel.Diagnosis) string { return diagnosisTable(t, d, true) }

func diagnosisTable(t tr, d tunnel.Diagnosis, names bool) string {
	rows := [][]string{append([]string{t.F("test_target")}, d.Ways...)}
	for _, r := range d.Rows {
		if r.Ladder != nil {
			continue // in plain words below the table
		}
		target := r.Target
		if r.Site > 0 {
			key := "test_site"
			if r.Own {
				key = "test_own_site"
			}
			target = t.F(key, r.Site, r.Via)
			if names && r.Host != "" {
				target = r.Host + " (" + r.Via + ")"
			}
		}
		row := []string{truncate(target, 32)}
		for _, x := range r.Results {
			switch {
			case x.Skip:
				row = append(row, "-")
			case x.OK && x.KB > 0:
				row = append(row, fmt.Sprintf("ok %dms %dKB", x.MS, x.KB))
			case x.OK:
				row = append(row, fmt.Sprintf("ok %dms", x.MS))
			default:
				row = append(row, cmp.Or(x.Error, "fail"))
			}
		}
		rows = append(rows, row)
	}
	widths := make([]int, len(rows[0]))
	for _, row := range rows {
		for i, cell := range row {
			if i < len(widths) {
				widths[i] = max(widths[i], len([]rune(cell)))
			}
		}
	}
	var b strings.Builder
	b.WriteString(t.F("test_time", clock(d.Time)) + "\n\n")
	for _, row := range rows {
		var cells []string
		for i, cell := range row {
			if i < len(widths) {
				cell += strings.Repeat(" ", widths[i]-len([]rune(cell)))
			}
			cells = append(cells, cell)
		}
		b.WriteString(strings.TrimRight(strings.Join(cells, "  "), " ") + "\n")
	}
	if d.SitesNotTested > 0 {
		b.WriteString(t.F("test_sites_not_tested", d.SitesNotTested) + "\n")
	}
	if d.OwnNotTested > 0 {
		b.WriteString(t.F("test_own_not_tested", d.OwnNotTested) + "\n")
	}
	if lines := statustext.LadderLines(t, d); lines != nil {
		b.WriteString("\n" + strings.Join(lines, "\n") + "\n")
	}
	return b.String()
}

// diagnosisSummary is the network test in one line for the event log.
func diagnosisSummary(d tunnel.Diagnosis) string {
	ok, failed := 0, 0
	for _, r := range d.Rows {
		if r.Ladder != nil {
			continue
		}
		for _, x := range r.Results {
			switch {
			case x.Skip:
			case x.OK:
				ok++
			default:
				failed++
			}
		}
	}
	return fmt.Sprintf("%d ok, %d failed", ok, failed)
}

func truncate(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

func bytes(n int64) string { return statustext.Bytes(n) }

func clock(t time.Time) string {
	if t.IsZero() {
		return "?"
	}
	return t.Local().Format("15:04:05")
}

func nonEmpty(parts ...string) []string {
	return slices.DeleteFunc(parts, func(s string) bool { return s == "" })
}

// otherNetworkLines is the report's summary of the "other" group: networks
// and ports, never addresses.
func otherNetworkLines(t tr, o *tunnel.OtherSummary) []string {
	if o == nil || len(o.Networks) == 0 {
		return nil
	}
	lines := []string{t.F("other_title")}
	for _, n := range o.Networks {
		lines = append(lines, t.F("other_row", n.Net, n.Port, n.OK, n.Stalled, n.Failed, n.Refused, clock(n.Last)))
	}
	if o.More > 0 {
		lines = append(lines, t.F("other_more", o.More))
	}
	return lines
}

// otherLocal lists the "other" addresses in full, for the user's own screen:
// never copied or sent.
func otherLocal(t tr, rows []tunnel.OtherAddr) string {
	if len(rows) == 0 {
		return ""
	}
	lines := []string{t.F("other_local_title")}
	for _, r := range rows {
		lines = append(lines, t.F("other_row", r.Addr, r.Port, r.OK, r.Stalled, r.Failed, r.Refused, clock(r.Last)))
	}
	return strings.Join(lines, "\n")
}
