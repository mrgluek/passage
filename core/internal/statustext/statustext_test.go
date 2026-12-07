package statustext

import (
	"strings"
	"testing"
	"time"

	"github.com/mrgluek/passage/core/tunnel"
)

func sample() tunnel.Status {
	used := time.Unix(1_800_000_000, 0)
	return tunnel.Status{
		Mode:  tunnel.ModeAuto,
		Route: "direct",
		State: "direct",
		Groups: map[string]tunnel.GroupStatus{
			"relay.example.org": {Kind: "relay", Route: "direct", LastConn: &used},
			"telegram":          {Kind: "telegram", Route: "tunnel", Via: "iroh", Targets: []string{"t"}},
		},
		Tunnels: []tunnel.RouteState{{ID: "iroh-1", Type: "iroh", State: "up"}, {ID: "wss-1", Type: "wss", State: "idle"}},
	}
}

func TestSummaryGolden(t *testing.T) {
	now := time.Unix(1_800_000_060, 0)
	for _, tc := range []struct {
		lang                                   string
		oneLine, routes, channels, tunnel, net string
	}{
		{"en", "Mail: direct · Tg: Iroh · Network: open · Iroh: connected, WSS: standby", "Mail: direct · Tg: Iroh",
			"Mail: direct · Tg: via iroh tunnel", "Iroh: connected, WSS: standby", "Network: open"},
		{"ru", "Почта: напрямую · Tg: Iroh · Сеть: открыта · Iroh: подключён, WSS: ожидает", "Почта: напрямую · Tg: Iroh",
			"Почта: напрямую · Tg: через iroh-туннель", "Iroh: подключён, WSS: ожидает", "Сеть: открыта"},
	} {
		t.Run(tc.lang, func(t *testing.T) {
			tr := Tr(Table(tc.lang))
			s := sample()
			for name, got := range map[string][2]string{
				"OneLine":     {OneLine(tr, s), tc.oneLine},
				"RoutesLine":  {RoutesLine(tr, s), tc.routes},
				"TunnelState": {TunnelState(tr, s), tc.tunnel},
				"NetworkLine": {NetworkLine(tr, s), tc.net},
			} {
				if got[0] != got[1] {
					t.Errorf("%s: got %q, want %q", name, got[0], got[1])
				}
			}
			if got, shown := ChannelLines(tr, s, now, nil); got != tc.channels || len(shown) != 2 {
				t.Errorf("ChannelLines: got %q (%d shown), want %q", got, len(shown), tc.channels)
			}
		})
	}
}

func TestEmptyStatusAndNoTunnel(t *testing.T) {
	tr := Tr(Table("en"))
	if got := TunnelState(tr, tunnel.Status{}); got != "tunnel: no link" {
		t.Errorf("TunnelState: %q", got)
	}
	if got, _ := ChannelLines(tr, tunnel.Status{}, time.Unix(1, 0), nil); got != "" {
		t.Errorf("ChannelLines: %q", got)
	}
	if got := NetworkLine(tr, tunnel.Status{Mode: "always"}); got != "" {
		t.Errorf("NetworkLine on a fixed route: %q", got)
	}
}

func TestHealthTitleKey(t *testing.T) {
	for _, tc := range []struct {
		h    tunnel.Health
		want string
	}{
		{tunnel.Health{State: "starting"}, "h_title_connecting"},
		{tunnel.Health{State: "working"}, "h_title_working"},
		{tunnel.Health{State: "limited"}, "h_title_working"},
		{tunnel.Health{State: "problem", Reason: "no_internet"}, "h_title_no_internet"},
		{tunnel.Health{State: "problem", Reason: "server_down"}, "h_title_server_down"},
		{tunnel.Health{State: "problem", Reason: "no_route"}, "h_title_no_route"},
		{tunnel.Health{State: "problem", Reason: "slow"}, "h_title_slow"},
		{tunnel.Health{State: "problem", Reason: "other"}, "h_title_slow"},
		{tunnel.Health{}, "h_title_on"},
	} {
		if got := HealthTitleKey(tc.h); got != tc.want {
			t.Errorf("%+v: got %s, want %s", tc.h, got, tc.want)
		}
	}
}

func TestHealthTitlesExistInBothLanguages(t *testing.T) {
	for _, lang := range []string{"en", "ru"} {
		for _, key := range []string{"h_title_connecting", "h_title_working", "h_title_no_internet", "h_title_server_down", "h_title_no_route", "h_title_slow", "h_title_on"} {
			if texts[lang][key] == "" {
				t.Errorf("%s: missing %s", lang, key)
			}
		}
	}
}

func TestEveryEnglishKeyHasRussian(t *testing.T) {
	for key := range texts["en"] {
		if texts["ru"][key] == "" {
			t.Errorf("missing Russian string: %s", key)
		}
	}
	for key := range cliTexts["en"] {
		if cliTexts["ru"][key] == "" {
			t.Errorf("missing Russian CLI string: %s", key)
		}
	}
	for lang, m := range texts {
		for key := range m {
			if _, ok := texts["en"][key]; !ok {
				t.Errorf("%s has %s, English does not", lang, key)
			}
		}
	}
}

func TestRouteNames(t *testing.T) {
	tr := Tr(Table("en"))
	for _, tc := range []struct{ route, via, want string }{
		{"direct", "", "direct"}, {"tunnel", "", "tunnel"}, {"tunnel", "wss", "WSS"},
		{"tunnel", "iroh", "Iroh"}, {"tunnel", "soar", "Soar"}, {"tunnel", "turn", "TURN"},
		{"tunnel", "http", "HTTP"}, {"smart", "", "direct (tuned)"}, {"x", "", "x"},
	} {
		got := RouteName(tr, tc.route, tc.via)
		if got != tc.want {
			t.Errorf("RouteName(%s,%s) = %q, want %q", tc.route, tc.via, got, tc.want)
		}
	}
	if RouteLabel(tr, "iroh") != "Iroh" || RouteLabel(tr, "wss") != "WSS" || RouteLabel(tr, "zzz") != "zzz" {
		t.Error("RouteLabel")
	}
}

func TestBytes(t *testing.T) {
	for n, want := range map[int64]string{0: "0 B", 1023: "1023 B", 1024: "1.0 KB", 1536: "1.5 KB", 1048576: "1.0 MB", 3 << 30: "3072.0 MB"} {
		if got := Bytes(n); got != want {
			t.Errorf("%d: got %q, want %q", n, got, want)
		}
	}
}

func TestQuantityAndF(t *testing.T) {
	en := Tr{"x_one": "%d route", "x_other": "%d routes"}
	ru := Tr{"x_one": "%d маршрут", "x_few": "%d маршрута", "x_many": "%d маршрутов", "x_other": "%d маршрута"}
	for n, want := range map[int64]string{1: "1 route", 2: "2 routes", 0: "0 routes"} {
		if got := en.Quantity("x", n, n); got != want {
			t.Errorf("en %d: %q", n, got)
		}
	}
	for n, want := range map[int64]string{1: "1 маршрут", 2: "2 маршрута", 5: "5 маршрутов", 11: "11 маршрутов", 21: "21 маршрут", 22: "22 маршрута"} {
		if got := ru.Quantity("x", n, n); got != want {
			t.Errorf("ru %d: %q", n, got)
		}
	}
	if got := (Tr{}).F("missing_key"); got != "missing_key" {
		t.Error(got)
	}
	if got := CLITable("ru").F("cli_status"); got != "Состояние" {
		t.Error(got)
	}
	if !strings.Contains(CLITable("en").F("cli_header", "1", "a"), "SOCKS5 a") {
		t.Error("cli_header")
	}
}
