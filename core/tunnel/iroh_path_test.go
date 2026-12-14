package tunnel

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	links "github.com/mrgluek/passage-link/link"
)

func TestIrohArgs(t *testing.T) {
	p := links.IrohParams{Relay: "https://relay.example.org", Ticket: "nodeabc"}
	for _, tc := range []struct {
		name          string
		direct        bool
		noDirect      bool
		v4, v6, alive string
	}{
		{"relay only", false, true, "127.0.0.1:0", "[::1]:0", "3"},
		{"direct", true, false, "0.0.0.0:0", "[::]:0", "10"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := irohArgs(p, tc.direct, "linux")
			if got := slices.Contains(args, "--no-direct"); got != tc.noDirect {
				t.Fatalf("--no-direct = %v in %q", got, args)
			}
			at := func(flag string) string {
				i := slices.Index(args, flag)
				if i < 0 || i+1 >= len(args) {
					t.Fatalf("%s missing in %q", flag, args)
				}
				return args[i+1]
			}
			if at("--ipv4-addr") != tc.v4 || at("--ipv6-addr") != tc.v6 || at("--keepalive") != tc.alive || at("--relay") != p.Relay || args[len(args)-1] != p.Ticket {
				t.Fatalf("args %q", args)
			}
		})
	}
}

// A relay-only route gets exactly the options of 0.9.20.
func TestIrohArgsRelayOnlyUnchanged(t *testing.T) {
	p := links.IrohParams{Relay: "https://relay.example.org", Ticket: "nodeabc"}
	for goos, keepalive := range map[string]string{"linux": "3", "android": "5", "windows": "3"} {
		want := []string{"--relay", p.Relay, "--no-direct", "--idle-timeout", "2400", "--keepalive", keepalive, "--ipv4-addr", "127.0.0.1:0", "--ipv6-addr", "[::1]:0", p.Ticket}
		if got := irohArgs(p, false, goos); !slices.Equal(got, want) {
			t.Fatalf("%s: %q", goos, got)
		}
	}
}

func TestIrohPathWriter(t *testing.T) {
	long := strings.Repeat("x", irohPathLine+10)
	for _, tc := range []struct {
		name   string
		chunks []string
		want   []string
	}{
		{"one line", []string{"passage-iroh path direct\n"}, []string{"direct"}},
		{"split", []string{"passage-iroh pa", "th rel", "ay\npassage-iroh path mixed\n"}, []string{"relay", "mixed"}},
		{"crlf", []string{"passage-iroh path none\r\n"}, []string{"none"}},
		{"other output", []string{"Warning: Failed to connect to the home relay\n", "passage-iroh path direct(1.2.3.4:5)\n", "passage-iroh path relay"}, nil},
		{"long line", []string{long, "passage-iroh path direct\n", "passage-iroh path relay\n"}, []string{"relay"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got []string
			w := &irohPathWriter{on: func(kind string) { got = append(got, kind) }}
			for _, c := range tc.chunks {
				if n, err := w.Write([]byte(c)); n != len(c) || err != nil {
					t.Fatalf("write %d %v", n, err)
				}
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestIrohPathStats(t *testing.T) {
	now := time.Unix(1000, 0)
	p := &irohPaths{now: func() time.Time { return now }}
	if p.snapshot("fi") != nil {
		t.Fatal("stats before any report")
	}
	step := func(d time.Duration, kind string) {
		now = now.Add(d)
		p.set(kind)
	}
	step(0, "relay")
	step(10*time.Second, "direct")
	step(60*time.Second, "mixed")
	step(5*time.Second, "direct")
	step(5*time.Second, "") // helper stopped: the pause counts nowhere
	step(time.Hour, "relay")
	now = now.Add(10 * time.Second)
	s := p.snapshot("fi")
	want := IrohPathStats{Path: "relay", DirectS: 65, RelayS: 20, MixedS: 5, DirectPct: 72, RelayPct: 22, MixedPct: 6, Changes: 5, Line: "iroh route fi: direct 72% / relay 22% / mixed 6%"}
	if *s != want {
		t.Fatalf("got %+v\nwant %+v", *s, want)
	}
}

// The status rows and the network test carry each iroh route's path share.
func TestRoutePoolReportsIrohPath(t *testing.T) {
	client, err := newRoutePool(Config{PrivateDir: t.TempDir(), Routes: []links.Route{{ID: "fi", Type: "iroh", Direct: true}, {ID: "de", Type: "iroh"}}})
	if err != nil {
		t.Fatal(err)
	}
	p := client.(*routePool)
	defer p.Close()
	now := time.Unix(1000, 0)
	fi := slices.Index(p.ids, "fi")
	paths := p.clients[fi].(*irohClient).paths
	paths.now = func() time.Time { return now }
	paths.set("relay")
	now = now.Add(time.Second)
	paths.set("direct")
	now = now.Add(3 * time.Second)
	states := p.states()
	if states[fi].IrohPath == nil || states[fi].IrohPath.Line != "iroh route fi: direct 75% / relay 25%" || states[1-fi].IrohPath != nil {
		t.Fatalf("states %+v %+v", states[fi].IrohPath, states[1-fi].IrohPath)
	}
	b, _ := json.Marshal(states[fi])
	if !strings.Contains(string(b), `"iroh_path":{"path":"direct","direct_s":3,"relay_s":1,"direct_pct":75,"relay_pct":25,"changes":2,`) {
		t.Fatalf("json %s", b)
	}
	if lines := p.irohPathLines(); !slices.Equal(lines, []string{"iroh route fi: direct 75% / relay 25%"}) {
		t.Fatalf("lines %q", lines)
	}
}

// Direct shows the route's own setting, also before any path is reported,
// and the last path stays visible once the helper stopped.
func TestRouteStateDirectAndLastPath(t *testing.T) {
	client, err := newRoutePool(Config{PrivateDir: t.TempDir(), Routes: []links.Route{{ID: "fi", Type: "iroh", Direct: true}, {ID: "de", Type: "iroh"}}})
	if err != nil {
		t.Fatal(err)
	}
	p := client.(*routePool)
	defer p.Close()
	fi := slices.Index(p.ids, "fi")
	states := p.states()
	if !states[fi].Direct || states[fi].IrohPath != nil || states[1-fi].Direct {
		t.Fatalf("states %+v %+v", states[fi], states[1-fi])
	}
	b, _ := json.Marshal(states)
	if strings.Count(string(b), `"direct":true`) != 1 {
		t.Fatalf("json %s", b)
	}
	paths := p.clients[fi].(*irohClient).paths
	paths.set("direct")
	if got := p.states()[fi].IrohPath; got.Path != "direct" || got.LastPath != "" {
		t.Fatalf("running %+v", got)
	}
	paths.set("")
	if got := p.states()[fi].IrohPath; got.Path != "" || got.LastPath != "direct" {
		t.Fatalf("stopped %+v", got)
	}
}
