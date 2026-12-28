package main

import (
	"strings"
	"testing"

	"github.com/mrgluek/passage/core/tunnel"
)

func TestStatusLineHasPathDistribution(t *testing.T) {
	st := tunnel.TURNExitV2Stats{Sessions: 2, Paths: 5}
	st.Dist.Sessions, st.Dist.Peak = 7, 9
	st.Dist.Secs = [4]float64{60, 20, 15, 5}
	got := statusLine(st)
	for _, w := range []string{"sessions=2", "paths=5", "started=7", "peak_paths=9", "paths_1-2=60s(60%)", "paths_3-4=20s(20%)", "paths_5-8=15s(15%)", "paths_9+=5s(5%)"} {
		if !strings.Contains(got, w) {
			t.Errorf("%q missing from %q", w, got)
		}
	}
	if !strings.Contains(statusLine(tunnel.TURNExitV2Stats{}), "paths_9+=0s(0%)") {
		t.Error("empty stats not formatted")
	}
}

func TestSessionsLine(t *testing.T) {
	got := sessionsLine(tunnel.TURNExitSessions{V1: 1, V2: 2, V2Keyed: 3})
	if got != "sessions turn-v1=1 turn-v2=2 turn-v2-keyed=3" {
		t.Fatalf("%q", got)
	}
}
