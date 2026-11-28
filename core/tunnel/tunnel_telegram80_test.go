package tunnel

import (
	"slices"
	"testing"
)

func TestTunnelTargetsSkipTelegramPort80(t *testing.T) {
	hosts := []string{"149.154.167.50:80", "149.154.167.50:443", "[2001:b28:f23c::1]:80"}
	tg := &group{kind: kindTelegram}
	if got := tunnelTargets(tg, hosts); !slices.Equal(got, []string{"149.154.167.50:443"}) {
		t.Fatalf("telegram: %v", got)
	}
	relay := &group{kind: kindRelay}
	if got := tunnelTargets(relay, []string{"mx.example.org:80"}); len(got) != 1 {
		t.Fatalf("relay: %v", got)
	}
}
