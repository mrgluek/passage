package tunnel

import (
	"context"
	"testing"
	"time"
)

// Two relay routes with one guest get their credentials in turn, which takes
// longer than one check: the network test must not count that wait.
func TestDiagnoseWaitsForSharedRelayCredentials(t *testing.T) {
	f := newFakeCallService(t)
	shares := &guestShares{}
	env := v2Fixture(t, v2Opts{})
	user, pass := turnSecretCredentials(turnTestSecret, time.Now().Add(time.Hour))
	f.turnURL, f.turnUser, f.turnCred = "turn:"+env.relay, user, pass
	second, err := NewTURNV2Client(env.params, nil, TURNV2Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { second.Close() })
	clients := []soarClient{env.client, second}
	for _, c := range clients {
		g, err := newGuestProvider(f.cfgNoTTL(), TURNV2Options{})
		if err != nil {
			t.Fatal(err)
		}
		shares.attach(g)
		g.client, g.floor = f.srv.Client(), 500*time.Millisecond
		c.(*WSSClient).turnV2.entries[0].creds.p = g
	}
	tt := newTestTunnel(t, ModeAuto, nil, nil)
	dcs, limit := diagTelegramDCs, diagRouteTimeout
	// One flow is about 2 s, both about 3.5 s.
	diagTelegramDCs, diagRouteTimeout = nil, 3*time.Second
	defer func() { diagTelegramDCs, diagRouteTimeout = dcs, limit }()
	tt.cfg.Canaries, tt.cfg.References = []string{"mail.example.org:443"}, nil
	tt.client = &routePool{clients: clients, ids: []string{"relay-a", "relay-b"}, kinds: []string{"turn", "turn"}, ipv6: []bool{false, false}}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	d := tt.Diagnose(ctx)
	for i, w := range d.Ways[1:] {
		// The target is a plain echo, so the TLS check fails there; it must
		// get that far on both routes.
		if r := d.Rows[0].Results[i+1]; r.Error == errCredPending.Error() || r.Error == "timeout" {
			t.Errorf("%s: %s", w, r.Error)
		}
	}
}
