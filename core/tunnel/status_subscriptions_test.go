package tunnel

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestStatusReportsSubscriptionCount(t *testing.T) {
	tt := newTestTunnel(t, "auto", nil, nil)
	line, _ := json.Marshal(tt.Status(0))
	if !strings.Contains(string(line), `"subscription_count":0`) {
		t.Fatalf("no count of 0 in the report: %s", line)
	}
	sub, _, _ := subFixture(t)
	tt.subs = &subscriptionRuntime{cfg: Config{Subscriptions: []Subscription{sub, sub}}}
	if got := tt.Status(0).SubscriptionCount; got != 2 {
		t.Fatalf("subscription_count = %d, want 2", got)
	}
}
