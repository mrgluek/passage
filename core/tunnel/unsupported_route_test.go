package tunnel

import (
	"encoding/base64"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	links "github.com/mrgluek/passage-link/link"
)

func logged(t *Tunnel, what string) bool {
	return slices.ContainsFunc(t.Status(100).Events, func(e Event) bool { return strings.Contains(e.Msg, what) })
}

// A newer version saved a route this one cannot run: the rest of the state is
// kept, and the subscription is applied again.
func TestRestoreKeepsTheStateBesideAnUnsupportedRoute(t *testing.T) {
	sub, _, bundle := subFixture(t)
	bundle.Routes = []links.Route{subRoute("one"), subRoute("two")}
	saved, err := ApplySubFile(Config{Subscriptions: []Subscription{sub}}, sub, bundle)
	if err != nil {
		t.Fatal(err)
	}
	saved.Subscriptions[0].ETag, saved.Subscriptions[0].ETagSource = `"saved"`, sub.Sources[0]
	later := slices.IndexFunc(saved.Routes, func(r links.Route) bool { return r.ID == "two" })
	saved.Routes[later].Wire = saved.Routes[later].Type + "-v99"
	path := PlainState(filepath.Join(t.TempDir(), "state.json"))
	if err = SaveSubscriptionStateTo(path, saved); err != nil {
		t.Fatal(err)
	}

	// A route of the same id added by hand stays.
	manual := subRoute("two")
	manual.Priority = 5
	for _, start := range []Config{
		{Subscriptions: []Subscription{sub}},
		{Subscriptions: []Subscription{sub}, Routes: []links.Route{manual}},
	} {
		got, err := RestoreSubscriptionStateFrom(start, path)
		if err != nil {
			t.Fatal(err)
		}
		s := got.Subscriptions[0]
		if len(got.Routes) != 1+len(start.Routes) || !slices.Equal(s.RouteIDs, []string{"one"}) || !slices.Equal(got.Unsupported, []string{"two"}) {
			t.Fatal(len(got.Routes), s.RouteIDs, got.Unsupported)
		}
		if s.Revision != saved.Subscriptions[0].Revision || s.current() || s.ETag != "" || s.ETagSource != "" {
			t.Fatalf("not to be applied again: %+v", s)
		}
	}

	// The same for a config that is started as it was saved.
	cfg := saved
	cfg.Subscriptions = nil
	tun, err := Start(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()
	if !logged(tun, "route two: not supported by this version") {
		t.Error("the route left out is not in the log")
	}
}

func TestStartNamesARouteWithAnUnusableExitKey(t *testing.T) {
	_, public := testExitKeys(t)
	zeros := make(links.ExitKey, 32)
	tun, err := Start(Config{Routes: []links.Route{
		exitTestRoute("zeros", "wss", "wss-v2", zeros),
		exitTestRoute("good", "wss", "wss-v2", public),
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()
	if !logged(tun, "route zeros: its exit key cannot be used") {
		t.Error("the route left out is not in the log")
	}
	if logged(tun, base64.StdEncoding.EncodeToString(zeros)) || logged(tun, "route good:") {
		t.Error("unexpected log line")
	}
}
