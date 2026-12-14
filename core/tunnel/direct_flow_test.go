package tunnel

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	links "github.com/mrgluek/passage-link/link"
)

// directBlob is a subscription file sealed by the publisher's passage-link
// (route-level direct=true, revision 3).
const directBlob = "50535542317701f8e3419a1df0aa1576eb3743385fb5d4c36896f0d168d35cbbf6d2eae2f93160c25e80442e24d82e842ef875d6b792d7e9f03bec2ca0d0bde7f47b36d2bc9d6acf0562f591a5826c46315bcda82964f0dae121be683f5f3639e225f8a49d9ec3bdd53acb7afb684d5d850836698fa023a39efd5c4d67674a5508562f573ce39ef2b7ff8fc54cbebe4eb68c9c822db43f46b2ce86bc02300a1c7e1ff86a4710d5aface1345f1bbb6a164e00bf3e7aeabfb86b5a6e97a20dbc042058a6b27a312cfa9e2529a7ff427ed959797ef15686ebe5160f53ca9e752e02ac313814fe29526c2f8369637799444179c6199a3e6de8898a2b7e0db705b549de8eaadace69a0f7597a3784b3b415370232d75da14d54cee09448d2e1c41ab91225fc28cf21ab4dcd6972a42c9af22a11906624ce85cba56e39b5c224c75d549821efd88657a7a217e05a636f30eb7cab1d56b01f498bb4179c7fd36b91a54cd05d0cbf4acd934b6eb5f04f9ceee1c7bc3af4e35e3a490cc636789fe4bb10a20d610990b4aab31d77d1b1333b4e1851cf728a7037d804dfd6dd7c449e05fb8cf712f65e1c8e76a931e1e7b8f8e38f0882cdf6886c9ddb1a5f1b17f5058688b7a33019a4b570d69e0b4ec0bfba4d903bff3e8eb33984775f660aaa9fcd9631d8f6388569996669e8a452ae294983b808dc7485965b3274ce483716d5c4fed27e14266f871aa90246e081b59985b96570dfc272215ca6ee50e5a6341ef7ea06c65a636a44036b0c4bae660c3c90754e1b25ae536299ff2ddf8d14f82b7bde1de85bff8ccb9bf7050ed65bebd4b97feb621ccaf9fbca0d7edd7a2125763bc83ee6ccbfb9ea8c3a89632f5064631100f7f555bafc0cc7a7a13b5827a050edb95d34d46696032cbd3bf8202620a1bea73d692dec378718c04050a0a96bc599af9fc89397ed11683fa58a856b077cebbd23bede5629a549727101fcf526843452c13db85ae88c74e431379134656ed5b135e2facb0ec8fb620d3e26ce73d79d350a095432201e1d1cdeb4810c1bab7a39040f78aaeed59b4da6e3b3bd99ca86bc9b464248115a417dda5baee89a3aa935f1ba658fdbb39cbd878290e05d59c3971628973a40ae2f433e55f750056e1c2c9509745579315c5c5f3e1542e47325cdde3c38777eecf63d008d839b2e9d1c505b8715638643ab75aa770e5390bb555554efc2cca921db41dd31afcfe3c0852619c19a8aa3c5a736e8895e3508ac630cff683dfe2c66d6a0661fd4ff4fd860921413965173f552c16478fb0b1ad4c37beb8a4caadbd43ba1e7cfa0e011d94bd85af76b63670c8449101c33b177ac981dbca2f6064935bdcb2101983bb22cc63814964a6c5928a9cd958e50ba5d432eed59210529f670703d771099875ff113e17daa671fefda99e8c1d4e69cdf25d54a014c7c5febd734bd21062681c133dfef6534f0995abe6b9dc2f3fe1a433dccd4f9e0ac0c45e670253adbdfd2a42d64"

func TestRouteDirectSurvivesSubscriptionRefresh(t *testing.T) {
	blob, err := hex.DecodeString(directBlob)
	if err != nil {
		t.Fatal(err)
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
	pub := key.Public().(ed25519.PublicKey)
	sub := Subscription{ID: hex.EncodeToString(bytes.Repeat([]byte{1}, 16)), Name: "Example", Signer: pub, ReadKey: bytes.Repeat([]byte{2}, 32)}
	trustSubscription(t, sub)
	old := subscriptionTestHTTP
	subscriptionTestHTTP = true
	t.Cleanup(func() { subscriptionTestHTTP = old })
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(blob) }))
	defer server.Close()
	sub.Sources = []string{server.URL + "/invite"}
	var ref SubscriptionRefresher
	out := ref.Refresh(context.Background(), Config{Subscriptions: []Subscription{sub}}, nil)
	if len(out.Config.Routes) != 1 || out.Config.Subscriptions[0].Revision != 3 {
		t.Fatalf("refresh failed: %+v", out.Config.Subscriptions[0])
	}
	if !out.Config.Routes[0].Direct {
		t.Fatal("Direct lost by refresh")
	}
	raw, err := json.Marshal(out.Config)
	if err != nil {
		t.Fatal(err)
	}
	var back Config
	if err = json.Unmarshal(raw, &back); err != nil || !back.Routes[0].Direct {
		t.Fatal("Direct lost by config json", err)
	}
	if !Edited(back.Routes, back.RouteEdits)[0].Direct {
		t.Fatal("Direct lost by Edited")
	}
	_ = links.Route{}
}

// A copy of the same revision stored before the app read the direct key has
// the route without it; it must be applied again.
func TestRouteDirectAppliedToStoredSameRevision(t *testing.T) {
	blob, _ := hex.DecodeString(directBlob)
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
	pub := key.Public().(ed25519.PublicKey)
	sub := Subscription{ID: hex.EncodeToString(bytes.Repeat([]byte{1}, 16)), Name: "Example", Signer: pub, ReadKey: bytes.Repeat([]byte{2}, 32), Revision: 3, Schema: 5, RouteIDs: []string{"iroh"}}
	trustSubscription(t, sub)
	old := subscriptionTestHTTP
	subscriptionTestHTTP = true
	t.Cleanup(func() { subscriptionTestHTTP = old })
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(blob) }))
	defer server.Close()
	sub.Sources = []string{server.URL + "/invite"}
	opened, err := links.OpenSubFile(blob, bytes.Repeat([]byte{1}, 16), sub.ReadKey, pub)
	if err != nil {
		t.Fatal(err)
	}
	stale := opened.Bundle.Routes[0]
	stale.Direct = false
	cfg := Config{Subscriptions: []Subscription{sub}, Routes: []links.Route{stale}}
	var ref SubscriptionRefresher
	out := ref.Refresh(context.Background(), cfg, nil)
	if len(out.Config.Routes) != 1 || !out.Config.Routes[0].Direct || !out.Changed {
		t.Fatalf("stored revision 3 kept without direct: %+v", out.Config.Routes)
	}
}
