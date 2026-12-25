package tunnel

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	links "github.com/mrgluek/passage-link/link"
)

// AuthorKey is supplied by the local release build, never by a link.
var AuthorKey string

type ImportResult struct {
	SubscriptionID string   `json:"subscription_id,omitempty"`
	Config         Config   `json:"config"`
	Signature      string   `json:"signature"`
	Mode           string   `json:"mode"`
	Count          int      `json:"count"`
	IDs            []string `json:"route_ids"`
	Collision      bool     `json:"collision"`
	// Held lists route ids of the link that were left to a trusted subscription.
	Held         []string                 `json:"held_route_ids,omitempty"`
	Subscription *SubscriptionDescription `json:"subscription,omitempty"`
}

func ImportLink(existing Config, text string, replaceIDs bool) (ImportResult, error) {
	return importLink(existing, text, replaceIDs, false)
}

// ImportStartupLink is ImportLink for a link that is given again at every start:
// a merge link's route whose id a saved trusted subscription holds is left to
// the subscription, whether it is the same route or a newer one.
func ImportStartupLink(existing Config, text string) (ImportResult, error) {
	return importLink(existing, text, false, true)
}

func importLink(existing Config, text string, replaceIDs, keepTrusted bool) (ImportResult, error) {
	var result ImportResult
	if strings.TrimSpace(text) == "" {
		result.Mode = "replace"
		result.IDs = []string{}
		return result, nil
	}
	if !strings.Contains(text, "#v2.") {
		cfg, err := ParseLink(text)
		if err != nil {
			return result, err
		}
		result.Config = keepSubscriptions(existing, cfg)
		result.Signature = "unsigned_legacy"
		result.Mode = "replace"
		result.Count = 1
		result.IDs = []string{"legacy-dns"}
		return result, nil
	}
	trusted, err := authorKeys()
	if err != nil {
		return result, err
	}
	if invite, e := links.DecodeInvite([]byte(text), trusted); e == nil {
		result.Config, result.Signature, result.Mode = existing, invite.Signature, "subscribe"
		result.Subscription = &SubscriptionDescription{subscriptionDisplayName(invite.Invite.Name), len(invite.Invite.Sources), invite.Invite.Seed != nil}
		for _, sub := range existing.Subscriptions {
			if sub.ID == hex.EncodeToString(invite.Invite.ID) && !bytes.Equal(sub.Signer, invite.Invite.Signer) {
				result.Collision = true
			}
		}
		return result, nil
	}
	decoded, err := links.ParseURI(text, trusted)
	if err != nil {
		return result, badLink(err)
	}
	if decoded.Bundle.Sub != nil {
		return result, &linkError{LinkNeedsInvite, errors.New("subscription bundle requires an invite")}
	}
	if decoded.Signature != "trusted_author" {
		before := len(decoded.Bundle.Routes)
		decoded.Bundle.Routes = withoutScripts(decoded.Bundle.Routes)
		if before > 0 && len(decoded.Bundle.Routes) == 0 {
			return result, &linkError{LinkUntrusted, errors.New("these routes are accepted only from the trusted author")}
		}
	}
	count := len(decoded.Bundle.Routes)
	if keepTrusted && decoded.Bundle.Mode == "merge" {
		// An invalid bundle stays invalid, whatever would be left out of it.
		if _, err := decoded.Bundle.Validate(); err != nil {
			return result, badLink(err)
		}
		held := map[string]bool{}
		for _, sub := range existing.Subscriptions {
			if len(trusted) > 0 && bytes.Equal(sub.Signer, trusted[0]) {
				for _, id := range sub.RouteIDs {
					held[id] = true
				}
			}
		}
		decoded.Bundle.Routes = slices.DeleteFunc(slices.Clone(decoded.Bundle.Routes), func(r links.Route) bool {
			if held[r.ID] {
				result.Held = append(result.Held, r.ID)
			}
			return held[r.ID]
		})
	}
	decoded.Bundle.Routes = skipUnusable(decoded.Bundle.Routes)
	for _, r := range decoded.Bundle.Routes {
		result.IDs = append(result.IDs, r.ID)
	}
	routes := existing.Routes
	if len(routes) == 0 && existing.Zone != "" {
		routes = legacyRoutes(existing)
	}
	apply := func(replace bool) ([]links.Route, error) {
		if len(result.Held) > 0 && len(decoded.Bundle.Routes) == 0 {
			return routes, nil // every route is held; an empty bundle is not valid
		}
		return links.Apply(routes, decoded.Bundle, replace)
	}
	installed, err := apply(false)
	if err != nil {
		if _, check := apply(true); check != nil {
			return result, err
		}
		result.Collision = true
		if replaceIDs {
			installed, err = apply(true)
		} else {
			installed = nil
			err = nil
		}
	}
	if err != nil {
		return result, badLink(err)
	}
	result.Signature = decoded.Signature
	result.Mode = decoded.Bundle.Mode
	result.Count = count - len(result.Held)
	result.Config = existing
	result.Config.Zone = ""
	result.Config.Key = ""
	result.Config.Routes = installed
	result.Config.Subscriptions = slices.Clone(existing.Subscriptions)
	for j, sub := range result.Config.Subscriptions {
		var kept []string
		for _, id := range sub.RouteIDs {
			if decoded.Bundle.Mode != "replace" && !slices.Contains(result.IDs, id) {
				kept = append(kept, id)
			}
		}
		if len(kept) < len(sub.RouteIDs) {
			sub.applyAgain()
		}
		sub.RouteIDs = kept
		result.Config.Subscriptions[j] = sub
	}
	if decoded.Bundle.Mode == "replace" {
		result.Config.RouteEdits = nil
	} else {
		result.Config.RouteEdits = MinimalEdits(installed, result.Config.RouteEdits)
	}
	if decoded.Signature == "trusted_author" && len(decoded.Bundle.Canaries) > 0 {
		result.Config.Canaries = slices.Clone(decoded.Bundle.Canaries)
	}
	if decoded.Signature == "trusted_author" && decoded.Bundle.References != nil {
		result.Config.References = nilIfEmpty(decoded.Bundle.References)
		if len(decoded.Bundle.References) > 0 {
			result.Config.Subscriptions = slices.Clone(result.Config.Subscriptions)
			clearRefsMarkers(result.Config.Subscriptions, -1)
		}
	}
	if decoded.Signature == "trusted_author" && len(decoded.Bundle.DoT) > 0 {
		result.Config.DoT = slices.Clone(decoded.Bundle.DoT)
	}
	if decoded.Signature == "trusted_author" && len(decoded.Bundle.DoH) > 0 {
		result.Config.DoH = slices.Clone(decoded.Bundle.DoH)
	}
	if decoded.Signature == "trusted_author" && len(decoded.Bundle.Updates) > 0 {
		result.Config.UpdateSources = decoded.Bundle.Updates
	}
	result.Config, err = result.Config.Normalize()
	return result, badLink(err)
}

// keepSubscriptions puts the subscriptions of existing, with the routes they
// own, into the config a legacy link replaces everything else with.
func keepSubscriptions(existing, cfg Config) Config {
	if len(existing.Subscriptions) == 0 {
		return cfg
	}
	owned := map[string]bool{}
	for _, sub := range existing.Subscriptions {
		for _, id := range sub.RouteIDs {
			owned[id] = true
		}
	}
	var routes []links.Route
	for _, r := range existing.Routes {
		if owned[r.ID] {
			routes = append(routes, r)
		}
	}
	if !owned["legacy-dns"] {
		routes = append(routes, legacyRoutes(cfg)...)
	}
	cfg.Zone, cfg.Key = "", ""
	cfg.Routes = links.Sorted(routes)
	cfg.RouteEdits = MinimalEdits(cfg.Routes, existing.RouteEdits)
	cfg.Subscriptions = slices.Clone(existing.Subscriptions)
	trusted, _ := authorKeys()
	for i := range cfg.Subscriptions {
		s := &cfg.Subscriptions[i]
		if s.Closed {
			continue
		}
		s.applyAgain()
		// The lists a trusted subscription may have supplied stay in force.
		if len(trusted) > 0 && bytes.Equal(s.Signer, trusted[0]) {
			if len(existing.Canaries) > 0 {
				cfg.Canaries = slices.Clone(existing.Canaries)
			}
			cfg.References = slices.Clone(existing.References)
			cfg.UpdateSources = slices.Clone(existing.UpdateSources)
			cfg.DoT, cfg.DoH = slices.Clone(existing.DoT), slices.Clone(existing.DoH)
		}
	}
	return cfg
}

// applyAgain makes the next refresh apply the stored revision once more, after
// a link changed what it had installed. The revision itself stays, so an older
// file is still refused.
func (s *Subscription) applyAgain() {
	s.Schema, s.AppliedZ = 0, false
	s.ETag, s.ETagSource, s.ETagZ = "", "", false
}

// legacyRoutes turns a v1 link's zone and key into its one soar route.
func legacyRoutes(c Config) []links.Route {
	p := links.SoarParams{Zone: c.Zone, Resolvers: c.Resolvers, Canaries: c.Canaries}
	p.Key, _ = base64.StdEncoding.DecodeString(c.Key)
	raw, _ := json.Marshal(p)
	var params map[string]any
	json.Unmarshal(raw, &params)
	return []links.Route{{ID: "legacy-dns", Type: "soar", Wire: "soar-v1", Priority: 100, IPv6: c.TunnelIPv6, Params: params}}
}
