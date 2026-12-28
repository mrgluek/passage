package tunnel

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	links "github.com/mrgluek/passage-link/link"
)

// ErrSubscriptionClosed is returned for a subscription its publisher closed.
var ErrSubscriptionClosed = errors.New("closed")

// Only package tests enable HTTP fixtures.
var subscriptionTestHTTP bool

// subscriptionTestNoZ keeps a test on the first-format file only.
var subscriptionTestNoZ bool

// Subscription holds private subscription state; only SubscriptionStatus is public.
type Subscription struct {
	SourceStats   map[string]SubscriptionSourceStats `json:"source_stats,omitempty"`
	Closed        bool                               `json:"closed,omitempty"`
	ID            string                             `json:"id"`
	Name          string                             `json:"name"`
	Signer        []byte                             `json:"signer"`
	Sources       []string                           `json:"sources"`
	InviteSources []string                           `json:"invite_sources,omitempty"`
	BundleSources []string                           `json:"bundle_sources,omitempty"`
	Canaries      []string                           `json:"canaries,omitempty"`
	References    []string                           `json:"references,omitempty"`
	// RefsCleared records an explicit empty list from the trusted author, so a
	// list from a static link does not come back after a restart.
	RefsCleared bool `json:"references_cleared,omitempty"`
	// Sites come from the trusted author's file and are replaced on every apply.
	Sites []links.SiteGroup `json:"sites,omitempty"`
	// Apps come from the trusted author's file too, replaced on every apply.
	Apps []links.AppGroup `json:"apps,omitempty"`
	// TestSources come from the trusted author's file too, replaced on every
	// apply. Their addresses are private: never in a status, report or log.
	TestSources []links.TestSource `json:"test_sources,omitempty"`
	ReadKey     []byte             `json:"read_key"`
	// Invite is the original signed invite, kept so it can be shared. It is
	// never logged or put into reports.
	Invite   string `json:"invite,omitempty"`
	Revision uint64 `json:"revision"`
	// Schema is the state format that applied this copy. A lower value means an
	// older app stored it, so the next refresh applies the same revision again
	// and picks up fields that app did not know.
	Schema int `json:"schema,omitempty"`
	// ExitFields says the copy was applied by a release that keeps the exit
	// fields of routes. An older one drops them when it writes the state, but
	// keeps Schema; it drops this mark too.
	ExitFields bool   `json:"exit_fields,omitempty"`
	ETag       string `json:"etag,omitempty"`
	ETagSource string `json:"etag_source,omitempty"`
	// ETagZ says the tag belongs to the compressed file, not the first-format one.
	ETagZ bool `json:"etag_z,omitempty"`
	// AppliedZ says the stored revision was applied from the compressed file,
	// which is never less than the first-format file of the same revision. A
	// copy applied from the first-format file (or by an older app, which does
	// not write this field) takes the compressed file of the same revision once.
	AppliedZ bool     `json:"applied_z,omitempty"`
	RouteIDs []string `json:"route_ids,omitempty"`
	// Collided holds routes of the last applied file that another owner held,
	// so they can be taken when that owner goes away.
	Collided  []links.Route `json:"collided_routes,omitempty"`
	LastOK    int64         `json:"last_ok"`
	LastTry   int64         `json:"last_try"`
	LastError string        `json:"last_error,omitempty"`
	// IssuedAt is when the publisher made the installed file (unix seconds).
	IssuedAt uint64 `json:"issued_at,omitempty"`
}

// DisplayName returns the subscription name as a single line of up to 64 characters.
func (s Subscription) DisplayName() string { return subscriptionDisplayName(s.Name) }

func subscriptionDisplayName(raw string) string {
	var name strings.Builder
	count := 0
	for _, r := range raw {
		if unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) {
			continue
		}
		name.WriteRune(r)
		count++
		if count == 64 {
			break
		}
	}
	return strings.TrimSpace(name.String())
}

type SubscriptionStatus struct {
	Sources   []SubscriptionSourceStatus `json:"sources,omitempty"`
	Closed    bool                       `json:"closed,omitempty"`
	ID        string                     `json:"id"`
	Name      string                     `json:"name"`
	Revision  uint64                     `json:"revision"`
	Routes    int                        `json:"routes"`
	Shared    int                        `json:"shared,omitempty"`
	LastOK    int64                      `json:"last_ok"`
	LastTry   int64                      `json:"last_try"`
	LastError string                     `json:"last_error,omitempty"`
	IssuedAt  uint64                     `json:"issued_at,omitempty"`
}

type SubscriptionDescription struct {
	Name    string `json:"name"`
	Sources int    `json:"sources"`
	HasSeed bool   `json:"has_seed"`
}

func authorKeys() ([]ed25519.PublicKey, error) {
	if AuthorKey == "" {
		return nil, nil
	}
	pub, err := base64.RawURLEncoding.DecodeString(AuthorKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("invalid build author key")
	}
	return []ed25519.PublicKey{pub}, nil
}

func (s Subscription) validate() error {
	switch s.LastError {
	case "", "network", "http", "size", "decrypt", "signature", "rollback", "unchanged", "required", "collision":
	default:
		return errors.New("invalid subscription error code")
	}
	id, err := hex.DecodeString(s.ID)
	if err != nil || hex.EncodeToString(id) != s.ID {
		return errors.New("invalid subscription id")
	}
	if len(s.Sources) < 1 || len(s.Sources) > 8 {
		return errors.New("invalid subscription sources")
	}
	if err := links.ValidateCanaries(s.Canaries); err != nil {
		return err
	}
	if err := links.ValidateReferences(s.References); err != nil {
		return err
	}
	if err := links.ValidateTestSources(s.TestSources); err != nil {
		return err
	}
	sourcesForValidation := func(list []string) []string {
		if !subscriptionTestHTTP {
			return list
		}
		list = slices.Clone(list)
		for j, source := range list {
			list[j] = strings.Replace(source, "http://", "https://", 1)
		}
		return list
	}
	if err := links.ValidateSources(sourcesForValidation(s.BundleSources)); err != nil {
		return err
	}
	if err := links.ValidateSources(sourcesForValidation(s.InviteSources)); err != nil {
		return err
	}
	sources := sourcesForValidation(s.Sources)
	for start := 0; start < len(sources); start += links.MaxSubSources {
		if err := links.ValidateSources(sources[start:min(start+links.MaxSubSources, len(sources))]); err != nil {
			return err
		}
	}
	return (links.Invite{V: 2, Kind: "sub", ID: id, Name: s.Name, Signer: s.Signer, Sources: sources[:min(len(sources), links.MaxSubSources)], ReadKey: s.ReadKey, Required: []string{"sub"}}).Validate()
}

// ApplySubFile applies an already opened bundle, preserving other owners and local edits.
func ApplySubFile(cfg Config, sub Subscription, bundle links.Bundle) (Config, error) {
	return ApplySubFileZ(cfg, sub, bundle, false)
}

// ApplySubFileZ is ApplySubFile for a bundle that came from the compressed
// file when z is set.
func ApplySubFileZ(cfg Config, sub Subscription, bundle links.Bundle, z bool) (Config, error) {
	id, err := hex.DecodeString(sub.ID)
	if err != nil || !bytes.Equal(bundle.Sub, id) || !bytes.Equal(bundle.Signer, sub.Signer) {
		return cfg, errors.New("signature")
	}
	if len(bundle.Required) != 0 {
		return cfg, errors.New("required: update Passage")
	}
	index := slices.IndexFunc(cfg.Subscriptions, func(s Subscription) bool { return s.ID == sub.ID })
	if index < 0 || !bytes.Equal(cfg.Subscriptions[index].Signer, sub.Signer) {
		return cfg, errors.New("signature")
	}
	if err := links.CheckRevision(cfg.Subscriptions[index].Revision, bundle.Revision); err != nil {
		// The same signed revision is applied once more after an upgrade, and
		// the compressed file of a revision once after the first-format file
		// of it (the compressed one lists everything, the first-format one may
		// be cut). Never the other way round, and never a closing file.
		stored := cfg.Subscriptions[index]
		again := !stored.current()
		if z {
			again = again || !stored.AppliedZ
		} else {
			again = again && !stored.AppliedZ
		}
		if !errors.Is(err, links.ErrNotNewer) || !again || bundle.Closed {
			return cfg, err
		}
	}
	if cfg.Subscriptions[index].Closed {
		return cfg, ErrSubscriptionClosed
	}
	if bundle.Mode != "replace" {
		return cfg, errors.New("signature")
	}
	if _, err := bundle.ValidateSubFile(); err != nil {
		return cfg, err
	}
	if bundle.Closed {
		next, err := RemoveSubscription(cfg, sub.ID)
		if err != nil {
			return cfg, err
		}
		lastTry := sub.LastTry
		sub = cfg.Subscriptions[index]
		sub.LastTry = lastTry
		sub.Closed, sub.Revision, sub.RouteIDs, sub.Collided = true, bundle.Revision, nil, nil
		// Nothing of a closed subscription stays in force, the rules included.
		sub.Sites, sub.Apps, sub.Canaries, sub.References, sub.RefsCleared = nil, nil, nil, nil, false
		sub.TestSources = nil
		sub.LastError, sub.LastOK = "", time.Now().Unix()
		next.Subscriptions = slices.Insert(next.Subscriptions, index, sub)
		return next.Normalize()
	}
	trusted, err := authorKeys()
	if err != nil {
		return cfg, err
	}
	trustedAuthor := len(trusted) > 0 && bytes.Equal(sub.Signer, trusted[0])
	current := cfg.Subscriptions[index]
	sub.Sources = slices.Clone(current.Sources)
	sub.InviteSources = slices.Clone(current.InviteSources)
	sub.BundleSources = slices.Clone(current.BundleSources)
	sub.Canaries = slices.Clone(current.Canaries)
	sub.References = slices.Clone(current.References)
	sub.RefsCleared = current.RefsCleared
	sub.Sites = slices.Clone(current.Sites)
	sub.Apps = slices.Clone(current.Apps)
	sub.TestSources = slices.Clone(current.TestSources)
	sub.RouteIDs = slices.Clone(current.RouteIDs)
	if len(cfg.Routes) == 0 && cfg.Zone != "" {
		cfg.Routes = legacyRoutes(cfg)
	}
	cfg.Zone, cfg.Key = "", ""

	// Work on copies so a failed transaction cannot change the caller's config.
	cfg.Subscriptions = slices.Clone(cfg.Subscriptions)
	owned := map[string]bool{}
	for _, rid := range sub.RouteIDs {
		owned[rid] = true
	}
	otherOwned := map[string]bool{}
	for _, other := range cfg.Subscriptions {
		if other.ID != sub.ID {
			for _, rid := range other.RouteIDs {
				otherOwned[rid] = true
				delete(owned, rid)
			}
		}
	}
	if !trustedAuthor {
		bundle.Routes = withoutScripts(bundle.Routes)
	}
	takeover := map[string]bool{}
	if trustedAuthor {
		for _, r := range bundle.Routes {
			supported, _ := links.ValidateRoute(r)
			if supported && !otherOwned[r.ID] {
				takeover[r.ID] = true
			}
		}
	}
	blocked := map[string]bool{}
	var routes []links.Route
	for _, r := range cfg.Routes {
		if !owned[r.ID] && !takeover[r.ID] {
			routes = append(routes, r)
			blocked[r.ID] = true
		}
	}
	sub.RouteIDs = nil
	sub.Collided = nil
	sub.LastError = ""
	for _, r := range bundle.Routes {
		supported, _ := links.ValidateRoute(r)
		if !supported {
			continue
		}
		if blocked[r.ID] {
			sub.LastError = "collision"
			sub.Collided = append(sub.Collided, r)
			continue
		}
		routes = append(routes, r)
		sub.RouteIDs = append(sub.RouteIDs, r.ID)
	}
	sub.Revision = bundle.Revision
	sub.Schema = subscriptionSchema
	sub.ExitFields = true
	sub.AppliedZ = z
	sub.IssuedAt = bundle.IssuedAt
	// The signed file carries the current name, so the owner can rename a
	// subscription after it was installed.
	if bundle.Name != "" && utf8.ValidString(bundle.Name) {
		sub.Name = bundle.Name
	}
	cfg.Routes = links.Sorted(routes)
	cfg.RouteEdits = MinimalEdits(cfg.Routes, cfg.RouteEdits)
	if trustedAuthor {
		if len(sub.InviteSources) == 0 {
			sub.InviteSources = slices.Clone(sub.Sources)
		}
		sub.BundleSources = slices.Clone(bundle.Sources)
		sources := mergeSubscriptionSources(sub.BundleSources, sub.InviteSources)
		if !slices.Equal(sources, sub.Sources) {
			sub.ETag, sub.ETagSource, sub.ETagZ = "", "", false
		}
		sub.Sources = sources
		sub.SourceStats = sub.retainedSourceStats()
		if len(bundle.Canaries) > 0 {
			sub.Canaries = slices.Clone(bundle.Canaries)
			cfg.Canaries = slices.Clone(bundle.Canaries)
		}
		sub.Sites = cleanSites(bundle.Sites)
		sub.Apps = cleanApps(bundle.Apps)
		sub.TestSources = slices.Clone(bundle.TestSources) // absent clears them
		if bundle.References != nil {                      // an empty list clears the stored one
			sub.References = nilIfEmpty(bundle.References)
			sub.RefsCleared = len(bundle.References) == 0
			cfg.References = nilIfEmpty(bundle.References)
			if len(bundle.References) > 0 {
				clearRefsMarkers(cfg.Subscriptions, index)
			}
		}
	}
	cfg.Subscriptions[index] = sub
	if trustedAuthor && len(bundle.Updates) > 0 {
		cfg.UpdateSources = slices.Clone(bundle.Updates)
	}
	if trustedAuthor && len(bundle.DoT) > 0 {
		cfg.DoT = slices.Clone(bundle.DoT)
	}
	if trustedAuthor && len(bundle.DoH) > 0 {
		cfg.DoH = slices.Clone(bundle.DoH)
	}
	return claimFreed(cfg).Normalize()
}

// subscriptionSchema grows when a release starts reading a new field of the
// signed file, so copies stored by older releases are applied again.
const subscriptionSchema = 9

// current reports whether the stored copy has all this release reads. An older
// release that rewrites the state keeps Schema and drops the fields it does not
// know, ExitFields among them, so both are asked, whoever read the state.
func (s Subscription) current() bool { return s.Schema >= subscriptionSchema && s.ExitFields }

// SubscribeLink is the explicit activation step after an invite preview.
func SubscribeLink(cfg Config, text string, replaceSigner bool) (ImportResult, error) {
	trusted, err := authorKeys()
	if err != nil {
		return ImportResult{}, err
	}
	decoded, err := links.DecodeInvite([]byte(text), trusted)
	if err != nil {
		return ImportResult{}, err
	}
	i := decoded.Invite
	sub := Subscription{ID: hex.EncodeToString(i.ID), Name: i.Name, Signer: slices.Clone(i.Signer), Sources: slices.Clone(i.Sources), InviteSources: slices.Clone(i.Sources), ReadKey: slices.Clone(i.ReadKey), Invite: storedInvite(text, hex.EncodeToString(i.ID), i.Signer)}
	out := ImportResult{SubscriptionID: hex.EncodeToString(i.ID), Config: cfg, Signature: decoded.Signature, Mode: "subscribe", Subscription: &SubscriptionDescription{sub.DisplayName(), len(i.Sources), i.Seed != nil}}
	at := slices.IndexFunc(cfg.Subscriptions, func(s Subscription) bool { return s.ID == sub.ID })
	cfg.Subscriptions = slices.Clone(cfg.Subscriptions)
	if at >= 0 {
		old := cfg.Subscriptions[at]
		if old.Closed {
			return out, ErrSubscriptionClosed
		}
		if !bytes.Equal(old.Signer, sub.Signer) {
			out.Collision = true
			if !replaceSigner {
				return out, nil
			}
			// A confirmed signer change retains ownership, but resets revision trust.
			sub.RouteIDs = slices.Clone(old.RouteIDs)
		} else {
			sub.Revision, sub.RouteIDs, sub.Schema, sub.AppliedZ = old.Revision, slices.Clone(old.RouteIDs), old.Schema, old.AppliedZ
			sub.ExitFields = old.ExitFields
			sub.Collided = slices.Clone(old.Collided)
			sub.IssuedAt = old.IssuedAt
			sub.LastOK, sub.LastTry, sub.LastError = old.LastOK, old.LastTry, old.LastError
			sub.SourceStats = old.SourceStats
			if sub.Invite == "" {
				sub.Invite = old.Invite
			}
			if decoded.Signature == "trusted_author" {
				sub.BundleSources = slices.Clone(old.BundleSources)
				sub.Canaries = slices.Clone(old.Canaries)
				sub.References = slices.Clone(old.References)
				sub.RefsCleared = old.RefsCleared
				sub.Sites = slices.Clone(old.Sites)
				sub.Apps = slices.Clone(old.Apps)
				sub.TestSources = slices.Clone(old.TestSources)
				sub.Sources = mergeSubscriptionSources(sub.BundleSources, sub.InviteSources)
			}
			if slices.Equal(sub.Sources, old.Sources) && bytes.Equal(sub.ReadKey, old.ReadKey) {
				sub.ETag, sub.ETagSource, sub.ETagZ = old.ETag, old.ETagSource, old.ETagZ
			}
		}
		sub.SourceStats = sub.retainedSourceStats()
		cfg.Subscriptions[at] = sub
	} else {
		cfg.Subscriptions = append(cfg.Subscriptions, sub)
	}
	if i.Seed != nil {
		opened, e := links.OpenSubFile(i.Seed, i.ID, i.ReadKey, ed25519.PublicKey(i.Signer))
		if e != nil {
			return out, e
		}
		before := sub.Revision
		cfg, err = ApplySubFile(cfg, sub, opened.Bundle)
		// An equal seed changes nothing, and an older one (a boot invite opened
		// after the full file was fetched) keeps the newer routes.
		if errors.Is(err, links.ErrNotNewer) || errors.Is(err, links.ErrRollback) {
			err = nil
		}
		if err != nil {
			return out, err
		}
		// A seed that moved the revision makes the saved tag describe an older file.
		if j := slices.IndexFunc(cfg.Subscriptions, func(s Subscription) bool { return s.ID == sub.ID }); j >= 0 && cfg.Subscriptions[j].Revision != before {
			cfg.Subscriptions[j].ETag, cfg.Subscriptions[j].ETagSource, cfg.Subscriptions[j].ETagZ = "", "", false
		}
	}
	out.Config, err = cfg.Normalize()
	if err == nil {
		for _, s := range out.Config.Subscriptions {
			if s.ID == sub.ID {
				out.IDs = slices.Clone(s.RouteIDs)
				out.Count = len(s.RouteIDs)
			}
		}
	}
	return out, err
}

func subscriptionStatuses(cfg Config) []SubscriptionStatus {
	out := make([]SubscriptionStatus, 0, len(cfg.Subscriptions))
	for _, s := range cfg.Subscriptions {
		out = append(out, SubscriptionStatus{Closed: s.Closed, ID: s.ID[:min(8, len(s.ID))], Name: s.DisplayName(), Revision: s.Revision, Routes: len(s.RouteIDs), Shared: sharedRoutes(cfg, s), LastOK: s.LastOK, LastTry: s.LastTry, LastError: s.LastError, IssuedAt: s.IssuedAt, Sources: s.sourceStatuses()})
	}
	return out
}

func subscriptionError(err error) string {
	switch {
	case errors.Is(err, links.ErrRollback):
		return "rollback"
	case errors.Is(err, links.ErrNotNewer):
		return "unchanged"
	case strings.Contains(err.Error(), "required"), strings.Contains(err.Error(), "update Passage"):
		return "required"
	case strings.Contains(err.Error(), "signature"):
		return "signature"
	default:
		return "decrypt"
	}
}

// minSubscriptionPrefix is the shortest id prefix RemoveSubscription accepts.
const minSubscriptionPrefix = 4

// RemoveSubscription removes the subscription and its remaining owned routes.
func RemoveSubscription(cfg Config, id string) (Config, error) {
	at := slices.IndexFunc(cfg.Subscriptions, func(s Subscription) bool { return s.ID == id })
	if at < 0 {
		// Status shows only the first 8 characters; a unique prefix names one.
		prefix := strings.ToLower(id)
		if len(prefix) >= minSubscriptionPrefix {
			for i, s := range cfg.Subscriptions {
				if strings.HasPrefix(s.ID, prefix) {
					if at >= 0 {
						return cfg, errors.New("ambiguous subscription id")
					}
					at = i
				}
			}
		}
	}
	if at < 0 {
		return cfg, errors.New("unknown subscription")
	}
	id = cfg.Subscriptions[at].ID
	owned := map[string]bool{}
	for _, rid := range cfg.Subscriptions[at].RouteIDs {
		owned[rid] = true
	}
	for _, sub := range cfg.Subscriptions {
		if sub.ID != id {
			for _, rid := range sub.RouteIDs {
				delete(owned, rid)
			}
		}
	}
	cfg.Subscriptions = slices.Delete(slices.Clone(cfg.Subscriptions), at, at+1)
	cfg.Routes = slices.DeleteFunc(slices.Clone(cfg.Routes), func(r links.Route) bool { return owned[r.ID] })
	cfg.RouteEdits = maps.Clone(cfg.RouteEdits)
	for rid := range owned {
		delete(cfg.RouteEdits, rid)
	}
	return claimFreed(cfg), nil
}

// claimFreed gives each subscription the routes of its stored file that no
// one holds any more, in subscription order.
func claimFreed(cfg Config) Config {
	subs := slices.Clone(cfg.Subscriptions)
	routes := slices.Clone(cfg.Routes)
	changed := false
	for i, sub := range subs {
		if sub.Closed || len(sub.Collided) == 0 {
			continue
		}
		var keep []links.Route
		ids := slices.Clone(sub.RouteIDs)
		for _, r := range sub.Collided {
			if slices.ContainsFunc(routes, func(x links.Route) bool { return x.ID == r.ID }) {
				keep = append(keep, r)
				continue
			}
			routes = append(routes, r)
			ids = append(ids, r.ID)
			changed = true
		}
		if len(keep) == len(sub.Collided) {
			continue
		}
		sub.Collided, sub.RouteIDs = keep, ids
		if len(keep) == 0 && sub.LastError == "collision" {
			sub.LastError = ""
		}
		subs[i] = sub
	}
	if changed {
		cfg.Subscriptions, cfg.Routes = subs, links.Sorted(routes)
	}
	return cfg
}

// sharedRoutes counts routes of the subscription's file that another
// subscription provides.
func sharedRoutes(cfg Config, s Subscription) int {
	n := 0
	for _, r := range s.Collided {
		if slices.ContainsFunc(cfg.Subscriptions, func(o Subscription) bool { return o.ID != s.ID && slices.Contains(o.RouteIDs, r.ID) }) {
			n++
		}
	}
	return n
}

// SharedRoutes is the number of routes of the subscription that another
// subscription provides.
func SharedRoutes(cfg Config, id string) int {
	for _, s := range cfg.Subscriptions {
		if s.ID == id {
			return sharedRoutes(cfg, s)
		}
	}
	return 0
}

func mergeSubscriptionSources(bundle, invite []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, list := range [][]string{bundle, invite} {
		for _, source := range list {
			key := strings.TrimRight(source, "/")
			if parts := strings.SplitN(key, "/", 4); len(parts) >= 3 {
				parts[0], parts[2] = strings.ToLower(parts[0]), strings.ToLower(parts[2])
				key = strings.Join(parts, "/")
			}
			if len(out) < 8 && !seen[key] {
				seen[key] = true
				out = append(out, source)
			}
		}
	}
	return out
}

func (s Subscription) originalSources() []string {
	if len(s.InviteSources) > 0 {
		return s.InviteSources
	}
	return s.Sources
}

// nilIfEmpty copies a list; an empty one becomes nil.
func nilIfEmpty(list []string) []string {
	if len(list) == 0 {
		return nil
	}
	return slices.Clone(list)
}

// clearRefsMarkers drops every clear marker except the one at keep: a clear
// matters only until a trusted source supplies a non-empty list.
func clearRefsMarkers(subs []Subscription, keep int) {
	for i := range subs {
		if i != keep {
			subs[i].RefsCleared = false
		}
	}
}

// sameApplied reports whether applying the same revision again changed
// anything the router or the window can see.
func sameApplied(a, b Config, index int) bool {
	if index < 0 || index >= len(a.Subscriptions) || index >= len(b.Subscriptions) {
		return false
	}
	x, y := a.Subscriptions[index], b.Subscriptions[index]
	return slices.Equal(x.Sources, y.Sources) && slices.Equal(x.RouteIDs, y.RouteIDs) &&
		slices.Equal(x.Canaries, y.Canaries) && slices.Equal(x.References, y.References) &&
		x.RefsCleared == y.RefsCleared && slices.Equal(x.TestSources, y.TestSources) && x.Name == y.Name && sameSites(x.Sites, y.Sites) && sameApps(x.Apps, y.Apps) &&
		slices.Equal(a.Canaries, b.Canaries) && slices.Equal(a.References, b.References) &&
		slices.Equal(a.UpdateSources, b.UpdateSources) &&
		slices.Equal(a.DoT, b.DoT) && sameJSON(a.DoH, b.DoH) &&
		(len(a.Routes) == 0 && len(b.Routes) == 0 || sameJSON(a.Routes, b.Routes)) &&
		(len(a.RouteEdits) == 0 && len(b.RouteEdits) == 0 || sameJSON(a.RouteEdits, b.RouteEdits))
}

// sameJSON compares values as they are saved: a []byte key from a signed
// file and the base64 string read back from saved state are the same.
func sameJSON(a, b any) bool {
	x, err := json.Marshal(a)
	if err != nil {
		return false
	}
	y, err := json.Marshal(b)
	return err == nil && bytes.Equal(x, y)
}
