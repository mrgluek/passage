package tunnel

import (
	"bytes"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"

	links "github.com/mrgluek/passage-link/link"
)

// StateFile is where the subscription state is kept. Read returns
// os.ErrNotExist when there is no state yet.
type StateFile interface {
	Read() ([]byte, error)
	Write([]byte) error
}

// PlainState is a state kept as plain JSON in a file (tests and old code).
type PlainState string

func (p PlainState) Read() ([]byte, error) { return os.ReadFile(string(p)) }

func (p PlainState) Write(raw []byte) error {
	path := string(p)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".subscriptions-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(raw); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// SaveSubscriptionState writes private subscription routes and metadata atomically.
func SaveSubscriptionState(path string, cfg Config) error {
	return SaveSubscriptionStateTo(PlainState(path), cfg)
}

// SaveSubscriptionStateTo writes the state to file.
func SaveSubscriptionStateTo(file StateFile, cfg Config) error {
	state := Config{Subscriptions: slices.Clone(cfg.Subscriptions)}
	// Only what a trusted subscription supplied is kept. A list from -canaries,
	// -references or a static link is for this run.
	keys, _ := authorKeys()
	for _, sub := range cfg.Subscriptions {
		if len(keys) > 0 && bytes.Equal(sub.Signer, keys[0]) {
			state.UpdateSources, state.DoT, state.DoH = cfg.UpdateSources, cfg.DoT, cfg.DoH
			break
		}
	}
	for i := range state.Subscriptions {
		state.Subscriptions[i].SourceStats = state.Subscriptions[i].retainedSourceStats()
	}
	for _, sub := range cfg.Subscriptions {
		if len(sub.Canaries) > 0 {
			state.Canaries = slices.Clone(sub.Canaries)
			break
		}
	}
	for _, sub := range cfg.Subscriptions {
		if len(sub.References) > 0 {
			state.References = slices.Clone(sub.References)
			break
		}
	}
	owned := map[string]bool{}
	for _, sub := range cfg.Subscriptions {
		for _, id := range sub.RouteIDs {
			owned[id] = true
		}
	}
	for _, route := range cfg.Routes {
		if owned[route.ID] {
			state.Routes = append(state.Routes, route)
		}
	}
	state.RouteEdits = MinimalEdits(state.Routes, cfg.RouteEdits)
	raw, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return file.Write(raw)
}

// RestoreSubscriptionState restores only subscriptions still authorized by an invite.
func RestoreSubscriptionState(cfg Config, path string) (Config, error) {
	return RestoreSubscriptionStateFrom(cfg, PlainState(path))
}

// RestoreSubscriptionStateFrom restores from file; a missing file changes nothing.
func RestoreSubscriptionStateFrom(cfg Config, file StateFile) (Config, error) {
	raw, err := file.Read()
	if os.IsNotExist(err) {
		return cfg, nil
	}
	if err != nil {
		return cfg, err
	}
	var stored Config
	if err = json.Unmarshal(raw, &stored); err != nil {
		return cfg, err
	}
	usable, err := stored.Normalize()
	if err != nil {
		return cfg, err
	}
	// Without what this version cannot run, before it could take the place of
	// an installed route.
	stored.Routes, stored.Subscriptions = usable.Routes, usable.Subscriptions
	cfg.Unsupported = append(slices.Clip(cfg.Unsupported), usable.Unsupported...)
	cfg.Subscriptions = slices.Clone(cfg.Subscriptions)
	cfg.RouteEdits = maps.Clone(cfg.RouteEdits)
	cfg.Routes = slices.Clone(cfg.Routes)
	cleared, held := false, false
	for j, sub := range cfg.Subscriptions {
		for _, saved := range stored.Subscriptions {
			if saved.ID != sub.ID || !bytes.Equal(saved.Signer, sub.Signer) || saved.Revision < sub.Revision {
				continue
			}
			if len(cfg.Routes) == 0 && cfg.Zone != "" {
				cfg.Routes = legacyRoutes(cfg)
				cfg.Zone, cfg.Key = "", ""
			}
			own := map[string]bool{}
			for _, id := range sub.RouteIDs {
				own[id] = true
			}
			// A subscription signed by the trusted author takes over manual routes of
			// the same id, as a refresh does. A route owned by another subscription
			// is never taken over.
			keys, _ := authorKeys()
			trusted := len(keys) > 0 && bytes.Equal(saved.Signer, keys[0])
			otherOwned := map[string]bool{}
			for k, other := range cfg.Subscriptions {
				if k != j {
					for _, id := range other.RouteIDs {
						otherOwned[id] = true
					}
				}
			}
			if saved.LastError == "collision" {
				saved.LastError = ""
			}
			routes := make([]links.Route, 0, len(cfg.Routes))
			blocked := map[string]bool{}
			for _, r := range cfg.Routes {
				if !own[r.ID] {
					routes = append(routes, r)
					blocked[r.ID] = true
				}
			}
			savedIDs := slices.Clone(saved.RouteIDs)
			saved.RouteIDs = nil
			for _, r := range stored.Routes {
				if !slices.Contains(savedIDs, r.ID) {
					continue
				}
				if blocked[r.ID] {
					if !trusted || otherOwned[r.ID] {
						saved.LastError = "collision"
						if !slices.ContainsFunc(saved.Collided, func(x links.Route) bool { return x.ID == r.ID }) {
							saved.Collided = append(saved.Collided, r)
						}
						continue
					}
					routes = slices.DeleteFunc(routes, func(x links.Route) bool { return x.ID == r.ID })
				}
				routes = append(routes, r)
				saved.RouteIDs = append(saved.RouteIDs, r.ID)
			}
			sources := slices.Clone(sub.Sources)
			if trusted {
				sources = mergeSubscriptionSources(saved.BundleSources, sub.originalSources())
			}
			if !slices.Equal(saved.Sources, sources) || !bytes.Equal(saved.ReadKey, sub.ReadKey) {
				saved.ETag, saved.ETagSource, saved.ETagZ = "", "", false
			}
			saved.Name, saved.Sources, saved.ReadKey = sub.Name, sources, slices.Clone(sub.ReadKey)
			saved.InviteSources = slices.Clone(sub.originalSources())
			if sub.Invite != "" {
				saved.Invite = sub.Invite
			}
			if !trusted {
				saved.BundleSources, saved.Canaries, saved.References, saved.RefsCleared, saved.Sites, saved.Apps = nil, nil, nil, false, nil, nil
				saved.TestSources = nil
			}
			saved.SourceStats = saved.retainedSourceStats()
			cfg.Subscriptions[j] = saved
			cfg.Routes = links.Sorted(routes)
			if cfg.RouteEdits == nil {
				cfg.RouteEdits = map[string]RouteEdit{}
			}
			for _, id := range saved.RouteIDs {
				if edit, ok := stored.RouteEdits[id]; ok {
					cfg.RouteEdits[id] = edit
				}
			}
			if trusted && len(saved.Canaries) > 0 && len(stored.Canaries) > 0 {
				cfg.Canaries = slices.Clone(stored.Canaries)
			}
			if trusted && len(saved.References) > 0 && len(stored.References) > 0 {
				cfg.References = slices.Clone(stored.References)
			}
			if trusted && saved.RefsCleared && len(saved.References) == 0 {
				cleared = true
			}
			if len(saved.References) > 0 {
				held = true
			}
			if keys, e := authorKeys(); e == nil && len(keys) > 0 && bytes.Equal(saved.Signer, keys[0]) && len(stored.UpdateSources) > 0 {
				cfg.UpdateSources = slices.Clone(stored.UpdateSources)
			}
			if keys, e := authorKeys(); e == nil && len(keys) > 0 && bytes.Equal(saved.Signer, keys[0]) {
				if len(stored.DoT) > 0 {
					cfg.DoT = slices.Clone(stored.DoT)
				}
				if len(stored.DoH) > 0 {
					cfg.DoH = slices.Clone(stored.DoH)
				}
			}
			break
		}
	}
	if cleared && !held {
		cfg.References = nil // a clear outlives the link's own list
	}
	cfg.RouteEdits = MinimalEdits(cfg.Routes, cfg.RouteEdits)
	return cfg.Normalize()
}
