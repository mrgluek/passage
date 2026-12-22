package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mrgluek/passage/core/internal/vault"
	"github.com/mrgluek/passage/core/tunnel"
)

// The private sidecar is authoritative once it exists, including an empty list.
func (a *App) restoreSubscriptions() error {
	if a.vault == nil {
		return nil
	}
	raw, err := a.stateFile().Read()
	if os.IsNotExist(err) {
		return nil
	}
	if errors.Is(err, vault.ErrKeyLost) || errors.Is(err, vault.ErrKeyUnavailable) {
		a.storeFailed(err)
	}
	if err != nil {
		return err
	}
	var state tunnel.Config
	if err = json.Unmarshal(raw, &state); err != nil {
		return err
	}
	if _, err = state.Normalize(); err != nil {
		return err
	}
	cfg := a.linkCfg
	for _, sub := range cfg.Subscriptions {
		cfg, _ = tunnel.RemoveSubscription(cfg, sub.ID)
	}
	cfg.Subscriptions = slices.Clone(state.Subscriptions)
	for i := range cfg.Subscriptions {
		cfg.Subscriptions[i].RouteIDs = nil
	}
	cfg, err = tunnel.RestoreSubscriptionStateFrom(cfg, memState(raw))
	if err == nil {
		a.linkCfg = cfg
	}
	return err
}

type invitePreview struct {
	Mode      string `json:"mode"`
	Text      string `json:"text"`
	Collision bool   `json:"collision"`
}

func (a *App) previewImport(text string) (invitePreview, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	r, err := tunnel.ImportLink(a.linkCfg, strings.TrimSpace(text), false)
	if err == nil && r.Mode == "subscribe" {
		d := r.Subscription
		signer := a.t.F("sub_unknown")
		if r.Signature == "trusted_author" {
			signer = a.t.F("sub_trusted") + "\n" + a.t.F("sub_takeover")
		}
		seed := a.t.F("sub_no_seed")
		if d.HasSeed {
			seed = a.t.F("sub_seed")
		}
		body := signer + "\n\n" + d.Name + "\n" + a.t.Quantity("sub_addresses", int64(d.Sources), d.Sources) + "\n" + seed
		if r.Collision {
			body += "\n\n" + a.t.F("sub_collision")
		}
		return invitePreview{"subscribe", body, r.Collision}, nil
	}
	if err := a.checkRouteLinks(text); err != nil {
		return invitePreview{}, err
	}
	body, err := a.importPreview(text)
	return invitePreview{Mode: "routes", Text: body}, err
}

func (a *App) subscribe(text string, replace bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	defer a.changedAfter()
	r, err := tunnel.SubscribeLink(a.linkCfg, strings.TrimSpace(text), replace)
	if err != nil {
		return err
	}
	if r.Collision && !replace {
		return errors.New(a.t.F("sub_collision"))
	}
	if err := a.applySubscriptionsLocked(r.Config, true); err != nil {
		return err
	}
	a.clearStoreLost()
	return a.refreshSubscriptionsLocked(r.SubscriptionID, true)
}

func (a *App) applySubscriptionsLocked(cfg tunnel.Config, restart bool) error {
	if err := tunnel.SaveSubscriptionStateTo(a.stateFile(), cfg); err != nil {
		return errors.New(a.t.F("sub_save_failed"))
	}
	a.linkCfg = cfg
	a.subscriptionEpoch++
	a.settings.Edits = tunnel.MinimalEdits(cfg.Routes, cfg.RouteEdits)
	if !a.available(a.settings.Mode) {
		a.settings.Mode = tunnel.ModeAuto
	}
	a.saveSettings()
	if restart {
		a.restartIfRunningLocked("subscription changed")
	}
	return nil
}

// shareSubscription returns the kept invite and its QR rows. Neither is
// logged: the invite is a credential.
func (a *App) shareSubscription(id string) (tunnel.Share, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	share, err := tunnel.ShareSubscription(a.linkCfg, id)
	if errors.Is(err, tunnel.ErrNoInvite) {
		return tunnel.Share{}, errors.New(a.t.F("sub_share_relink"))
	}
	return share, err
}

func (a *App) removeSubscription(id string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	defer a.changedAfter()
	cfg, err := tunnel.RemoveSubscription(a.linkCfg, id)
	if err != nil {
		return err
	}
	if err := a.applySubscriptionsLocked(cfg, true); err != nil {
		return err
	}
	a.settings.RoutesNotice = ""
	a.subscriptionNotice = ""
	a.saveSettings()
	return nil
}

func subscriptionFailure(t tr, code string) string {
	switch code {
	case "", "unchanged":
		return ""
	case "network", "http", "size", "decrypt", "signature", "rollback", "collision", "required":
		return t.F("sub_error_" + code)
	default:
		return t.F("sub_error_network")
	}
}

// networkFailure reports a failed attempt that says nothing about the file itself.
func networkFailure(code string) bool {
	switch code {
	case "", "unchanged", "http", "size", "decrypt", "signature", "rollback", "collision", "required":
		return false
	}
	return true
}

// freshNetworkFailure: the list was updated within a day, so a failed
// attempt to reach the sources is not shown as a problem.
func freshNetworkFailure(code string, lastOK, now int64) bool {
	return lastOK > 0 && networkFailure(code) && now-lastOK < 24*3600
}

// sharedText says how many routes another subscription provides instead.
func (a *App) sharedText(n int) string { return a.t.Quantity("sub_shared", int64(n), n) }

func refreshResult(t tr, before, after tunnel.Subscription) string {
	if msg := subscriptionFailure(t, after.LastError); msg != "" {
		return t.F("sub_failed", msg)
	}
	if after.Revision > before.Revision {
		return t.F("sub_updated")
	}
	return t.F("sub_current")
}

type subscriptionRow struct {
	Closed bool   `json:"closed"`
	ID     string `json:"id"`
	Name   string `json:"name"`
	Detail string `json:"detail"`
	Result string `json:"result"`
	Busy   bool   `json:"busy"`
	// CanShare is true when the original invite was kept. The invite itself
	// is sent only by shareSubscription.
	CanShare bool `json:"can_share"`
}

func (a *App) subscriptionRowsLocked() []subscriptionRow {
	rows := []subscriptionRow{}
	for _, sub := range a.linkCfg.Subscriptions {
		detail := a.t.Quantity("sub_detail", int64(len(sub.RouteIDs)), sub.Revision, len(sub.RouteIDs))
		status := subscriptionFailure(a.t, sub.LastError)
		if n := tunnel.SharedRoutes(a.linkCfg, sub.ID); n > 0 {
			status = a.sharedText(n)
		}
		age := a.t.F("sub_never")
		if sub.LastOK > 0 {
			mins := max(int64(0), (time.Now().Unix()-sub.LastOK)/60)
			switch {
			case mins < 1:
				age = a.t.F("sub_just_now")
			case mins < 60:
				age = a.t.F("sub_minutes", mins)
			case mins < 1440:
				age = a.t.F("sub_hours", mins/60)
			default:
				age = a.t.Quantity("sub_days", mins/1440, mins/1440)
			}
		}
		// The last successful check and the installed file's date always show.
		if freshNetworkFailure(sub.LastError, sub.LastOK, time.Now().Unix()) {
			status, age = "", age+", "+a.t.F("sub_check_failed")
		}
		if status != "" {
			detail += " · " + status
		}
		detail += "\n" + age
		if sub.IssuedAt > 0 {
			detail += "\n" + a.t.F("sub_issued", time.Unix(int64(sub.IssuedAt), 0).Format(a.t.F("date_layout")))
		}
		result, busy := a.subscriptionResults[sub.ID], a.subscriptionRefreshing
		if sub.Closed {
			detail, result, busy = a.t.F("sub_closed"), "", false
		}
		rows = append(rows, subscriptionRow{sub.Closed, sub.ID, sub.DisplayName(), detail, result, busy, sub.CanShare()})
	}
	return rows
}

func routeChanges(before, after tunnel.Config) (added, removed int) {
	old, next := map[string]bool{}, map[string]bool{}
	for _, r := range before.Routes {
		old[r.ID] = true
	}
	for _, r := range after.Routes {
		next[r.ID] = true
	}
	for id := range next {
		if !old[id] {
			added++
		}
	}
	for id := range old {
		if !next[id] {
			removed++
		}
	}
	return
}

type subscriptionFetcher interface {
	Refresh(context.Context, tunnel.Config, []tunnel.SubscriptionDial) tunnel.SubscriptionRefreshResult
}

func (a *App) refreshSubscriptions(id string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.refreshSubscriptionsLocked(id, false)
}

func (a *App) refreshSubscriptionsLocked(id string, initial bool) error {
	if a.subscriptionRefreshing {
		return nil
	}
	if !slices.ContainsFunc(a.linkCfg.Subscriptions, func(s tunnel.Subscription) bool { return s.ID == id }) {
		return errors.New("unknown subscription")
	}
	a.subscriptionRefreshing = true
	a.subscriptionResults = map[string]string{}
	if a.subscriptionFetcher == nil {
		a.subscriptionFetcher = &tunnel.SubscriptionRefresher{}
	}
	cfg, tun, epoch, fetcher := a.linkCfg, a.tun, a.subscriptionEpoch, a.subscriptionFetcher
	go func() {
		var out tunnel.SubscriptionRefreshResult
		if tun != nil {
			if initial {
				out = tun.RefreshInitialSubscriptions(context.Background())
			} else {
				out = tun.RefreshSubscriptions(context.Background())
			}
		} else {
			out = fetcher.Refresh(context.Background(), cfg, nil)
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		defer a.changedAfter()
		a.subscriptionRefreshing = false
		if a.subscriptionEpoch != epoch || a.tun != tun {
			return
		}
		if tun != nil {
			select {
			case <-tun.SubscriptionUpdates():
			default:
			}
		}
		if err := a.applySubscriptionRefreshLocked(out.Config, out.Changed); err != nil {
			a.subscriptionResults[id] = err.Error()
			return
		}
		for _, after := range out.Config.Subscriptions {
			for _, before := range cfg.Subscriptions {
				if before.ID == after.ID {
					a.subscriptionResults[after.ID] = refreshResult(a.t, before, after)
					if n := tunnel.SharedRoutes(out.Config, after.ID); n > 0 {
						a.subscriptionResults[after.ID] = a.sharedText(n)
					}
				}
			}
		}
	}()
	return nil
}

func (a *App) checkRouteLinks(text string) error {
	for _, line := range strings.Split(text, "\n") {
		r, err := tunnel.ImportLink(a.linkCfg, strings.TrimSpace(line), false)
		if err == nil && r.Mode == "subscribe" {
			return errors.New(a.t.F("sub_one"))
		}
	}
	return nil
}

// refreshNotice leaves an earlier notice intact for metadata-only refreshes.
func refreshNotice(before, after tunnel.Config, now time.Time) string {
	added, removed := routeChanges(before, after)
	if added == 0 && removed == 0 {
		return ""
	}
	return fmt.Sprintf("%d,%d,%d", added, removed, now.UnixMilli())
}

// noticeLife is how long a routes notice stays on screen.
const noticeLife = 24 * time.Hour

func noticeText(t tr, value string, now time.Time) string {
	parts := strings.Split(value, ",")
	if len(parts) != 2 && len(parts) != 3 {
		return ""
	}
	added, err := strconv.Atoi(parts[0])
	if err != nil || added < 0 {
		return ""
	}
	removed, err := strconv.Atoi(parts[1])
	if err != nil || removed < 0 {
		return ""
	}
	if len(parts) == 2 {
		return t.F("sub_routes_updated", added, removed)
	}
	millis, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil || millis <= 0 {
		return ""
	}
	at := time.UnixMilli(millis)
	if now.Sub(at) > noticeLife {
		return ""
	}
	return t.F("sub_routes_timed", added, removed, at.Local().Format("15:04"))
}

func (a *App) applySubscriptionRefreshLocked(cfg tunnel.Config, restart bool) error {
	notice := refreshNotice(a.linkCfg, cfg, time.Now())
	if err := a.applySubscriptionsLocked(cfg, restart); err != nil {
		return err
	}
	if notice != "" {
		a.settings.RoutesNotice = notice
		a.subscriptionNotice = ""
		a.saveSettings()
		counts := strings.Split(notice, ",")
		a.event("routes updated: +%s, -%s", counts[0], counts[1])
	}
	return nil
}
