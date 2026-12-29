package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mrgluek/passage/core/tunnel"
	"github.com/mrgluek/passage/core/update"
)

type updateTransport interface {
	Check(context.Context, string, string) (*update.Offer, error)
	DownloadFresh(context.Context, *update.Offer, string, string, func(update.File) string, func(int64, int64)) (*update.Offer, error)
}

// manualInstall is an update the program cannot install itself: its text says
// what to do, and trying again would not help.
type manualInstall struct{ text string }

func (m manualInstall) Error() string { return m.text }

type desktopUpdate struct {
	state       string
	manual      string // what to do by hand, for the offer it was said of
	err, detail string
	checkFailed bool
	offer       *update.Offer
	done, total int64
	archive     string
	cancel      context.CancelFunc
}

type updateView struct {
	Ready       bool   `json:"ready"`
	Enabled     bool   `json:"enabled"`
	State       string `json:"state"`
	Version     string `json:"version"`
	Error       string `json:"error"`
	Detail      string `json:"detail"`
	Done        int64  `json:"done"`
	Total       int64  `json:"total"`
	Managed     string `json:"managed"`
	Size        int64  `json:"size"`
	HomeVisible bool   `json:"home_visible"`
	CanDismiss  bool   `json:"can_dismiss"`
	HomeAction  string `json:"home_action"`
}

// managedBy is a variable so tests can change it.
var managedBy = detectManaged

func (a *App) updatesEnabled() bool {
	_, err := update.TrustedKeys()
	return err == nil && a.os.updateTarget() != ""
}

func (a *App) updateViewLocked() updateView {
	u := a.updater
	v := updateView{Ready: u.archive != "" && u.cancel == nil && u.state != "installing" && u.state != "manual", Enabled: a.updatesEnabled(), State: u.state, Error: u.err, Detail: u.detail, Done: u.done, Total: u.total, Managed: managedBy()}
	if v.State == "" {
		v.State = "idle"
	}
	if u.offer != nil {
		v.Version = u.offer.Version
		v.Size = u.offer.File.Size
	}
	v.HomeVisible = v.Enabled && v.Version != "" && (v.State == "downloading" || v.Version != a.settings.DismissedUpdate)
	v.CanDismiss = v.Version != "" && canDismissUpdate(v.State)
	if v.HomeVisible && v.CanDismiss && v.Managed == "" && v.State != "manual" {
		v.HomeAction = "updateDownload"
		switch {
		case u.checkFailed:
			v.HomeAction = "updateCheck"
		case v.Ready:
			v.HomeAction = "updateInstall"
		}
	}
	return v
}

func canDismissUpdate(state string) bool {
	return state != "checking" && state != "downloading" && state != "installing"
}

func (a *App) dismissUpdate(version string) error {
	a.mu.Lock()
	if a.updater.offer == nil || a.updater.offer.Version != version || !canDismissUpdate(a.updater.state) {
		a.mu.Unlock()
		return nil
	}
	settings := a.settings
	settings.DismissedUpdate = version
	if err := settings.save(a.path(iniName)); err != nil {
		a.mu.Unlock()
		return err
	}
	a.settings = settings
	a.mu.Unlock()
	a.changed()
	return nil
}

func updateDue(now, runningSince, next time.Time, enabled, running bool) bool {
	return enabled && running && !runningSince.IsZero() && now.Sub(runningSince) >= 5*time.Minute && !now.Before(next)
}

func nextUpdate(now time.Time) time.Time {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(8*time.Hour)))
	if err != nil {
		return now.Add(24 * time.Hour)
	}
	return now.Add(20*time.Hour + time.Duration(n.Int64()))
}

func (a *App) updateTick(now time.Time) {
	a.mu.Lock()
	next := a.settings.NextUpdate
	if _, ok := a.silent(); ok && a.autoCheckLocked() {
		next = time.Time{}
	}
	due := updateDue(now, a.runningSince, next, a.settings.AutoUpdate && a.updatesEnabled(), a.settings.Running && a.tun != nil)
	if due && a.updater.cancel == nil && a.updater.state != "installing" {
		a.autoChecked = true
		a.beginCheckLocked(now)
	}
	a.mu.Unlock()
	a.autoTick()
}

func (a *App) updateClientLocked() updateTransport {
	if a.updateTransport != nil {
		return a.updateTransport
	}
	keys, _ := update.TrustedKeys()
	return &update.Client{Keys: keys, Sources: update.Sources(a.linkCfg.UpdateSources), Dials: func() []update.Dial {
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.tun != nil {
			return a.tun.AppDials()
		}
		return nil
	}}
}

// updateDetail is the error text shown in Settings; the log keeps the raw one.
func (a *App) updateDetail(err error) string {
	if errors.Is(err, tunnel.ErrDestinationRefused) && !update.IsManifestError(err) {
		switch a.settings.Mode { // callers hold a.mu
		case "", tunnel.ModeAuto, tunnel.ModeAlways, tunnel.ModeOff:
			return a.t.F("update_refused_routes")
		}
		return a.t.F("update_refused")
	}
	return err.Error()
}

func (a *App) checkUpdate() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.updatesEnabled() {
		return errors.New("updates unavailable")
	}
	if a.updater.cancel != nil || a.updater.state == "installing" {
		return errors.New("update already in progress")
	}
	a.beginCheckLocked(time.Now())
	return nil
}

func (a *App) beginCheckLocked(now time.Time) {
	a.settings.NextUpdate = nextUpdate(now)
	a.saveSettings()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	a.updater.state, a.updater.err, a.updater.detail, a.updater.cancel, a.updater.checkFailed = "checking", "", "", cancel, false
	client, target := a.updateClientLocked(), a.os.updateTarget()
	go func() {
		offer, err := client.Check(ctx, a.version, target)
		cancel()
		a.mu.Lock()
		a.updater.cancel = nil
		download := a.downloadAfterCheck && err == nil && offer != nil && managedBy() == ""
		a.downloadAfterCheck = false
		if !errors.Is(err, context.Canceled) {
			a.checkedLocked(offer, err)
		}
		switch {
		case errors.Is(err, context.Canceled):
			a.updater.state = "cancelled"
		case err != nil:
			a.event("update check failed: %v", err)
			a.updater.state, a.updater.err, a.updater.detail, a.updater.checkFailed = "error", a.t.F("update_check_failed"), a.updateDetail(err), true
		default:
			keep := offer != nil && a.updater.offer != nil && offer.Version == a.updater.offer.Version && offer.File == a.updater.offer.File
			a.updater.offer = offer
			if !keep {
				a.updater.manual = ""
				a.updater.archive = ""
				a.updater.done, a.updater.total = 0, 0
			}
			a.updater.state = "current"
			if offer != nil {
				a.updater.state = "available"
			}
			if a.updater.archive != "" {
				a.updater.state = "ready"
			}
			if a.updater.manual != "" {
				a.updater.state, a.updater.err = "manual", a.updater.manual
				download = false
			}
		}
		a.mu.Unlock()
		if download {
			if err := a.downloadUpdate(); err != nil {
				a.event("update download not started: %v", err)
			}
		}
		a.changed()
	}()
	a.changedAfter()
}

func (a *App) downloadUpdate() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.updatesEnabled() || a.updater.offer == nil {
		return errors.New("no update available")
	}
	if managedBy() != "" {
		return errors.New("update with the package manager")
	}
	if a.updater.cancel != nil || a.updater.state == "installing" {
		return errors.New("update already in progress")
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		return err
	}
	configID := sha256.Sum256([]byte(a.dir))
	cache = filepath.Join(cache, "Passage", "updates", hex.EncodeToString(configID[:8]))
	if err = os.MkdirAll(cache, 0700); err != nil {
		return err
	}
	offer, client, target := a.updater.offer, a.updateClientLocked(), a.os.updateTarget()
	dest := func(f update.File) string {
		ext := ".zip"
		if strings.HasSuffix(f.Name, ".tar.gz") {
			ext = ".tar.gz"
		}
		return filepath.Join(cache, f.SHA256+ext)
	}
	ctx, cancel := context.WithCancel(context.Background())
	a.updater.state, a.updater.err, a.updater.detail, a.updater.cancel, a.updater.checkFailed = "downloading", "", "", cancel, false
	a.updater.done, a.updater.total = 0, offer.File.Size
	go func() {
		got, err := client.DownloadFresh(ctx, offer, a.version, target, dest, func(done, total int64) {
			a.mu.Lock()
			a.updater.done, a.updater.total = done, total
			a.mu.Unlock()
		})
		cancel()
		a.mu.Lock()
		a.updater.cancel = nil
		if got != nil && (got.Version != offer.Version || got.File != offer.File) {
			a.event("update offer changed: %s", got.Version)
			a.updater.offer = got
			a.updater.archive = "" // the old archive belongs to the old offer
			a.updater.total = got.File.Size
		}
		switch {
		case errors.Is(err, context.Canceled):
			a.updater.state = "cancelled"
		case err != nil:
			a.event("update download failed: %v", err)
			a.updater.state, a.updater.err, a.updater.detail = "error", a.t.F("update_download_failed"), a.updateDetail(err)
		default:
			a.updater.state, a.updater.archive = "ready", dest(got.File)
		}
		a.mu.Unlock()
		a.changed()
	}()
	a.changedAfter()
	return nil
}

func (a *App) cancelUpdate() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.updater.cancel != nil {
		a.updater.cancel()
	}
}

func (a *App) installUpdate() error { return a.install(false) }

// install replaces the program with the downloaded release; silent when
// nobody asked just now.
func (a *App) install(silent bool) error {
	sp, canSilent := a.silent()
	if silent && !canSilent {
		return errors.New("not supported here")
	}
	a.mu.Lock()
	if !a.updatesEnabled() || a.updater.archive == "" || a.updater.offer == nil || a.updater.cancel != nil || a.updater.state == "installing" {
		a.mu.Unlock()
		return errors.New("download the update first")
	}
	archive, version, file := a.updater.archive, a.updater.offer.Version, a.updater.offer.File
	a.updater.state, a.updater.err, a.updater.detail, a.updater.checkFailed = "installing", "", "", false
	if canSilent {
		// Kept over the restart: whether the new version ran.
		a.settings.PendingUpdate, a.settings.PendingSilent = version, silent
		if err := a.settings.save(a.path(iniName)); err != nil && silent {
			a.settings.PendingUpdate, a.settings.PendingSilent = "", false
			a.updater.state, a.autoAfter = "ready", a.now().Add(autoFailedRetry)
			a.mu.Unlock()
			return err
		}
	}
	if silent {
		a.event("update: installing %s while the computer is idle", version)
	}
	a.mu.Unlock()
	a.changed()
	go func() {
		err := verifyUpdateArchive(archive, file)
		verified := err == nil
		switch {
		case err != nil:
		case silent:
			err = sp.applyUpdateSilently(archive, version)
		default:
			err = a.os.applyUpdate(archive, version)
		}
		if err != nil {
			a.mu.Lock()
			a.updater.state, a.updater.err = "error", err.Error()
			if canSilent {
				a.settings.PendingUpdate, a.settings.PendingSilent = "", false
				a.saveSettings()
			}
			if silent {
				a.event("update not installed: %v", err)
				a.autoAfter = a.now().Add(autoFailedRetry)
			}
			var manual manualInstall
			if errors.As(err, &manual) {
				a.updater.state, a.updater.manual = "manual", manual.text
			}
			if !verified {
				a.updater.archive = ""
			}
			a.mu.Unlock()
			a.changed()
		}
	}()
	return nil
}

func verifyUpdateArchive(archive string, want update.File) error {
	f, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return err
	}
	if n != want.Size || !strings.EqualFold(hex.EncodeToString(h.Sum(nil)), want.SHA256) {
		return errors.New("downloaded file does not match the manifest")
	}
	return nil
}
