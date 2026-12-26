//go:build android

// Command libpassage is the native side of the Passage Android app: the
// router exported as JNI methods of info.gluek.passage.Native, so the app
// needs no C glue. Strings cross as UTF-8 byte arrays (NewStringUTF wants
// modified UTF-8).
package main

/*
#include <jni.h>
#include <stdlib.h>

static jbyteArray newBytes(JNIEnv *env, const void *p, jsize n) {
	jbyteArray a = (*env)->NewByteArray(env, n);
	if (a != NULL && n > 0) (*env)->SetByteArrayRegion(env, a, 0, n, (const jbyte *)p);
	return a;
}
static jsize bytesLen(JNIEnv *env, jbyteArray a) { return (*env)->GetArrayLength(env, a); }
static void bytesCopy(JNIEnv *env, jbyteArray a, jsize n, void *dst) {
	(*env)->GetByteArrayRegion(env, a, 0, n, (jbyte *)dst);
}
*/
import "C"

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/mrgluek/passage/core/internal/about"
	"github.com/mrgluek/passage/core/internal/statustext"
	"github.com/mrgluek/passage/core/tunnel"
	"github.com/mrgluek/passage/core/update"
)

var (
	mu  sync.Mutex
	cur *tunnel.Tunnel

	stoppedSubscriptionRefresher tunnel.SubscriptionRefresher

	updateMu  sync.Mutex
	offer     *update.Offer
	lastCheck struct {
		version, target string
		sources         []string
	}
	stopDownload context.CancelFunc
	updateDone   atomic.Int64
	updateTotal  atomic.Int64
)

// cgo maps JNI object types to uintptr, so a null array is 0.
func goString(env *C.JNIEnv, a C.jbyteArray) string {
	if a == 0 {
		return ""
	}
	n := C.bytesLen(env, a)
	if n <= 0 {
		return ""
	}
	b := make([]byte, int(n))
	C.bytesCopy(env, a, n, unsafe.Pointer(&b[0]))
	return string(b)
}

func result(env *C.JNIEnv, v any) C.jbyteArray {
	b, err := json.Marshal(v)
	if err != nil {
		b = []byte(`{"error":"marshal failed"}`)
	}
	p := C.CBytes(b)
	defer C.free(p)
	return C.newBytes(env, p, C.jsize(len(b)))
}

func fail(env *C.JNIEnv, err error) C.jbyteArray {
	out := map[string]string{"error": err.Error()}
	if code := tunnel.LinkErrorCode(err); code != "" {
		out["error_code"] = code
	}
	return result(env, out)
}

// parseLink validates a passage://tunnel link and returns its config.
//
//export Java_info_gluek_passage_Native_parseLink
func Java_info_gluek_passage_Native_parseLink(env *C.JNIEnv, cls C.jclass, link C.jbyteArray) C.jbyteArray {
	cfg, err := tunnel.ParseLink(goString(env, link))
	if err != nil {
		return fail(env, err)
	}
	return result(env, cfg)
}

//export Java_info_gluek_passage_Native_importLink
func Java_info_gluek_passage_Native_importLink(env *C.JNIEnv, cls C.jclass, request C.jbyteArray) C.jbyteArray {
	var in struct {
		Existing  tunnel.Config `json:"existing"`
		Link      string        `json:"link"`
		Replace   bool          `json:"replace"`
		Subscribe bool          `json:"subscribe"`
	}
	if err := json.Unmarshal([]byte(goString(env, request)), &in); err != nil {
		return fail(env, errors.New("invalid import request"))
	}
	out, err := tunnel.ImportLink(in.Existing, in.Link, in.Replace)
	if err == nil && in.Subscribe && out.Mode == "subscribe" {
		out, err = tunnel.SubscribeLink(in.Existing, in.Link, in.Replace)
	}
	if err != nil {
		return fail(env, err)
	}
	return result(env, out)
}

// shareSubscription returns the kept invite and its QR rows; nothing is logged.
//
//export Java_info_gluek_passage_Native_shareSubscription
func Java_info_gluek_passage_Native_shareSubscription(env *C.JNIEnv, cls C.jclass, request C.jbyteArray) C.jbyteArray {
	var in struct {
		Existing tunnel.Config `json:"existing"`
		ID       string        `json:"id"`
	}
	if err := json.Unmarshal([]byte(goString(env, request)), &in); err != nil {
		return fail(env, errors.New("invalid share request"))
	}
	share, err := tunnel.ShareSubscription(in.Existing, in.ID)
	if errors.Is(err, tunnel.ErrNoInvite) {
		return result(env, map[string]string{"error": "no_invite"})
	}
	if err != nil {
		return fail(env, err)
	}
	return result(env, share)
}

//export Java_info_gluek_passage_Native_removeSubscription
func Java_info_gluek_passage_Native_removeSubscription(env *C.JNIEnv, cls C.jclass, request C.jbyteArray) C.jbyteArray {
	var in struct {
		Existing tunnel.Config `json:"existing"`
		ID       string        `json:"id"`
	}
	if err := json.Unmarshal([]byte(goString(env, request)), &in); err != nil {
		return fail(env, errors.New("invalid remove request"))
	}
	cfg, err := tunnel.RemoveSubscription(in.Existing, in.ID)
	if err != nil {
		return fail(env, err)
	}
	return result(env, struct {
		Config tunnel.Config `json:"config"`
	}{cfg})
}

//export Java_info_gluek_passage_Native_refreshSubscriptions
func Java_info_gluek_passage_Native_refreshSubscriptions(env *C.JNIEnv, cls C.jclass, request C.jbyteArray) C.jbyteArray {
	var in struct {
		Existing tunnel.Config `json:"existing"`
		Initial  bool          `json:"initial"`
	}
	if err := json.Unmarshal([]byte(goString(env, request)), &in); err != nil {
		return fail(env, errors.New("invalid refresh request"))
	}
	mu.Lock()
	t := cur
	mu.Unlock()
	if t != nil {
		if in.Initial {
			return result(env, t.RefreshInitialSubscriptions(context.Background()))
		}
		return result(env, t.RefreshSubscriptions(context.Background()))
	}
	return result(env, stoppedSubscriptionRefresher.Refresh(context.Background(), in.Existing, nil))
}

// start (re)starts the proxy from a config JSON and returns {"addr": "…"}.
//
//export Java_info_gluek_passage_Native_start
func Java_info_gluek_passage_Native_start(env *C.JNIEnv, cls C.jclass, cfgJSON C.jbyteArray) C.jbyteArray {
	var cfg tunnel.Config
	if err := json.Unmarshal([]byte(goString(env, cfgJSON)), &cfg); err != nil {
		return fail(env, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if cur != nil {
		cur.Close()
		cur = nil
	}
	t, err := tunnel.Start(cfg)
	if err != nil {
		return fail(env, err)
	}
	cur = t
	return result(env, map[string]string{"addr": t.Addr()})
}

//export Java_info_gluek_passage_Native_stop
func Java_info_gluek_passage_Native_stop(env *C.JNIEnv, cls C.jclass) {
	mu.Lock()
	defer mu.Unlock()
	if cur != nil {
		cur.Close()
		cur = nil
	}
}

// status returns the snapshot with up to `events` events, or {"running": false}.
//
//export Java_info_gluek_passage_Native_status
func Java_info_gluek_passage_Native_status(env *C.JNIEnv, cls C.jclass, events C.jint) C.jbyteArray {
	mu.Lock()
	defer mu.Unlock()
	if cur == nil {
		return result(env, map[string]bool{"running": false})
	}
	return result(env, struct {
		Running bool `json:"running"`
		tunnel.Status
	}{true, cur.Status(int(events))})
}

// otherAddresses returns the "other" destinations by full address, for the
// app's own details screen only: reports use the status's networks instead.
//
//export Java_info_gluek_passage_Native_otherAddresses
func Java_info_gluek_passage_Native_otherAddresses(env *C.JNIEnv, cls C.jclass) C.jbyteArray {
	mu.Lock()
	defer mu.Unlock()
	if cur == nil {
		return result(env, map[string]any{"addresses": []tunnel.OtherAddr{}})
	}
	return result(env, map[string]any{"addresses": cur.OtherAddresses()})
}

//export Java_info_gluek_passage_Native_setMode
func Java_info_gluek_passage_Native_setMode(env *C.JNIEnv, cls C.jclass, mode C.jbyteArray) C.jbyteArray {
	mu.Lock()
	defer mu.Unlock()
	if cur == nil {
		return fail(env, errors.New("tunnel is not running"))
	}
	if err := cur.SetMode(goString(env, mode)); err != nil {
		return fail(env, err)
	}
	return result(env, map[string]bool{"ok": true})
}

// ownSites takes {"config": <the saved config as text>, "own": [...], "add":
// <typed text>, "remove": <host>} and returns {"own", "rows", "max"} after the
// change; a refused entry adds "error_code" and, when covered, "covered_by".
//
//export Java_info_gluek_passage_Native_ownSites
func Java_info_gluek_passage_Native_ownSites(env *C.JNIEnv, cls C.jclass, request C.jbyteArray) C.jbyteArray {
	var in struct {
		Config string   `json:"config"`
		Own    []string `json:"own"`
		Add    *string  `json:"add"`
		Remove string   `json:"remove"`
	}
	if err := json.Unmarshal([]byte(goString(env, request)), &in); err != nil {
		return fail(env, errors.New("invalid own sites request"))
	}
	var cfg tunnel.Config
	if in.Config != "" {
		if err := json.Unmarshal([]byte(in.Config), &cfg); err != nil {
			cfg = tunnel.Config{} // the list is editable without the routes
		}
	}
	out := map[string]any{"max": tunnel.MaxOwnSites}
	cfg.OwnSites = tunnel.CleanOwnSites(in.Own)
	switch {
	case in.Remove != "":
		cfg.OwnSites = tunnel.RemoveOwnSite(cfg.OwnSites, in.Remove)
	case in.Add != nil:
		list, _, err := tunnel.AddOwnSite(cfg.OwnSites, *in.Add)
		cfg.OwnSites = list
		var refused *tunnel.OwnSiteError
		if errors.As(err, &refused) {
			out["error_code"], out["covered_by"] = refused.Code, tunnel.OwnSiteName(refused.Host)
		}
	}
	out["own"], out["rows"] = cfg.OwnSites, cfg.OwnSiteRows()
	return result(env, out)
}

// resetStrategies forgets the smart strategies learned on the current network.
//
//export Java_info_gluek_passage_Native_resetStrategies
func Java_info_gluek_passage_Native_resetStrategies(env *C.JNIEnv, cls C.jclass) C.jbyteArray {
	mu.Lock()
	defer mu.Unlock()
	if cur == nil {
		return fail(env, errors.New("tunnel is not running"))
	}
	cur.ResetStrategies()
	return result(env, map[string]bool{"ok": true})
}

//export Java_info_gluek_passage_Native_networkChanged
func Java_info_gluek_passage_Native_networkChanged(env *C.JNIEnv, cls C.jclass) {
	mu.Lock()
	defer mu.Unlock()
	if cur != nil {
		cur.NetworkChanged()
	}
}

//export Java_info_gluek_passage_Native_recheck
func Java_info_gluek_passage_Native_recheck(env *C.JNIEnv, cls C.jclass) {
	mu.Lock()
	defer mu.Unlock()
	if cur != nil {
		cur.Recheck()
	}
}

// diagnose runs the network test (Tunnel.Diagnose) and returns it as JSON.
// It waits for up to about 20 seconds; the app calls it off the UI thread.
//
//export Java_info_gluek_passage_Native_diagnose
func Java_info_gluek_passage_Native_diagnose(env *C.JNIEnv, cls C.jclass) C.jbyteArray {
	mu.Lock()
	t := cur
	mu.Unlock()
	if t == nil {
		return fail(env, errors.New("proxy is not running"))
	}
	ctx, cancel := context.WithTimeout(context.Background(), tunnel.DiagnoseTimeout)
	defer cancel()
	return result(env, t.Diagnose(ctx))
}

// extended is the extended diagnostics run begun last, under mu.
var extended *tunnel.ExtendedRun

// beginExtendedTest readies a run before runExtendedTest, so that a stop that
// comes first is not lost. It ends any earlier one.
//
//export Java_info_gluek_passage_Native_beginExtendedTest
func Java_info_gluek_passage_Native_beginExtendedTest(env *C.JNIEnv, cls C.jclass) {
	mu.Lock()
	defer mu.Unlock()
	if extended != nil {
		extended.Stop()
	}
	extended = tunnel.NewExtendedRun()
}

// runExtendedTest runs it (Tunnel.DiagnoseExtended) and returns the diagnosis
// with "ladder_text", its ladder in words in lang. It takes minutes; the app
// calls it off the UI thread.
//
//export Java_info_gluek_passage_Native_runExtendedTest
func Java_info_gluek_passage_Native_runExtendedTest(env *C.JNIEnv, cls C.jclass, lang C.jbyteArray) C.jbyteArray {
	mu.Lock()
	t, run := cur, extended
	mu.Unlock()
	if t == nil || run == nil {
		return fail(env, errors.New("proxy is not running"))
	}
	d := run.Run(t)
	return result(env, struct {
		tunnel.Diagnosis
		Text []string `json:"ladder_text"`
	}{d, statustext.LadderLines(statustext.Table(goString(env, lang)), d)})
}

// extendedProgress returns {"text": what the run is doing, in lang}.
//
//export Java_info_gluek_passage_Native_extendedProgress
func Java_info_gluek_passage_Native_extendedProgress(env *C.JNIEnv, cls C.jclass, lang C.jbyteArray) C.jbyteArray {
	mu.Lock()
	run := extended
	mu.Unlock()
	if run == nil {
		return result(env, map[string]string{"text": ""})
	}
	return result(env, map[string]string{"text": statustext.LadderProgressText(statustext.Table(goString(env, lang)), run.Progress())})
}

// extendedPlan takes {"config": <the saved config as text>, "my": <own
// route>, "lang"} and returns {"available", "info", "confirm"}: whether a
// subscription gives test sources, what the extended test then does and
// costs, and what to ask before it on a metered network.
//
//export Java_info_gluek_passage_Native_extendedPlan
func Java_info_gluek_passage_Native_extendedPlan(env *C.JNIEnv, cls C.jclass, request C.jbyteArray) C.jbyteArray {
	var in struct {
		Config string `json:"config"`
		My     string `json:"my"`
		Lang   string `json:"lang"`
	}
	var cfg tunnel.Config
	if err := json.Unmarshal([]byte(goString(env, request)), &in); err != nil {
		return fail(env, err)
	}
	if err := json.Unmarshal([]byte(in.Config), &cfg); err != nil {
		return result(env, map[string]any{"available": false})
	}
	cfg.My = in.My
	plan, text := cfg.LadderPlan(), statustext.Tr(statustext.Table(in.Lang))
	return result(env, map[string]any{
		"available": len(plan.Sources) > 0,
		"info":      statustext.LadderInfo(text, plan),
		"confirm":   statustext.LadderConfirm(text, plan, true),
	})
}

//export Java_info_gluek_passage_Native_stopExtendedTest
func Java_info_gluek_passage_Native_stopExtendedTest(env *C.JNIEnv, cls C.jclass) {
	mu.Lock()
	defer mu.Unlock()
	if extended != nil {
		extended.Stop()
	}
}

// about takes {"lang", "app", "build", "helper"} (the helper's path) and
// returns {"rows": [...], "status": [...], "warning": "..."}: the About block
// and the version lines, worded by the same package as on the desktop.
//
//export Java_info_gluek_passage_Native_about
func Java_info_gluek_passage_Native_about(env *C.JNIEnv, cls C.jclass, request C.jbyteArray) C.jbyteArray {
	var in struct {
		Lang   string `json:"lang"`
		App    string `json:"app"`
		Build  int    `json:"build"`
		Helper string `json:"helper"`
	}
	if err := json.Unmarshal([]byte(goString(env, request)), &in); err != nil {
		return fail(env, err)
	}
	info := about.FromHelper(in.App, in.Build, in.Helper)
	return result(env, map[string]any{
		"rows":    about.Rows(in.Lang, info),
		"status":  about.StatusLines(in.Lang, info),
		"warning": about.Warning(in.Lang, info.Helper),
		"helper":  about.Label(info.Helper),
		"soar":    info.Soar,
	})
}

// versions returns {"soar": "<module version>", "updates": "<key>"} for the
// About screen; a build without the update key has none.
//
//export Java_info_gluek_passage_Native_versions
func Java_info_gluek_passage_Native_versions(env *C.JNIEnv, cls C.jclass) C.jbyteArray {
	key := update.PublicKey
	if _, err := update.TrustedKeys(); err != nil {
		key = ""
	}
	return result(env, map[string]string{"soar": tunnel.SoarVersion(), "updates": key})
}

func updateClient(sources []string) (*update.Client, error) {
	keys, err := update.TrustedKeys()
	if err != nil {
		return nil, err
	}
	return &update.Client{
		Keys:    keys,
		Sources: update.Sources(sources),
		Dials: func() []update.Dial {
			mu.Lock()
			t := cur
			mu.Unlock()
			if t == nil {
				return nil
			}
			return t.Dials()
		},
	}, nil
}

// updateCheck takes {"version", "target", "sources"} and returns the newer
// release as {"version", "file"}, or {} when there is none. It waits for up
// to about 45 seconds; the app calls it off the UI thread.
//
//export Java_info_gluek_passage_Native_updateCheck
func Java_info_gluek_passage_Native_updateCheck(env *C.JNIEnv, cls C.jclass, request C.jbyteArray) C.jbyteArray {
	var in struct {
		Version string   `json:"version"`
		Target  string   `json:"target"`
		Sources []string `json:"sources"`
	}
	if err := json.Unmarshal([]byte(goString(env, request)), &in); err != nil {
		return fail(env, errors.New("invalid update request"))
	}
	client, err := updateClient(in.Sources)
	if err != nil {
		return fail(env, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	found, err := client.Check(ctx, in.Version, in.Target)
	if err != nil {
		return fail(env, err)
	}
	updateMu.Lock()
	defer updateMu.Unlock()
	if stopDownload == nil {
		offer = found
		lastCheck.version, lastCheck.target, lastCheck.sources = in.Version, in.Target, in.Sources
	}
	if found == nil {
		return result(env, map[string]string{})
	}
	return result(env, found)
}

// updateDownload saves the last offer at the path in dest. It waits until
// the file is complete, or updateCancel stops it.
//
//export Java_info_gluek_passage_Native_updateDownload
func Java_info_gluek_passage_Native_updateDownload(env *C.JNIEnv, cls C.jclass, dest C.jbyteArray) C.jbyteArray {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	updateMu.Lock()
	if offer == nil || stopDownload != nil {
		updateMu.Unlock()
		return fail(env, errors.New("nothing to download"))
	}
	current, check := offer, lastCheck
	client, err := updateClient(check.sources)
	if err != nil {
		updateMu.Unlock()
		return fail(env, err)
	}
	stopDownload = cancel
	updateMu.Unlock()
	defer func() {
		updateMu.Lock()
		stopDownload = nil
		updateMu.Unlock()
	}()
	updateDone.Store(0)
	updateTotal.Store(current.File.Size)
	path := goString(env, dest)
	got, err := client.DownloadFresh(ctx, current, check.version, check.target, func(update.File) string { return path }, func(done, total int64) { updateDone.Store(done); updateTotal.Store(total) })
	if got != nil && (got.Version != current.Version || got.File != current.File) {
		updateMu.Lock()
		offer = got
		updateMu.Unlock()
	}
	if err != nil {
		return fail(env, err)
	}
	return result(env, map[string]any{"path": path, "version": got.Version, "file": got.File})
}

// updateProgress returns {"done", "total"} in bytes.
//
//export Java_info_gluek_passage_Native_updateProgress
func Java_info_gluek_passage_Native_updateProgress(env *C.JNIEnv, cls C.jclass) C.jbyteArray {
	return result(env, map[string]int64{"done": updateDone.Load(), "total": updateTotal.Load()})
}

//export Java_info_gluek_passage_Native_updateCancel
func Java_info_gluek_passage_Native_updateCancel(env *C.JNIEnv, cls C.jclass) {
	updateMu.Lock()
	defer updateMu.Unlock()
	if stopDownload != nil {
		stopDownload()
	}
}

func main() {}
