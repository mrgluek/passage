// Command passage-cli runs the Passage proxy standalone (Linux, macOS, or
// Termux on a phone): the same router and link format as the app.
//
//	passage-cli -link-file link.txt        # link kept out of argv/history
//	passage-cli -link 'passage://tunnel?v=1&zone=…&key=…' -listen 127.0.0.1:18000
//
// Point a SOCKS5 client at 127.0.0.1:18000 (no auth unless -user is set).
// Like the app, it puts this machine's own DNS servers (from resolv.conf)
// first among the tunnel's resolver paths; -system-dns=false turns that off.
// iroh routes run the passage-iroh helper from next to this binary, or -iroh.
// -my adds your own SOCKS5 proxy as the "my" route, tried before the link's.
// -browser-listen 127.0.0.1:18001 serves a proxy.pac for the sites a
// subscription lists; point a browser's auto-config at the printed address.
// On a terminal the status is a short block redrawn in place; elsewhere it is
// the JSON line (see -status-format). -status-json writes the whole status to
// a file or to stdout (-).
// -log-file writes the log to a file (auto: passage.log in the state
// directory), rotated by size; -quiet and -verbose set the terminal's detail.
// -own-sites example.org,example.net adds your own sites, opened directly or
// with tuning, never through a route, unless the subscription covers them.
// -smart=false turns tuned direct connections off; -reset-strategies forgets what was
// learned about strategies on this network and exits (stop the proxy first,
// use the same -operator and -system-dns).
// -test runs the network test once, prints it as JSON and exits.
package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/getlantern/soar"
	links "github.com/mrgluek/passage-link/link"
	"github.com/mrgluek/passage/core/internal/about"
	"github.com/mrgluek/passage/core/internal/statustext"
	"github.com/mrgluek/passage/core/internal/sysdns"
	"github.com/mrgluek/passage/core/internal/vault"
	"github.com/mrgluek/passage/core/tunnel"
)

// version is set by scripts/build-cli.sh.
var version = "dev"

func main() {
	var linkArgs []string
	flag.Func("link", "Passage link (repeatable); links are added to the saved subscriptions, one run imports all the ones given (none: no tunnel)", func(value string) error {
		linkArgs = append(linkArgs, value)
		return nil
	})
	references := flag.String("references", "", "comma-separated host:port reference targets, replacing the subscription's (the next trusted refresh replaces it again)")
	canaries := flag.String("canaries", "", "comma-separated host:port canaries, replacing the link's or the subscription's (the next trusted refresh replaces it again)")
	linkFile := flag.String("link-file", "", "read Passage links from this file, one per line (blank lines and lines starting with # are ignored); links are added to the saved subscriptions, one run imports all of them")
	systemDNS := flag.Bool("system-dns", true, "add this machine's DNS servers (resolv.conf) as first resolver paths")
	operator := flag.String("operator", "", "SIM operator MCC+MNC (e.g. 00101) to add its known resolvers")
	mode := flag.String("mode", tunnel.ModeAuto, "auto, always, off, route:<id>, or a route type (my, http, wss, turn, iroh, soar)")
	my := flag.String("my", "", "your own SOCKS5 proxy as a route: [user:pass@]host:port, a socks5:// URL or a t.me/socks link")
	listen := flag.String("listen", "127.0.0.1:18000", "SOCKS5 listen address")
	browserListen := flag.String("browser-listen", "", "loopback address for browsers (off by default): serves /proxy.pac and a login-free SOCKS5 for the sites a subscription lists")
	user := flag.String("user", "", "SOCKS5 username (empty = no auth)")
	var forwards []tunnel.Forward
	flag.Func("forward", "lab TCP forward listen=target (repeatable)", func(value string) error {
		forward, err := parseForward(value)
		if err == nil {
			forwards = append(forwards, forward)
		}
		return err
	})
	pass := flag.String("pass", "", "SOCKS5 password")
	passSep := flag.String("pass-separator", "", "with -user and -pass: the SOCKS5 username is <user><S><id>, the password stays -pass, and <id> goes to the -my proxy as both username and password, so apps with different ids get different Tor circuits")
	every := flag.Duration("status", time.Minute, "print a status line this often (0 = never)")
	statusFormat := flag.String("status-format", formatAuto, "status on stderr: auto (human text on a terminal, the JSON line otherwise), human or json")
	statusJSONFlag := flag.String("status-json", "", "write the whole status as JSON to this file, replaced each -status interval (or once a minute); auto: status.json in the state directory; -: one JSON line per interval on stdout")
	paths := flag.Bool("paths", false, "also print one line per resolver path with each status")
	logFlag := flag.String("log-file", "", "write the log to this file, mode 0600, with the normal detail and links, keys and addresses redacted (auto: passage.log in the state directory)")
	logMaxFlag := flag.String("log-max-size", defaultLogMax, "with -log-file: rotate when the file would pass this size (examples: 512KB, 5MB)")
	logKeep := flag.Int("log-keep", defaultLogKeep, "with -log-file: rotated files kept besides the current one (passage.log.1 ... passage.log.N, the oldest is dropped)")
	quiet := flag.Bool("quiet", false, "terminal: only errors, warnings and what you need to act (no status, no events); -log-file keeps the normal detail")
	verbose := flag.Bool("verbose", false, "terminal: also one line per resolver path (as -paths); -log-file also gets the JSON status line")
	iroh := flag.String("iroh", "", "iroh helper binary (default: passage-iroh next to passage-cli)")
	remove := flag.String("subscribe-remove", "", "remove a subscription by ID and exit")
	stateDirFlag := flag.String("state-dir", "", "absolute directory for subscription state, router state and iroh files (default: user cache directory/passage; env "+stateDirEnv+")")
	refresh := flag.Bool("subscribe-refresh", false, "refresh subscriptions now")
	test := flag.Bool("test", false, "run the network test once, print it as JSON and exit")
	extended := flag.Bool("extended", false, "extended diagnostics (implies -test), when a subscription gives test sources: also download files of growing size, directly from every source and through each route from the first; about 8 MB for each, at most 100 MB per run; the cost and progress go to stderr, Ctrl-C stops it")
	ladderURL := flag.String("ladder-url", "", "with -extended: an https address of test files, used as the only source instead of the subscription's")
	smart := flag.Bool("smart", true, "tuned direct connections for listed sites (default on); -smart=false turns them off: sites the list marks smart use plain direct, sites it allows on the proxy use direct and the route pool, and apps get no tuned route")
	ownSites := flag.String("own-sites", "", "comma-separated sites of your own (at most 256), with their subdomains: opened directly on every port, with tuning unless -smart=false, never through a route; what the subscription covers (its site or app lists) follows the subscription, and with -pass-separator every connection takes the -my proxy")
	resetStrategies := flag.Bool("reset-strategies", false, "forget the strategy ratings and the remembered strategy of this network, and exit; stop the running proxy first and give the same -operator and -system-dns flags, or another network is reset")
	showVersion := flag.Bool("version", false, "print the versions of Passage, soar, dumbpipe-over-chatmail and iroh, and exit")
	flag.Parse()

	if *ladderURL != "" && links.ValidateTestSources([]links.TestSource{{Label: "own", URL: *ladderURL}}) != nil {
		fmt.Fprintln(os.Stderr, "passage-cli: -ladder-url: use an https address without user info, query or fragment")
		os.Exit(2)
	}
	if *quiet && *verbose {
		fmt.Fprintln(os.Stderr, "passage-cli: -quiet and -verbose cannot be used together")
		os.Exit(2)
	}
	logMax, err := parseSize(*logMaxFlag)
	if err == nil && logMax < minLogMax {
		err = fmt.Errorf("-log-max-size must be at least 64KB")
	} else if err != nil {
		err = fmt.Errorf("-log-max-size: %w", err)
	}
	if err == nil && *logKeep < 0 {
		err = fmt.Errorf("-log-keep must not be negative")
	}
	if err == nil && *every < 0 {
		err = fmt.Errorf("-status must not be negative")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "passage-cli:", err)
		os.Exit(2)
	}
	view, viewErr := chooseView(*statusFormat, os.Stderr, os.Getenv)
	if viewErr != nil {
		fmt.Fprintln(os.Stderr, "passage-cli:", viewErr)
		os.Exit(2)
	}
	if *showVersion {
		fmt.Print(about.Version(cliLanguage(), about.FromHelper(version, 0, irohHelper(*iroh))))
		return
	}

	var fileText string
	if *linkFile != "" {
		if hasLinkArg(linkArgs) {
			fmt.Fprintln(os.Stderr, "passage-cli: -link and -link-file cannot be used together")
			os.Exit(2)
		}
		b, err := os.ReadFile(*linkFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "passage-cli:", err)
			os.Exit(2)
		}
		fileText = string(b)
	}
	linkItems, linkErr := collectLinks(linkArgs, fileText, *linkFile != "")
	if linkErr != nil {
		fmt.Fprintln(os.Stderr, "passage-cli:", linkErr)
		os.Exit(2)
	}
	stateDir, customDir, err := resolveStateDir(*stateDirFlag, os.Getenv(stateDirEnv))
	if err == nil {
		err = checkStateDir(stateDir)
	}
	dirErr := err
	if dirErr != nil && customDir {
		fmt.Fprintln(os.Stderr, stateDirFatal(stateDir, dirErr))
		os.Exit(2)
	}
	if _, cacheErr := os.UserCacheDir(); cacheErr != nil && dirErr == nil {
		if n := noCacheDirNotice(stateDir, customDir, cacheErr); n != "" {
			fmt.Fprintln(os.Stderr, n)
		}
	}
	out := &printer{w: os.Stderr, mode: view}
	logger := &cliLog{term: out, quiet: *quiet, version: version, pid: os.Getpid()}
	if logPath := logTarget(*logFlag, stateDir); logPath != "" {
		file, err := openRotating(logPath, logMax, *logKeep, func(err error) {
			fmt.Fprintf(out, "passage-cli: log not written to \"%s\": %s\n", logPath, reasonText(err))
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, logFileFatal(logPath, err))
			os.Exit(2)
		}
		defer file.Close()
		logger.file = file
	}
	var (
		state       tunnel.StateFile
		cfg         tunnel.Config
		stateExists bool
		fatal       error
	)
	if dirErr != nil && !hasStateFile(stateDir) {
		// Nothing to read from a directory that cannot be used.
		state = vault.File{V: vault.New(stateDir, vault.PortableIn(stateDir)), Name: stateName}
	} else {
		state, cfg, stateExists, fatal = loadState(stateDir, logger)
	}
	if fatal != nil {
		fmt.Fprintln(os.Stderr, "passage-cli:", fatal)
		os.Exit(1)
	}
	if cfg, err = importLinks(cfg, linkItems, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "passage-cli:", err)
		os.Exit(2)
	}
	if *references != "" {
		cfg.References = strings.Split(*references, ",")
	}
	if *canaries != "" {
		cfg.Canaries = strings.Split(*canaries, ",")
	}
	cfg.Mode, cfg.Listen, cfg.User, cfg.Pass, cfg.PassSep = *mode, *listen, *user, *pass, *passSep
	cfg.Forwards = forwards
	cfg.LadderURL = *ladderURL
	cfg.BrowserListen = *browserListen
	cfg.Operator = *operator
	cfg.My = *my
	cfg.SmartOff = !*smart
	if cfg.OwnSites, err = parseOwnSites(*ownSites); err != nil {
		fmt.Fprintln(os.Stderr, "passage-cli: -own-sites:", err)
		os.Exit(2)
	}
	if *mode == "my" && *my == "" {
		fmt.Fprintln(os.Stderr, "passage-cli: -mode my needs -my")
		os.Exit(2)
	}
	if err := checkPassSeparator(*passSep, *mode, *my); err != nil {
		fmt.Fprintln(os.Stderr, "passage-cli:", err)
		os.Exit(2)
	}
	cfg.IrohBinary = irohHelper(*iroh)
	cfg.PrivateDir = stateDir
	// What the router learns per network, kept across runs.
	if dirErr == nil {
		cfg.StateFile = filepath.Join(cfg.PrivateDir, "router-state.json")
	}

	if *remove != "" {
		cfg, err = tunnel.RemoveSubscription(cfg, *remove)
		if err == nil {
			err = tunnel.SaveSubscriptionStateTo(state, cfg)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "passage-cli:", err)
			os.Exit(2)
		}
		return
	}
	if hasIrohRoute(cfg) {
		if cfg.IrohBinary == "" {
			logger.Always("passage-cli: no passage-iroh helper found, iroh routes will fail")
		}
		if w := longPathWarning(stateDir, runtime.GOOS); w != "" {
			logger.Always(w)
		}
	}
	if *systemDNS {
		cfg.SystemResolvers = sysdns.Resolvers()
	}
	if cfg, err = cfg.Normalize(); err != nil {
		fmt.Fprintln(os.Stderr, "passage-cli:", err)
		os.Exit(2)
	}
	saver := &stateSaver{file: state, dir: stateDir, warn: logger}
	if len(cfg.Subscriptions) > 0 || stateExists {
		if err := tunnel.SaveSubscriptionStateTo(state, cfg); errors.Is(err, errStateHeld) {
			fmt.Fprintf(os.Stderr, "passage-cli: subscription state not saved to \"%s\": %s\n", stateDir, errStateHeld)
		} else if err != nil {
			if dirErr != nil {
				err = dirErr
			}
			fmt.Fprintln(os.Stderr, stateDirNeeded(stateDir, err))
			os.Exit(1)
		}
	} else if dirErr != nil {
		logger.Always(stateDirWarning(stateDir, dirErr))
	}
	t, err := tunnel.Start(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "passage-cli:", err)
		os.Exit(1)
	}
	noticePath := ""
	if dirErr == nil {
		noticePath = filepath.Join(stateDir, noticeFileName)
	}
	notice := newRoutesNotice(noticePath, time.Now(), cfg)
	logger.Info(fmt.Sprintf("Passage %s: SOCKS5 on %s, mode %s, %d resolvers (%d system, %d from the link)",
		version, t.Addr(), cfg.Mode, len(cfg.Effective()), len(cfg.SystemResolvers), len(cfg.Resolvers)))

	if w := about.Warning(cliLanguage(), tunnel.ReadHelper(cfg.IrohBinary)); w != "" {
		logger.Always("Warning: " + w)
	}
	if *browserListen != "" {
		if url := t.PACURL(); url != "" {
			logger.Always(fmt.Sprintf("Browser PAC: %s (%d sites)", url, cfg.SiteCount()))
		} else {
			logger.Always("passage-cli: -browser-listen needs a loopback address that is free")
		}
	}
	if *resetStrategies {
		label := t.ResetStrategies()
		t.Close()
		fmt.Fprintf(os.Stderr, "passage-cli: strategies reset for network %s (the one the report shows; stop the proxy first and use its flags, or this was another network)\n", label)
		return
	}
	if *extended && !extendedAvailable(t, os.Stderr) {
		*extended, *test = false, true
	}
	if *extended {
		err := runExtended(t, statustext.CLITable(cliLanguage()), os.Stdout, os.Stderr)
		t.Close()
		if err != nil {
			fmt.Fprintln(os.Stderr, "passage-cli:", err)
			os.Exit(1)
		}
		return
	}
	if *test {
		ctx, cancel := context.WithTimeout(context.Background(), tunnel.DiagnoseTimeout)
		defer cancel()
		out := json.NewEncoder(os.Stdout)
		out.SetIndent("", "  ")
		err := out.Encode(t.Diagnose(ctx))
		t.Close()
		if err != nil {
			fmt.Fprintln(os.Stderr, "passage-cli:", err)
			os.Exit(1)
		}
		return
	}

	if *refresh {
		t.RefreshInitialSubscriptions(context.Background())
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	lang := cliLanguage()
	words := statustext.CLITable(lang)
	statusFile := &statusWriter{path: statusTarget(*statusJSONFlag, stateDir), stdout: os.Stdout, warn: out}
	statusFile.clean()
	checkNotice := func() {
		terminal, file := notice.observe(time.Now(), t.Status(0).Subscriptions)
		if terminal {
			out.Line(notice.line(words))
		}
		if file {
			logger.File(time.Now(), notice.logLine())
		}
	}
	checkNotice()                   // before the first status, so that it has a failed refresh
	termOn := *every > 0 && !*quiet // status block or line on the terminal
	if view.Notice && termOn {
		fmt.Fprintln(os.Stderr, deprecation)
	}
	// The status goes out every -status; a terminal's block is redrawn more often.
	var tick, fileTick, logTick <-chan time.Time
	step := *every
	if *every > 0 {
		if view.Redraw {
			step = min(step, redrawEvery)
		}
		tk := time.NewTicker(step)
		defer tk.Stop()
		tick = tk.C
	}
	if statusFile.path != "" {
		fileEvery := cmp.Or(*every, time.Minute)
		tk := time.NewTicker(fileEvery)
		defer tk.Stop()
		fileTick = tk.C
		statusFile.write(statusDocument(t.Status(50), time.Now(), t.Addr(), notice.days()))
	}
	if logger.file != nil {
		tk := time.NewTicker(logEvery)
		defer tk.Stop()
		logTick = tk.C
	}
	var printed, logged eventCursor // events shown on the terminal and written to the log file
	var loggedStatus time.Time
	showPaths := *paths || *verbose
	pathLine := func(p soar.PathStat) string {
		return fmt.Sprintf("  %-28s %-4s verified=%-5v susp=%-5v rtt=%-6v loss=%.2f win=%.1f name=%d ans=%d ok=%d",
			p.Resolver, p.Transport, p.Verified, p.Suspended, p.RTT.Round(time.Millisecond), p.Loss, p.Window, p.NameLen, p.AnswerLimit, p.Successes)
	}
	printEvents := func(s tunnel.Status) {
		for _, e := range printed.fresh(s.Events) {
			if !*quiet || isErrorEvent(e.Msg) {
				out.Line(fmt.Sprintf("%s %s", e.Time.Local().Format("15:04:05"), e.Msg))
			}
		}
	}
	logEvents := func(s tunnel.Status) {
		for _, e := range logged.fresh(s.Events) {
			logger.File(e.Time, e.Msg)
		}
	}
	show := func() {
		s := t.Status(50)
		printEvents(s)
		if *quiet {
			return
		}
		now := time.Now()
		if view.JSON {
			fmt.Fprintf(os.Stderr, "%s status %s session=%v\n", now.Format("15:04:05"), statusJSON(s, notice.days()), s.Session)
			if showPaths {
				for _, p := range s.Paths {
					fmt.Fprintln(os.Stderr, pathLine(p))
				}
			}
			return
		}
		lines := render(s, words, viewInfo{Version: version, Listen: t.Addr(), Now: now, Stale: notice.short(words)}, view)
		if showPaths {
			for _, p := range s.Paths {
				lines = append(lines, cut(pathLine(p), view.Width))
			}
		}
		out.Block(lines)
	}
	// toLog writes the events not yet in the file and, every -status interval
	// (a minute if that is 0), a one-line status.
	toLog := func() {
		s := t.Status(50)
		logEvents(s)
		if now := time.Now(); now.Sub(loggedStatus) >= cmp.Or(*every, time.Minute) {
			loggedStatus = now
			logger.File(now, notice.logStatus(s, words, viewInfo{Version: version, Listen: t.Addr(), Now: now}))
			if *verbose {
				logger.File(now, fmt.Sprintf("status %s session=%v", statusJSON(s, notice.days()), s.Session))
			}
		}
	}
	if logger.file != nil {
		toLog()
	}
	if termOn && view.Redraw && !*quiet {
		show()
	}
	noticeTick := time.NewTicker(noticeEvery)
	defer noticeTick.Stop()
	for {
		select {
		case <-noticeTick.C:
			checkNotice()
		case <-sig:
			t.Close()
			return
		case update := <-t.SubscriptionUpdates():
			saver.save(update.Config)
			if update.Changed {
				cfg, err = restartConfig(update.Config, *mode, t.Addr(), t.BrowserAddr())
				if err != nil {
					logger.Always("passage-cli: subscription restart failed")
					return
				}
				// The old tunnel's last events, then its numbering ends.
				old := t.Status(50)
				if *every > 0 {
					printEvents(old)
				}
				logEvents(old)
				t.Close()
				t, err = tunnel.Start(cfg)
				if err != nil {
					logger.Always("passage-cli: subscription restart failed")
					return
				}
				printed.reset()
				logged.reset()
			}
			checkNotice()
		case <-fileTick:
			statusFile.write(statusDocument(t.Status(50), time.Now(), t.Addr(), notice.days()))
		case <-tick:
			show()
		case <-logTick:
			toLog()
		}
	}
}

// parseOwnSites reads -own-sites. A repeated or already covered site is
// dropped; an error names the entry by its place.
func parseOwnSites(value string) ([]string, error) {
	var list []string
	for i, entry := range strings.Split(value, ",") {
		if strings.TrimSpace(entry) == "" {
			continue
		}
		next, _, err := tunnel.AddOwnSite(list, entry)
		var refused *tunnel.OwnSiteError
		switch {
		case err == nil:
			list = next
		case errors.As(err, &refused) && (refused.Code == tunnel.OwnSiteDuplicate || refused.Code == tunnel.OwnSiteCovered):
		default:
			return nil, fmt.Errorf("entry %d: %w", i+1, err)
		}
	}
	return list, nil
}

// restartConfig is the config for the tunnel started after a subscription
// update. Normalize turned the requested mode into auto while no route
// existed; with the routes there, the requested mode applies again.
func restartConfig(update tunnel.Config, mode, listen, browser string) (tunnel.Config, error) {
	cfg := update
	cfg.Mode = mode
	cfg.Listen = listen
	if browser != "" {
		cfg.BrowserListen = browser
	}
	return cfg.Normalize()
}

// eventCursor remembers the last event a reader has seen. Events can share a
// timestamp, so the sequence number decides.
type eventCursor struct{ seen uint64 }

// fresh returns the events numbered after the last one seen.
func (c *eventCursor) fresh(events []tunnel.Event) []tunnel.Event {
	var out []tunnel.Event
	for _, e := range events {
		if e.Seq > c.seen {
			out = append(out, e)
			c.seen = e.Seq
		}
	}
	return out
}

// reset is for a new tunnel, which numbers its events from 1 again.
func (c *eventCursor) reset() { c.seen = 0 }

// irohHelper returns the helper's absolute path, or "" if there is none.
func irohHelper(path string) string {
	if path == "" {
		exe, err := os.Executable()
		if err != nil {
			return ""
		}
		if exe, err = filepath.EvalSymlinks(exe); err != nil {
			return ""
		}
		path = filepath.Join(filepath.Dir(exe), "passage-iroh"+exeSuffix)
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return ""
	}
	if fi, err := os.Stat(path); err != nil || fi.IsDir() {
		return ""
	}
	return path
}

// hasStateFile reports whether dir holds a subscription state, sealed or plain.
func hasStateFile(dir string) bool {
	for _, name := range []string{stateName, "subscriptions.json"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			return true
		}
	}
	return false
}

const stateName = "subscription.bin"

// openState opens the sealed subscription state in dir. The state of an
// older version (subscriptions.json, plain text) moves into it first; the
// old file stays as .migrated until the next start.
func openState(dir string) (vault.File, error) {
	v := vault.New(dir, vault.PortableIn(dir))
	_, err := v.Adopt(filepath.Join(dir, "subscriptions.json"), stateName)
	return vault.File{V: v, Name: stateName}, err
}

// loadState opens the sealed state in dir and reads it. A key that does not
// open it sets the file aside (.lost) and starts empty, after adopting a
// plain subscriptions.json that was skipped meanwhile. A file that opens but
// is damaged is copied aside and the start is empty. A file that cannot be
// read at all is held: nothing is written over it. A key store that does not
// answer is fatal: nothing is changed. In every case the file on disk keeps
// its bytes until a good subscription is saved.
func loadState(dir string, warn io.Writer) (tunnel.StateFile, tunnel.Config, bool, error) {
	state, err := openState(dir)
	if err != nil && !errors.Is(err, vault.ErrKeyLost) && !errors.Is(err, vault.ErrKeyUnavailable) {
		fmt.Fprintln(warn, "passage-cli: old subscription state not moved:", err)
		err = nil // the sealed state may still be readable
	}
	var cfg tunnel.Config
	exists := false
	if err == nil {
		cfg, exists, err = loadSubscriptions(state)
	}
	switch {
	case errors.Is(err, vault.ErrKeyLost):
		kept, e := state.V.ResetKept()
		if e != nil {
			return state, tunnel.Config{}, false, e
		}
		path := kept[stateName]
		if _, e := os.Stat(filepath.Join(dir, stateName)); path == "" && os.IsNotExist(e) {
			fmt.Fprintln(warn, "passage-cli: the stored subscription cannot be decrypted (its key is missing or changed); import the link again")
		} else if path == "" {
			// Not a sealed file at all (garbage), so Reset left it in place.
			if path, e = keepCopy(filepath.Join(dir, stateName), time.Now()); e != nil {
				fmt.Fprintln(warn, stateUnreadableNoCopy(dir, e))
				return heldState{state}, tunnel.Config{}, false, nil
			}
		}
		if path != "" {
			fmt.Fprintln(warn, stateUnreadable(dir, "it cannot be decrypted, its key is missing or changed", path))
		}
		if _, e := state.V.Adopt(filepath.Join(dir, "subscriptions.json"), stateName); e != nil {
			if errors.Is(e, vault.ErrKeyUnavailable) {
				return state, tunnel.Config{}, false, errors.New("the key store did not answer; nothing was changed")
			}
			fmt.Fprintln(warn, "passage-cli: old subscription state not moved:", e)
		}
		cfg, exists, err = loadSubscriptions(state)
		if errors.Is(err, vault.ErrKeyUnavailable) {
			return state, tunnel.Config{}, false, errors.New("the key store did not answer; nothing was changed")
		}
		if errors.Is(err, errStateDamaged) || errors.Is(err, vault.ErrKeyLost) {
			return state, tunnel.Config{}, false, nil // already copied and said
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return afterBadRead(state, dir, err, warn)
		}
	case errors.Is(err, vault.ErrKeyUnavailable):
		return state, tunnel.Config{}, false, errors.New("the key store did not answer; nothing was changed")
	case err != nil:
		return afterBadRead(state, dir, err, warn)
	}
	return state, cfg, exists, nil
}

func loadSubscriptions(file tunnel.StateFile) (tunnel.Config, bool, error) {
	var cfg tunnel.Config
	raw, err := file.Read()
	if os.IsNotExist(err) {
		return cfg, false, nil
	}
	if err != nil {
		return cfg, true, err
	}
	if err = json.Unmarshal(raw, &cfg); err != nil {
		return tunnel.Config{}, true, errStateDamaged
	}
	normalized, err := cfg.Normalize()
	if err != nil {
		return tunnel.Config{}, true, errStateDamaged
	}
	return normalized, true, nil
}

func statusJSON(s tunnel.Status, staleDays int) []byte {
	groups := map[string]any{}
	for name, g := range s.Groups {
		row := map[string]any{"route": g.Route, "state": g.State, "targets": g.Targets}
		if g.LastConn != nil {
			row["last_conn"] = g.LastConn
			row["last_conn_result"] = g.LastConnResult
		}
		groups[name] = row
	}
	status := map[string]any{"route": s.Route, "state": s.State, "groups": groups, "active": s.Active, "stats": s.Stats}
	if len(s.Forwards) > 0 {
		status["forwards"] = s.Forwards
	}
	if len(s.Subscriptions) > 0 {
		status["subscriptions"] = s.Subscriptions
	}
	if staleDays > 0 {
		status["routes_stale_days"] = staleDays
	}
	line, _ := json.Marshal(status)
	return line
}

func parseForward(value string) (tunnel.Forward, error) {
	listen, target, ok := strings.Cut(value, "=")
	if !ok || listen == "" || target == "" {
		return tunnel.Forward{}, fmt.Errorf("forward must be listen=target")
	}
	return tunnel.Forward{Listen: listen, Target: target}, nil
}

// cliLanguage is "ru" for a Russian locale, else "en".
func cliLanguage() string {
	for _, name := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
		if v := os.Getenv(name); v != "" {
			if strings.HasPrefix(strings.ToLower(v), "ru") {
				return "ru"
			}
			return "en"
		}
	}
	return "en"
}

// checkPassSeparator: ids only mean something when every connection takes the
// my route, so the separator needs -my and -mode my.
func checkPassSeparator(sep, mode, my string) error {
	switch {
	case sep == "":
		return nil
	case my == "":
		return errors.New("-pass-separator needs -my")
	case mode != "my":
		return errors.New("-pass-separator needs -mode my, or connections would leave the my route")
	}
	return nil
}

type linkItem struct {
	text  string
	label string
}

func hasLinkArg(args []string) bool {
	for _, a := range args {
		if strings.TrimSpace(a) != "" {
			return true
		}
	}
	return false
}

// collectLinks returns the links to import, in order. Each -link value is one
// link; a link file holds one per line, blank and # lines ignored. Labels name
// the argument or line, never the link.
func collectLinks(args []string, fileText string, fromFile bool) ([]linkItem, error) {
	var items []linkItem
	if fromFile {
		fileText = strings.TrimPrefix(fileText, "\ufeff") // an editor's byte order mark
		for i, line := range strings.Split(fileText, "\n") {
			line = strings.TrimSpace(line)
			label := fmt.Sprintf("-link-file line %d", i+1)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if len(strings.Fields(line)) > 1 {
				return nil, fmt.Errorf("%s: one link per line", label)
			}
			items = append(items, linkItem{line, label})
		}
		return items, nil
	}
	for i, a := range args {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		label := fmt.Sprintf("-link %d", i+1)
		if len(strings.Fields(a)) > 1 {
			return nil, fmt.Errorf("%s: one link per -link; use -link several times or -link-file with one link per line", label)
		}
		items = append(items, linkItem{a, label})
	}
	return items, nil
}

// importLinks adds each link to cfg. A link to a subscription that was closed
// is skipped with a note, so a stale line cannot stop every start.
func importLinks(cfg tunnel.Config, items []linkItem, warn io.Writer) (tunnel.Config, error) {
	for _, item := range items {
		next, held, err := importLinkItem(cfg, item.text, len(items) > 1)
		if errors.Is(err, tunnel.ErrSubscriptionClosed) {
			fmt.Fprintf(warn, "passage-cli: %s: subscription is closed, skipped (remove the line, or use -subscribe-remove)\n", item.label)
			continue
		}
		if err != nil {
			return cfg, fmt.Errorf("%s: %w", item.label, err)
		}
		if len(held) > 0 {
			fmt.Fprintf(warn, "passage-cli: %s: route %s is kept from the subscription\n", item.label, strings.Join(held, ", "))
		}
		cfg = next
	}
	return cfg, nil
}

// importLinkItem adds one link to cfg. A link that replaces the saved routes
// is refused when several links are given. The second result names the link's
// routes that a trusted subscription holds and keeps.
func importLinkItem(cfg tunnel.Config, text string, several bool) (tunnel.Config, []string, error) {
	result, err := tunnel.ImportStartupLink(cfg, text)
	if err == nil && result.Mode == "subscribe" {
		result, err = tunnel.SubscribeLink(cfg, text, false)
	}
	if err != nil {
		return cfg, nil, err
	}
	if result.Collision {
		return cfg, nil, errors.New("route id or signer collision; remove the old subscription first")
	}
	if several && result.Mode == "replace" {
		return cfg, nil, errors.New("replaces the saved routes; use it as the only link")
	}
	return result.Config, result.Held, nil
}
