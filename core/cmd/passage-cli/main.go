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
	"github.com/mrgluek/passage/core/internal/about"
	"github.com/mrgluek/passage/core/internal/statustext"
	"github.com/mrgluek/passage/core/internal/sysdns"
	"github.com/mrgluek/passage/core/internal/vault"
	"github.com/mrgluek/passage/core/tunnel"
)

// version is set by scripts/build-cli.sh.
var version = "dev"

func main() {
	link := flag.String("link", "", "Passage link (none: no tunnel)")
	references := flag.String("references", "", "comma-separated host:port reference targets, replacing the subscription's (the next trusted refresh replaces it again)")
	canaries := flag.String("canaries", "", "comma-separated host:port canaries, replacing the link's or the subscription's (the next trusted refresh replaces it again)")
	linkFile := flag.String("link-file", "", "read the Passage link from this file")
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
	every := flag.Duration("status", time.Minute, "print a status line this often (0 = never)")
	statusFormat := flag.String("status-format", formatAuto, "status on stderr: auto (human text on a terminal, the JSON line otherwise), human or json")
	statusJSONFlag := flag.String("status-json", "", "write the whole status as JSON to this file, replaced each -status interval (or once a minute); auto: status.json in the state directory; -: one JSON line per interval on stdout")
	paths := flag.Bool("paths", false, "also print one line per resolver path with each status")
	iroh := flag.String("iroh", "", "iroh helper binary (default: passage-iroh next to passage-cli)")
	remove := flag.String("subscribe-remove", "", "remove a subscription by ID and exit")
	stateDirFlag := flag.String("state-dir", "", "absolute directory for subscription state, router state and iroh files (default: user cache directory/passage; env "+stateDirEnv+")")
	refresh := flag.Bool("subscribe-refresh", false, "refresh subscriptions now")
	test := flag.Bool("test", false, "run the network test once, print it as JSON and exit")
	showVersion := flag.Bool("version", false, "print the versions of Passage, soar, dumbpipe-over-chatmail and iroh, and exit")
	flag.Parse()

	view, viewErr := chooseView(*statusFormat, os.Stderr, os.Getenv)
	if viewErr != nil {
		fmt.Fprintln(os.Stderr, "passage-cli:", viewErr)
		os.Exit(2)
	}
	if *showVersion {
		fmt.Print(about.Version(cliLanguage(), about.FromHelper(version, 0, irohHelper(*iroh))))
		return
	}

	if *linkFile != "" {
		b, err := os.ReadFile(*linkFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "passage-cli:", err)
			os.Exit(2)
		}
		*link = strings.TrimSpace(string(b))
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
		state, cfg, stateExists, fatal = loadState(stateDir, os.Stderr)
	}
	if fatal != nil {
		fmt.Fprintln(os.Stderr, "passage-cli:", fatal)
		os.Exit(1)
	}
	if *link != "" {
		result, importErr := tunnel.ImportLink(cfg, *link, false)
		if importErr == nil && result.Mode == "subscribe" {
			result, importErr = tunnel.SubscribeLink(cfg, *link, false)
		}
		err = importErr
		cfg = result.Config
		if err != nil {
			fmt.Fprintln(os.Stderr, "passage-cli:", err)
			os.Exit(2)
		}
	}
	if *references != "" {
		cfg.References = strings.Split(*references, ",")
	}
	if *canaries != "" {
		cfg.Canaries = strings.Split(*canaries, ",")
	}
	cfg.Mode, cfg.Listen, cfg.User, cfg.Pass = *mode, *listen, *user, *pass
	cfg.Forwards = forwards
	cfg.BrowserListen = *browserListen
	cfg.Operator = *operator
	cfg.My = *my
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
			fmt.Fprintln(os.Stderr, "passage-cli: no passage-iroh helper found, iroh routes will fail")
		}
		if w := longPathWarning(stateDir, runtime.GOOS); w != "" {
			fmt.Fprintln(os.Stderr, w)
		}
	}
	if *systemDNS {
		cfg.SystemResolvers = sysdns.Resolvers()
	}
	if cfg, err = cfg.Normalize(); err != nil {
		fmt.Fprintln(os.Stderr, "passage-cli:", err)
		os.Exit(2)
	}
	saver := &stateSaver{file: state, dir: stateDir, warn: os.Stderr}
	if len(cfg.Subscriptions) > 0 || stateExists {
		if err := tunnel.SaveSubscriptionStateTo(state, cfg); errors.Is(err, errStateHeld) {
			fmt.Fprintf(os.Stderr, "passage-cli: subscription state not saved to %q: %s\n", stateDir, errStateHeld)
		} else if err != nil {
			if dirErr != nil {
				err = dirErr
			}
			fmt.Fprintln(os.Stderr, stateDirNeeded(stateDir, err))
			os.Exit(1)
		}
	} else if dirErr != nil {
		fmt.Fprintln(os.Stderr, stateDirWarning(stateDir, dirErr))
	}
	t, err := tunnel.Start(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "passage-cli:", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "Passage %s: SOCKS5 on %s, mode %s, %d resolvers (%d system, %d from the link)\n",
		version, t.Addr(), cfg.Mode, len(cfg.Effective()), len(cfg.SystemResolvers), len(cfg.Resolvers))

	if w := about.Warning(cliLanguage(), tunnel.ReadHelper(cfg.IrohBinary)); w != "" {
		fmt.Fprintln(os.Stderr, "Warning:", w)
	}
	if *browserListen != "" {
		if url := t.PACURL(); url != "" {
			fmt.Fprintf(os.Stderr, "Browser PAC: %s (%d sites)\n", url, cfg.SiteCount())
		} else {
			fmt.Fprintln(os.Stderr, "passage-cli: -browser-listen needs a loopback address that is free")
		}
	}
	if *test {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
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
	out := &printer{w: os.Stderr, mode: view}
	lang := cliLanguage()
	words := statustext.CLITable(lang)
	statusFile := &statusWriter{path: statusTarget(*statusJSONFlag, stateDir), stdout: os.Stdout, warn: os.Stderr}
	statusFile.clean()
	if view.Notice && *every > 0 {
		fmt.Fprintln(os.Stderr, deprecation)
	}
	// The status goes out every -status; a terminal's block is redrawn more often.
	var tick, fileTick <-chan time.Time
	step := *every
	if step > 0 {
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
		statusFile.write(statusDocument(t.Status(50), time.Now(), t.Addr()))
	}
	printed := time.Time{}
	pathLine := func(p soar.PathStat) string {
		return fmt.Sprintf("  %-28s %-4s verified=%-5v susp=%-5v rtt=%-6v loss=%.2f win=%.1f name=%d ans=%d ok=%d",
			p.Resolver, p.Transport, p.Verified, p.Suspended, p.RTT.Round(time.Millisecond), p.Loss, p.Window, p.NameLen, p.AnswerLimit, p.Successes)
	}
	show := func() {
		s := t.Status(50)
		for _, e := range s.Events {
			if e.Time.After(printed) {
				out.Line(fmt.Sprintf("%s %s", e.Time.Local().Format("15:04:05"), e.Msg))
				printed = e.Time
			}
		}
		now := time.Now()
		if view.JSON {
			fmt.Fprintf(os.Stderr, "%s status %s session=%v\n", now.Format("15:04:05"), statusJSON(s), s.Session)
			if *paths {
				for _, p := range s.Paths {
					fmt.Fprintln(os.Stderr, pathLine(p))
				}
			}
			return
		}
		lines := render(s, words, viewInfo{Version: version, Listen: t.Addr(), Now: now}, view)
		if *paths {
			for _, p := range s.Paths {
				lines = append(lines, cut(pathLine(p), view.Width))
			}
		}
		out.Block(lines)
	}
	if *every > 0 && view.Redraw {
		show()
	}
	for {
		select {
		case <-sig:
			t.Close()
			return
		case update := <-t.SubscriptionUpdates():
			saver.save(update.Config)
			if update.Changed {
				cfg = update.Config
				cfg.Listen = t.Addr()
				if addr := t.BrowserAddr(); addr != "" {
					cfg.BrowserListen = addr
				}
				t.Close()
				t, err = tunnel.Start(cfg)
				if err != nil {
					fmt.Fprintln(os.Stderr, "passage-cli: subscription restart failed")
					return
				}
			}
		case <-fileTick:
			statusFile.write(statusDocument(t.Status(50), time.Now(), t.Addr()))
		case <-tick:
			show()
		}
	}
}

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

func statusJSON(s tunnel.Status) []byte {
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
