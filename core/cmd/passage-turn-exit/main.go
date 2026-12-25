// Command passage-turn-exit serves encrypted streams over UDP, for turn-v1
// and turn-v2 clients on the same port and key.
// "passage-turn-exit genkey <file>" makes its exit key.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/mrgluek/passage/core/internal/exitcli"
	"github.com/mrgluek/passage/core/internal/exitpolicy"
	"github.com/mrgluek/passage/core/tunnel"
)

type config struct {
	Key     string            `json:"key"`
	Allowed []exitpolicy.Rule `json:"allowed"`
	// V2Listen is an optional second UDP address that serves turn-v2 only
	// (the listener behind the relay route). Empty: turn-v2 shares the main
	// listener with turn-v1. turn-v1 packets on it are dropped.
	V2Listen string `json:"v2_listen,omitempty"`
	// Limits of the turn-v2 side; 0 means the default. A turn-v2 client uses
	// several relay source addresses at once, so every limit is per session
	// or global, never per address.
	V2MaxSessions     int `json:"v2_max_sessions,omitempty"`      // 128
	V2MaxPathsSession int `json:"v2_max_paths_session,omitempty"` // 48
	V2MaxPaths        int `json:"v2_max_paths,omitempty"`         // 1024
	V2MaxPathKB       int `json:"v2_max_path_kb,omitempty"`       // 2048: largest per-path pace a client may ask for, KB/s
	V2SessionKB       int `json:"v2_session_kb,omitempty"`        // 4096: one session, KB/s each way
	V2EgressKB        int `json:"v2_egress_kb,omitempty"`         // all turn-v2 sessions, KB/s; 0: no cap
	// V2ReportSec prints one counts-only status line about turn-v2 sessions
	// to standard error every this many seconds; 0 prints nothing.
	V2ReportSec int `json:"v2_report_sec,omitempty"`
}

func run() error {
	if len(os.Args) > 1 && os.Args[1] == "genkey" {
		return exitcli.GenKey(os.Args[2:], os.Stdout)
	}
	configFile := flag.String("config", "", "private JSON configuration file")
	listen := flag.String("listen", "0.0.0.0:34780", "UDP listen address")
	var exitKeyFiles []string
	flag.Func("exit-key", "file with the exit's private key; repeat once while replacing a key", func(path string) error {
		exitKeyFiles = append(exitKeyFiles, path)
		return nil
	})
	keyedOnly := flag.Bool("keyed-only", false, "refuse clients that do not use the exit key")
	reportEvery := flag.Duration("sessions-report", time.Hour, "how often to print the session counts; 0: never")
	flag.Parse()
	data, err := os.ReadFile(*configFile)
	if err != nil {
		return errors.New("cannot read configuration")
	}
	var cfg config
	d := json.NewDecoder(strings.NewReader(string(data)))
	d.DisallowUnknownFields()
	if err := d.Decode(&cfg); err != nil {
		return errors.New("invalid configuration")
	}
	key, err := base64.StdEncoding.DecodeString(cfg.Key)
	if err != nil {
		return errors.New("invalid key")
	}
	dial, err := exitpolicy.New(cfg.Allowed)
	if err != nil {
		return err
	}
	exitKeys, err := exitcli.ReadKeys(exitKeyFiles)
	if err != nil {
		return err
	}
	exit, err := tunnel.NewTURNExit(key, exitKeys, dial)
	if err != nil {
		return err
	}
	defer exit.Close()
	if *keyedOnly {
		if err := exit.RequireExitKey(); err != nil {
			return err
		}
	}
	for _, n := range []int{cfg.V2MaxSessions, cfg.V2MaxPathsSession, cfg.V2MaxPaths, cfg.V2MaxPathKB, cfg.V2SessionKB, cfg.V2EgressKB, cfg.V2ReportSec} {
		if n < 0 || n > 1<<20 {
			return errors.New("invalid turn-v2 limit")
		}
	}
	exit.SetV2Options(tunnel.TURNExitV2Options{MaxSessions: cfg.V2MaxSessions, MaxPathsPerSession: cfg.V2MaxPathsSession, MaxPaths: cfg.V2MaxPaths, MaxPathRateKB: cfg.V2MaxPathKB, SessionRateKB: cfg.V2SessionKB, EgressRateKB: cfg.V2EgressKB})
	conn, err := net.ListenPacket("udp", *listen)
	if err != nil {
		return err
	}
	defer conn.Close()
	buffers(conn)
	var v2conn net.PacketConn
	if cfg.V2Listen != "" {
		if v2conn, err = net.ListenPacket("udp", cfg.V2Listen); err != nil {
			return err
		}
		defer v2conn.Close()
		buffers(v2conn)
		go func() {
			if err := exit.ServeV2(v2conn); err != nil && !errors.Is(err, net.ErrClosed) {
				fmt.Fprintln(os.Stderr, "passage-turn-exit: v2 listener stopped:", err)
			}
		}()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if cfg.V2ReportSec > 0 {
		go report(ctx, exit, time.Duration(cfg.V2ReportSec)*time.Second, os.Stderr)
	}
	go func() { <-ctx.Done(); exit.Close(); conn.Close() }()
	line := func() string { return sessionsLine(exit.Sessions()) }
	go exitcli.Report(ctx, *reportEvery, os.Stderr, line)
	err = exit.Serve(conn)
	if *reportEvery > 0 {
		fmt.Fprintln(os.Stderr, line())
	}
	if errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

// report writes a status line every interval until ctx ends.
func report(ctx context.Context, exit *tunnel.TURNExit, every time.Duration, w io.Writer) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			fmt.Fprintln(w, statusLine(exit.V2Stats()))
		}
	}
}

// sessionsLine counts the sessions since the start, by protocol.
func sessionsLine(s tunnel.TURNExitSessions) string {
	return fmt.Sprintf("sessions turn-v1=%d turn-v2=%d turn-v2-keyed=%d", s.V1, s.V2, s.V2Keyed)
}

// statusLine formats the turn-v2 counts: live sessions and paths, sessions
// started, the most paths one session held, and the share of session time
// spent with each path count.
func statusLine(st tunnel.TURNExitV2Stats) string {
	d := st.Dist
	var total float64
	for _, v := range d.Secs {
		total += v
	}
	var b strings.Builder
	fmt.Fprintf(&b, "turn-v2 sessions=%d paths=%d started=%d peak_paths=%d path_time_s=%.0f", st.Sessions, st.Paths, d.Sessions, d.Peak, total)
	for i, name := range tunnel.TURNExitV2PathBuckets {
		pct := 0.0
		if total > 0 {
			pct = 100 * d.Secs[i] / total
		}
		fmt.Fprintf(&b, " paths_%s=%.0fs(%.0f%%)", name, d.Secs[i], pct)
	}
	return b.String()
}

// buffers makes room for bursts of ~1 KB packets from many clients (the
// kernel caps this).
func buffers(conn net.PacketConn) {
	if uc, ok := conn.(*net.UDPConn); ok {
		uc.SetReadBuffer(4 << 20)
		uc.SetWriteBuffer(4 << 20)
	}
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "passage-turn-exit:", err)
		os.Exit(1)
	}
}
