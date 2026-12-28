// Command passage-http-exit serves encrypted streams behind an HTTPS reverse
// proxy. "passage-http-exit genkey <file>" makes its key.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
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
	Path    string            `json:"path"`
	Allowed []exitpolicy.Rule `json:"allowed"`
}

func run() error {
	if len(os.Args) > 1 && os.Args[1] == "genkey" {
		return exitcli.GenKey(os.Args[2:], os.Stdout)
	}
	configFile := flag.String("config", "", "private JSON configuration file")
	listen := flag.String("listen", "127.0.0.1:8080", "HTTP listen address behind the reverse proxy")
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
	exit, err := tunnel.NewHTTPExit(key, cfg.Path, exitKeys, dial)
	if err != nil {
		return err
	}
	defer exit.Close()
	if *keyedOnly {
		if err := exit.RequireExitKey(); err != nil {
			return err
		}
	}
	server := &http.Server{Addr: *listen, Handler: exit, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 8 << 10}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() { <-ctx.Done(); exit.Close(); server.Close() }()
	line := func() string { return sessionsLine(exit.Sessions()) }
	go exitcli.Report(ctx, *reportEvery, os.Stderr, line)
	err = server.ListenAndServe()
	if *reportEvery > 0 {
		fmt.Fprintln(os.Stderr, line())
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// sessionsLine counts the sessions since the start, by protocol.
func sessionsLine(s tunnel.HTTPExitSessions) string {
	return fmt.Sprintf("sessions http=%d http-keyed=%d", s.Plain, s.Keyed)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "passage-http-exit:", err)
		os.Exit(1)
	}
}
