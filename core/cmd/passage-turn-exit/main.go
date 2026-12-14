// Command passage-turn-exit serves encrypted streams over UDP, for turn-v1
// and turn-v2 clients on the same port and key.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/mrgluek/passage/core/internal/exitpolicy"
	"github.com/mrgluek/passage/core/tunnel"
)

type config struct {
	Key     string            `json:"key"`
	Allowed []exitpolicy.Rule `json:"allowed"`
	// V2RateKB paces what a cloaked turn-v2 session receives, in KB/s; 0 means 200.
	V2RateKB int `json:"v2_rate_kb,omitempty"`
}

func run() error {
	configFile := flag.String("config", "", "private JSON configuration file")
	listen := flag.String("listen", "0.0.0.0:34780", "UDP listen address")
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
	exit, err := tunnel.NewTURNExit(key, dial)
	if err != nil {
		return err
	}
	defer exit.Close()
	if cfg.V2RateKB < 0 || cfg.V2RateKB > 1024 {
		return errors.New("invalid v2_rate_kb")
	}
	exit.SetV2RateKB(cfg.V2RateKB)
	conn, err := net.ListenPacket("udp", *listen)
	if err != nil {
		return err
	}
	defer conn.Close()
	if uc, ok := conn.(*net.UDPConn); ok { // many clients at ~1 KB packets: room for bursts (the kernel caps this)
		uc.SetReadBuffer(4 << 20)
		uc.SetWriteBuffer(4 << 20)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() { <-ctx.Done(); exit.Close(); conn.Close() }()
	err = exit.Serve(conn)
	if errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "passage-turn-exit:", err)
		os.Exit(1)
	}
}
