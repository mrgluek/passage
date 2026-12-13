//go:build irohlab

package tunnel

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	links "github.com/mrgluek/passage-link/link"
)

// TestIrohLab runs a direct route with the real helper against a lab exit
// (a SOCKS5 server behind dumbpipe listen-tcp). Not part of the normal tests.
func TestIrohLab(t *testing.T) {
	irohDirectTrial, irohRelayOnlyFor = 20*time.Second, 60*time.Second
	start := time.Now()
	logf := func(format string, a ...any) {
		fmt.Printf("%6.1fs %s\n", time.Since(start).Seconds(), fmt.Sprintf(format, a...))
	}
	route := links.Route{ID: "lab", Type: "iroh", Direct: true, Params: map[string]any{
		"ticket": os.Getenv("LAB_TICKET"), "relay": os.Getenv("LAB_RELAY"),
		"socks": map[string]any{"username": "u", "password": "p"}}}
	client, err := newRoutePool(Config{PrivateDir: t.TempDir(), IrohBinary: os.Getenv("LAB_HELPER"), Routes: []links.Route{route}})
	if err != nil {
		t.Fatal(err)
	}
	p := client.(*routePool)
	p.log = newEventLog(20)
	defer p.Close()
	c := p.clients[0].(*irohClient)
	helpers := func() string {
		out, _ := exec.Command("sh", "-c", "pgrep -a dumbpipe | grep -o 'connect-unix.*--keepalive [0-9]*' | sed 's/--socket-path [^ ]* //; s/--relay [^ ]* //' ").Output()
		return strings.ReplaceAll(strings.TrimSpace(string(out)), "\n", " | ")
	}
	stats := func() string {
		b, _ := json.Marshal(p.states()[0].IrohPath)
		return string(b)
	}
	get := func(conn net.Conn, path string) {
		fmt.Fprintf(conn, "GET %s HTTP/1.0\r\nHost: x\r\n\r\n", path)
	}
	dial := func() net.Conn {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		conn, err := c.DialContext(ctx, "tcp", "127.0.0.1:8000")
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		return conn
	}
	small := func(what string) {
		conn := dial()
		began := time.Now()
		get(conn, "/small")
		n, err := io.Copy(io.Discard, conn)
		conn.Close()
		logf("%s: small GET %d bytes in %v err=%v", what, n, time.Since(began).Round(time.Millisecond), err)
	}
	small("first")
	// A long download read slowly (64 KB per 250 ms) on the first helper.
	long := dial()
	get(long, "/big")
	var read int64
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 64<<10)
		for {
			n, err := io.ReadFull(long, buf)
			read += int64(n)
			if err != nil {
				done <- err
				return
			}
			time.Sleep(250 * time.Millisecond)
		}
	}()
	logf("helpers: %s", helpers())
	logf("stats: %s", stats())
	time.Sleep(irohDirectTrial + 5*time.Second)
	logf("after the trial: events %v", p.log.last(5))
	logf("helpers: %s", helpers())
	logf("stats: %s", stats())
	small("after the trial")
	logf("helpers: %s", helpers())
	logf("long download so far %d bytes, still open: %v", read, len(done) == 0)
	time.Sleep(5 * time.Second)
	long.Close()
	err = <-done
	logf("long download closed by us after %d bytes (err=%v)", read, err)
	time.Sleep(3 * time.Second)
	logf("helpers: %s", helpers())
	busy := dial()
	defer busy.Close()
	time.Sleep(irohRelayOnlyFor)
	logf("after the relay-only phase: stats %s", stats())
	small("after the phase")
	logf("helpers: %s", helpers())
	logf("stats: %s", stats())
}
