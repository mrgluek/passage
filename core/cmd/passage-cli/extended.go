package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/mrgluek/passage/core/internal/statustext"
	"github.com/mrgluek/passage/core/tunnel"
)

// extendedAvailable says in one line when -extended has nothing to download;
// the usual test runs then.
func extendedAvailable(t *tunnel.Tunnel, words io.Writer) bool {
	if t.ExtendedAvailable() {
		return true
	}
	fmt.Fprintln(words, "passage-cli: the extended test is not available: no subscription gives test sources")
	return false
}

// runExtended is -test -extended: the result goes to out as JSON; progress and
// the ladder in words go to words. An interrupt stops it with what it has.
func runExtended(t *tunnel.Tunnel, text statustext.Tr, out, words io.Writer) error {
	// The cost is said before anything is downloaded.
	fmt.Fprintln(words, statustext.LadderInfo(text, t.LadderPlan()))
	run := tunnel.NewExtendedRun()
	interrupted := make(chan os.Signal, 1)
	signal.Notify(interrupted, os.Interrupt)
	defer signal.Stop(interrupted)
	done := make(chan tunnel.Diagnosis, 1)
	go func() { done <- run.Run(t) }()
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	said := ""
	for {
		select {
		case <-interrupted:
			signal.Stop(interrupted) // a second one ends the program
			run.Stop()
		case <-tick.C:
			if now := statustext.LadderProgressText(text, run.Progress()); now != said {
				said = now
				fmt.Fprintln(words, now)
			}
		case d := <-done:
			if lines := statustext.LadderLines(text, d); lines != nil {
				fmt.Fprintln(words, strings.Join(lines, "\n"))
			}
			enc := json.NewEncoder(out)
			enc.SetIndent("", "  ")
			return enc.Encode(d)
		}
	}
}
