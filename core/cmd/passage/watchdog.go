package main

import (
	bytebuf "bytes"
	"fmt"
	"os"
	"runtime/pprof"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	stallLimit = 30 * time.Second
	stallName  = "passage-stall.txt"
	stallMax   = 96 << 10 // bytes of stacks kept
	// quitWaitLimit bounds how long quitting waits for the app to stop.
	quitWaitLimit = 15 * time.Second
)

// stallGuard writes every goroutine's stack to a file when a guarded step
// runs longer than limit, so a stuck lock can be found afterwards.
type stallGuard struct {
	limit time.Duration
	path  string
	note  func(format string, args ...any)

	mu   sync.Mutex
	last time.Time
}

// watch starts timing a step; call the result when it ends.
func (g *stallGuard) watch(what string) (end func()) {
	if g == nil || g.limit <= 0 {
		return func() {}
	}
	t := time.AfterFunc(g.limit, func() { g.dump(what) })
	return func() { t.Stop() }
}

// dump runs once per stall: guarded steps that nest fire together.
func (g *stallGuard) dump(what string) {
	g.mu.Lock()
	if !g.last.IsZero() && time.Since(g.last) < g.limit {
		g.mu.Unlock()
		return
	}
	g.last = time.Now()
	g.mu.Unlock()
	var buf bytebuf.Buffer
	fmt.Fprintf(&buf, "%s: %s ran longer than %s\n\n", time.Now().UTC().Format(time.RFC3339), what, g.limit)
	var stacks bytebuf.Buffer
	pprof.Lookup("goroutine").WriteTo(&stacks, 2)
	waiter := longestLockWait(stacks.String())
	if waiter != "" {
		fmt.Fprintf(&buf, "longest lock wait: %s\n\n", waiter)
	}
	buf.Write(stacks.Bytes())
	out := buf.Bytes()
	if len(out) > stallMax {
		out = append(out[:stallMax:stallMax], "\n[cut]\n"...)
	}
	msg := fmt.Sprintf("stall: %s over %s, stacks in %s", what, g.limit, stallName)
	if waiter != "" {
		msg += "; longest lock wait: " + waiter
	}
	if err := os.WriteFile(g.path, out, 0600); err != nil {
		msg = fmt.Sprintf("stall: %s over %s, stacks not saved", what, g.limit)
	}
	if g.note != nil {
		g.note("%s", msg)
	}
}

// waitDone waits for done, at most limit; false means it timed out.
func waitDone(done <-chan struct{}, limit time.Duration) bool {
	select {
	case <-done:
		return true
	case <-time.After(limit):
		return false
	}
}

// longestLockWait names the caller of the goroutine that has waited longest
// on a mutex in a goroutine dump (debug=2), or "" when none waits.
func longestLockWait(dump string) string {
	best, bestMin := "", -1
	for _, block := range strings.Split(dump, "\n\n") {
		lines := strings.Split(strings.TrimSpace(block), "\n")
		if len(lines) < 2 || !strings.Contains(lines[0], "Mutex.Lock") && !strings.Contains(lines[0], "Mutex.RLock") {
			continue
		}
		minutes := 0
		if i := strings.LastIndex(lines[0], ", "); i >= 0 {
			minutes, _ = strconv.Atoi(strings.Fields(lines[0][i+2:])[0])
		}
		if minutes <= bestMin {
			continue
		}
		for i := 1; i+1 < len(lines); i += 2 {
			fn := lines[i]
			if strings.HasPrefix(fn, "sync.") || strings.HasPrefix(fn, "internal/sync.") {
				continue
			}
			loc := strings.TrimSpace(lines[i+1])
			if j := strings.LastIndex(loc, " +0x"); j >= 0 {
				loc = loc[:j]
			}
			if j := strings.LastIndex(loc, "/"); j >= 0 {
				loc = loc[j+1:]
			}
			if k := strings.LastIndex(fn, "("); k > 0 {
				fn = fn[:k]
			}
			best, bestMin = fmt.Sprintf("%s %s (%d min)", fn, loc, minutes), minutes
			break
		}
	}
	return best
}
