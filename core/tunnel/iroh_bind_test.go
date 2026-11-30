//go:build !android && !windows

package tunnel

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	links "github.com/mrgluek/passage-link/link"
)

// A helper that cannot bind its port exits at once (and with status 0): the
// core starts it again on a new port.
func TestStartIrohRetriesWhenBindFails(t *testing.T) {
	irohTCP, irohBindWait = true, 300*time.Millisecond
	t.Cleanup(func() { irohTCP, irohBindWait = false, 2*time.Second })
	work := t.TempDir()
	runs := filepath.Join(work, "runs")
	helper := fakeHelper(t, `echo "$3" >> `+runs+`
[ "$(wc -l < `+runs+`)" -lt 3 ] && exit 0
exec sleep 30`)
	_, cleanup, err := startIroh(context.Background(), links.Route{}, helper, work, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	b, _ := os.ReadFile(runs)
	lines := strings.Fields(string(b))
	if len(lines) != 3 {
		t.Fatalf("helper started %d times: %q", len(lines), lines)
	}
	for i, a := range lines {
		if !strings.HasPrefix(a, "127.0.0.1:") {
			t.Fatalf("run %d address %q", i, a)
		}
	}
}

func TestStartIrohGivesUpWhenHelperKeepsExiting(t *testing.T) {
	irohTCP, irohBindWait, irohBindTries = true, 300*time.Millisecond, 2
	t.Cleanup(func() { irohTCP, irohBindWait, irohBindTries = false, 2*time.Second, 4 })
	work := t.TempDir()
	helper := fakeHelper(t, `exit 0`)
	if _, _, err := startIroh(context.Background(), links.Route{}, helper, work, nil); err != errIrohExited {
		t.Fatalf("err = %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(work, "iroh-*")); len(left) != 0 {
		t.Fatalf("directories left: %v", left)
	}
}
