//go:build !android && !windows

package tunnel

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	links "github.com/mrgluek/passage-link/link"
)

// The helper's path lines reach the route through its stderr.
func TestStartIrohReadsPathLines(t *testing.T) {
	helper := fakeHelper(t, `echo "Warning: Failed to connect to the home relay" >&2
echo "passage-iroh path relay" >&2
echo "passage-iroh path direct" >&2
exec sleep 30`)
	var mu sync.Mutex
	var got []string
	_, cleanup, err := startIroh(context.Background(), links.Route{Direct: true}, helper, t.TempDir(), nil, func(kind string) {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, kind)
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		mu.Lock()
		done := slices.Equal(got, []string{"relay", "direct"})
		mu.Unlock()
		if done {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("got %q", got)
		}
	}
}
