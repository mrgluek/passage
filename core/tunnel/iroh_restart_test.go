package tunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func TestIrohRestartFailures(t *testing.T) {
	for _, tc := range []struct {
		name     string
		results  []error
		restarts int
	}{
		{"timeouts", []error{context.DeadlineExceeded, context.DeadlineExceeded, context.DeadlineExceeded}, 1},
		{"transport", []error{io.ErrUnexpectedEOF, io.ErrUnexpectedEOF, io.ErrUnexpectedEOF}, 1},
		{"refusals", []error{errDestinationRefused, errDestinationUnreachable, errDestinationRefused}, 0},
		{"refusal preserves count", []error{context.DeadlineExceeded, errDestinationRefused, context.DeadlineExceeded, errDestinationUnreachable, context.DeadlineExceeded}, 1},
		{"success clears count", []error{context.DeadlineExceeded, context.DeadlineExceeded, nil, context.DeadlineExceeded, context.DeadlineExceeded}, 0},
		{"canceled", []error{context.Canceled, context.Canceled, context.Canceled}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Unix(1000, 0)
			log := newEventLog(10)
			starts, stops, index := 0, 0, 0
			c := &irohClient{dir: t.TempDir(), now: func() time.Time { return now }, onRestart: func(at time.Time) {
				log.addAt(at, "%s", historyLine(historyTransition{prefix: "restarted", unit: "iroh helper", reason: "no answer"}))
			}}
			defer c.Close()
			c.start = func(life context.Context) (dialFunc, func(), error) {
				starts++
				done := make(chan struct{})
				go func() { defer close(done); <-life.Done() }()
				return func(ctx context.Context, _, _ string) (net.Conn, error) {
					err := tc.results[index]
					index++
					if errors.Is(err, context.DeadlineExceeded) {
						<-ctx.Done()
					}
					if err != nil {
						return nil, err
					}
					a, b := net.Pipe()
					b.Close()
					return a, nil
				}, func() { <-done; stops++ }, nil
			}
			for range tc.results {
				ctx, cancel := context.WithDeadline(context.Background(), time.Unix(1, 0))
				conn, _ := c.DialContext(ctx, "tcp", "example.org:443")
				cancel()
				if conn != nil {
					conn.Close()
				}
			}
			events := log.last(10)
			if stops != tc.restarts || len(events) != tc.restarts {
				t.Fatalf("stops=%d history=%v", stops, events)
			}
			for _, event := range events {
				if event.Msg != "restarted: iroh helper (no answer)" || !event.Time.Equal(now) {
					t.Fatalf("event=%+v", event)
				}
			}
			c.Close()
			c.Close()
			if starts != stops {
				t.Fatalf("helpers started=%d stopped=%d", starts, stops)
			}
		})
	}
}

func TestIrohRestartLimitAndRecovery(t *testing.T) {
	now := time.Unix(1000, 0)
	starts, stops := 0, 0
	fail := true
	c := &irohClient{dir: t.TempDir(), now: func() time.Time { return now }}
	c.start = func(context.Context) (dialFunc, func(), error) {
		starts++
		return func(context.Context, string, string) (net.Conn, error) {
			if fail {
				return nil, context.DeadlineExceeded
			}
			a, b := net.Pipe()
			b.Close()
			return a, nil
		}, func() { stops++ }, nil
	}
	defer c.Close()
	dial := func(n int) {
		t.Helper()
		for range n {
			c.DialContext(context.Background(), "tcp", "example.org:443")
		}
	}
	dial(3)
	if starts != 1 || stops != 1 {
		t.Fatalf("first restart: starts=%d stops=%d", starts, stops)
	}
	dial(6)
	now = now.Add(5*time.Minute - time.Nanosecond)
	dial(1)
	if starts != 2 || stops != 1 {
		t.Fatalf("rate limit: starts=%d stops=%d", starts, stops)
	}
	now = now.Add(time.Nanosecond)
	dial(1)
	if stops != 2 {
		t.Fatalf("second restart: stops=%d", stops)
	}
	fail = false
	conn, err := c.DialContext(context.Background(), "tcp", "example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if starts != 3 || !c.Established() || c.failures != 0 {
		t.Fatalf("recovery: starts=%d ready=%v failures=%d", starts, c.Established(), c.failures)
	}
	c.Close()
	if starts != stops {
		t.Fatalf("helpers started=%d stopped=%d", starts, stops)
	}
}

func TestIrohOldGenerationCannotRestartHelper(t *testing.T) {
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	starts, stops := 0, 0
	c := &irohClient{dir: t.TempDir()}
	c.start = func(context.Context) (dialFunc, func(), error) {
		starts++
		generation := starts
		return func(_ context.Context, _, address string) (net.Conn, error) {
			if generation == 1 && address == "old.example.org:443" {
				close(entered)
				<-release
				return nil, errIrohExited
			}
			if generation == 1 {
				return nil, context.DeadlineExceeded
			}
			a, b := net.Pipe()
			b.Close()
			return a, nil
		}, func() { stops++ }, nil
	}
	defer c.Close()
	go func() { defer close(done); c.DialContext(context.Background(), "tcp", "old.example.org:443") }()
	<-entered
	for range 3 {
		c.DialContext(context.Background(), "tcp", "example.org:443")
	}
	conn, err := c.DialContext(context.Background(), "tcp", "example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	close(release)
	<-done
	if starts != 2 || stops != 1 || !c.Established() {
		t.Fatalf("old generation changed helper: starts=%d stops=%d ready=%v", starts, stops, c.Established())
	}
	c.Close()
	if stops != starts {
		t.Fatalf("helpers started=%d stopped=%d", starts, stops)
	}
}

func TestNetworkTestDialsDoNotRestartTheHelper(t *testing.T) {
	now := time.Unix(1000, 0)
	restarts, stops := 0, 0
	c := &irohClient{dir: t.TempDir(), now: func() time.Time { return now }, onRestart: func(time.Time) { restarts++ }}
	defer c.Close()
	c.start = func(life context.Context) (dialFunc, func(), error) {
		done := make(chan struct{})
		go func() { defer close(done); <-life.Done() }()
		return func(context.Context, string, string) (net.Conn, error) {
			return nil, io.ErrUnexpectedEOF
		}, func() { <-done; stops++ }, nil
	}
	for range 6 {
		c.testDial(context.Background(), "tcp", "example.org:443")
	}
	if restarts != 0 || stops != 0 {
		t.Fatalf("network test dials restarted the helper: restarts=%d stops=%d", restarts, stops)
	}
	// They also leave no count behind: two real failures stay below the limit.
	for range 2 {
		c.DialContext(context.Background(), "tcp", "example.org:443")
	}
	if restarts != 0 {
		t.Fatal("test dials were counted")
	}
	c.DialContext(context.Background(), "tcp", "example.org:443")
	if restarts != 1 {
		t.Fatalf("three real failures: restarts=%d, want 1", restarts)
	}
}

func TestNetworkTestDialsDoNotChangeTheHelperState(t *testing.T) {
	now := time.Unix(1000, 0)
	restarts := 0
	fail, testFail := true, true
	c := &irohClient{dir: t.TempDir(), now: func() time.Time { return now }, onRestart: func(time.Time) { restarts++ }}
	defer c.Close()
	c.start = func(life context.Context) (dialFunc, func(), error) {
		done := make(chan struct{})
		go func() { defer close(done); <-life.Done() }()
		return func(ctx context.Context, _, address string) (net.Conn, error) {
			if address == "test:1" && !testFail || address != "test:1" && !fail {
				a, b := net.Pipe()
				b.Close()
				return a, nil
			}
			return nil, io.ErrUnexpectedEOF
		}, func() { <-done }, nil
	}
	// A real success marks the route up.
	fail = false
	if conn, err := c.DialContext(context.Background(), "tcp", "real:1"); err != nil {
		t.Fatal(err)
	} else {
		conn.Close()
	}
	if !c.Established() {
		t.Fatal("a real dial did not mark the route up")
	}
	// A failed test dial must not mark it down.
	c.testDial(context.Background(), "tcp", "test:1")
	if !c.Established() {
		t.Fatal("a failed network test dial marked the route down")
	}
	// Two real failures, a successful test dial in between, one more real failure: the test must not
	// have cleared the count, so the third failure restarts the helper.
	fail = true
	c.DialContext(context.Background(), "tcp", "real:1")
	c.DialContext(context.Background(), "tcp", "real:1")
	testFail = false
	if conn, err := c.testDial(context.Background(), "tcp", "test:1"); err == nil {
		conn.Close()
	}
	c.DialContext(context.Background(), "tcp", "real:1")
	if restarts != 1 {
		t.Fatalf("restarts = %d, want 1: a successful network test dial cleared the real failures", restarts)
	}
}

func TestIrohRestartBudget(t *testing.T) {
	now := time.Unix(1000, 0)
	restarts := 0
	c := &irohClient{dir: t.TempDir(), now: func() time.Time { return now }, onRestart: func(time.Time) { restarts++ }}
	defer c.Close()
	c.start = func(life context.Context) (dialFunc, func(), error) {
		done := make(chan struct{})
		go func() { defer close(done); <-life.Done() }()
		return func(context.Context, string, string) (net.Conn, error) {
			return nil, io.ErrUnexpectedEOF
		}, func() { <-done }, nil
	}
	// A failing helper, every 6 minutes for 2 hours.
	for range 20 {
		for range 3 {
			c.DialContext(context.Background(), "tcp", "example.org:443")
		}
		now = now.Add(6 * time.Minute)
	}
	if restarts != 12 {
		t.Fatalf("restarts=%d, want 12 (3 per 30 minutes over 2 hours; 20 without the budget)", restarts)
	}
}

// Site dials for browsers are quiet: their timeouts neither mark the iroh
// route down nor restart the helper that the apps' connections use.
func TestIrohQuietSiteDialsDoNotRestart(t *testing.T) {
	now := time.Unix(1000, 0)
	restarts, stops := 0, 0
	c := &irohClient{dir: t.TempDir(), now: func() time.Time { return now }, onRestart: func(time.Time) { restarts++ }}
	defer c.Close()
	c.start = func(life context.Context) (dialFunc, func(), error) {
		done := make(chan struct{})
		go func() { defer close(done); <-life.Done() }()
		return func(ctx context.Context, _, _ string) (net.Conn, error) {
			<-ctx.Done()
			return nil, context.DeadlineExceeded
		}, func() { <-done; stops++ }, nil
	}
	c.ready.Store(true)
	for range 5 {
		ctx, cancel := context.WithDeadline(context.WithValue(context.Background(), quietDialKey{}, true), time.Unix(1, 0))
		c.DialContext(ctx, "tcp", "example.org:443")
		cancel()
	}
	c.mu.Lock()
	failures := c.failures
	c.mu.Unlock()
	if restarts != 0 || stops != 0 || failures != 0 || !c.ready.Load() {
		t.Fatalf("restarts %d, stops %d, failures %d, ready %v", restarts, stops, failures, c.ready.Load())
	}
}

func TestIrohCloseDoesNotWaitForStart(t *testing.T) {
	entered := make(chan struct{})
	c := &irohClient{dir: t.TempDir()}
	c.start = func(ctx context.Context) (dialFunc, func(), error) {
		close(entered)
		<-ctx.Done()
		return nil, nil, ctx.Err()
	}
	dialed := make(chan error, 1)
	go func() {
		_, err := c.DialContext(context.Background(), "tcp", "example.org:443")
		dialed <- err
	}()
	<-entered
	closed := make(chan struct{})
	go func() { c.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close waited for the helper start")
	}
	if err := <-dialed; err == nil {
		t.Fatal("dial succeeded")
	}
}

// A dial that finishes after the helper was stopped must not hand out the raw
// connection as a success.
func TestIrohDialAfterCloseReturnsAnError(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	c := &irohClient{dir: t.TempDir()}
	peer := make(chan net.Conn, 1)
	c.start = func(context.Context) (dialFunc, func(), error) {
		return func(context.Context, string, string) (net.Conn, error) {
			close(entered)
			<-release
			a, b := net.Pipe()
			peer <- b
			return a, nil
		}, func() {}, nil
	}
	type result struct {
		conn net.Conn
		err  error
	}
	got := make(chan result, 1)
	go func() {
		conn, err := c.DialContext(context.Background(), "tcp", "example.org:443")
		got <- result{conn, err}
	}()
	<-entered
	c.Close()
	close(release)
	r := <-got
	if r.err == nil || r.conn != nil {
		t.Fatalf("dial after Close returned %v, %v", r.conn, r.err)
	}
	b := <-peer
	defer b.Close()
	b.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := b.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("the raw connection was not closed: %v", err)
	}
}
