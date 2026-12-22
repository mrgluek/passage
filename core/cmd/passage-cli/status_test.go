package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/mrgluek/passage/core/tunnel"
)

func TestStatusConnectionEvidence(t *testing.T) {
	var status tunnel.Status
	err := json.Unmarshal([]byte(`{"groups":{"relay.example.org":{"route":"direct","state":"direct","targets":[],"last_conn":"2026-01-01T00:00:00Z","last_conn_result":{"outcome":"ok","route":"direct"}}}}`), &status)
	if err != nil {
		t.Fatal(err)
	}
	line := string(statusJSON(status, 0))
	if !strings.Contains(line, `"last_conn":"2026-01-01T00:00:00Z"`) || !strings.Contains(line, `"last_conn_result":{"outcome":"ok","route":"direct"}`) {
		t.Fatal(line)
	}
}

func TestStatusWithoutConnectionEvidence(t *testing.T) {
	status := tunnel.Status{Groups: map[string]tunnel.GroupStatus{"relay.example.org": {Route: "direct", State: "unknown", Targets: []string{}}}}
	line := string(statusJSON(status, 0))
	want := `{"active":null,"groups":{"relay.example.org":{"route":"direct","state":"unknown","targets":[]}},"route":"","state":"","stats":null}`
	if line != want {
		t.Fatalf("got %s, want %s", line, want)
	}
}

func TestEventCursorKeepsEventsWithTheSameTimestamp(t *testing.T) {
	at := time.Unix(1_800_000_000, 0)
	events := []tunnel.Event{{Time: at, Msg: "a", Seq: 1}, {Time: at, Msg: "b", Seq: 2}, {Time: at, Msg: "c", Seq: 3}}
	var c eventCursor
	if fresh := c.fresh(events[:1]); len(fresh) != 1 {
		t.Fatalf("first pass: %v", fresh)
	}
	fresh := c.fresh(events)
	if len(fresh) != 2 || fresh[0].Msg != "b" || fresh[1].Msg != "c" {
		t.Fatalf("second pass dropped events with an equal time: %v", fresh)
	}
	if fresh = c.fresh(events); len(fresh) != 0 {
		t.Fatalf("repeated: %v", fresh)
	}
}

// A restarted tunnel numbers its events from 1 again; after reset they show.
func TestEventCursorAfterATunnelRestart(t *testing.T) {
	at := time.Unix(1_800_000_000, 0)
	var c eventCursor
	c.fresh([]tunnel.Event{{Time: at, Msg: "old 1", Seq: 1}, {Time: at, Msg: "old 2", Seq: 2}, {Time: at, Msg: "old 3", Seq: 3}})
	restarted := []tunnel.Event{{Time: at, Msg: "new 1", Seq: 1}, {Time: at, Msg: "new 2", Seq: 2}}
	if got := c.fresh(restarted); len(got) != 0 {
		t.Fatalf("without a reset the cursor should still hide them: %v", got)
	}
	c.reset()
	if got := c.fresh(restarted); len(got) != 2 {
		t.Fatalf("new tunnel's events not shown after reset: %v", got)
	}
}
