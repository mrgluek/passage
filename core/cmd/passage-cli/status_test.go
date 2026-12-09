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
	line := string(statusJSON(status))
	if !strings.Contains(line, `"last_conn":"2026-01-01T00:00:00Z"`) || !strings.Contains(line, `"last_conn_result":{"outcome":"ok","route":"direct"}`) {
		t.Fatal(line)
	}
}

func TestStatusWithoutConnectionEvidence(t *testing.T) {
	status := tunnel.Status{Groups: map[string]tunnel.GroupStatus{"relay.example.org": {Route: "direct", State: "unknown", Targets: []string{}}}}
	line := string(statusJSON(status))
	want := `{"active":null,"groups":{"relay.example.org":{"route":"direct","state":"unknown","targets":[]}},"route":"","state":"","stats":null}`
	if line != want {
		t.Fatalf("got %s, want %s", line, want)
	}
}

func TestNewEventsKeepsEventsWithTheSameTimestamp(t *testing.T) {
	at := time.Unix(1_800_000_000, 0)
	events := []tunnel.Event{{Time: at, Msg: "a", Seq: 1}, {Time: at, Msg: "b", Seq: 2}, {Time: at, Msg: "c", Seq: 3}}
	fresh, seen := newEvents(events[:1], 0)
	if len(fresh) != 1 || seen != 1 {
		t.Fatalf("first pass: %v %d", fresh, seen)
	}
	fresh, seen = newEvents(events, seen)
	if len(fresh) != 2 || fresh[0].Msg != "b" || fresh[1].Msg != "c" || seen != 3 {
		t.Fatalf("second pass dropped events with an equal time: %v %d", fresh, seen)
	}
	if fresh, _ = newEvents(events, seen); len(fresh) != 0 {
		t.Fatalf("repeated: %v", fresh)
	}
}
