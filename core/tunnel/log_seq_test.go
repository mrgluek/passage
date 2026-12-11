package tunnel

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestEventsSharingATimestampGetOrderedNumbers(t *testing.T) {
	at := time.Unix(1_800_000_000, 0)
	l := newEventLog(3, func() time.Time { return at })
	for i := 0; i < 5; i++ { // wraps the ring
		l.add("event %d", i)
	}
	got := l.last(3)
	for i, e := range got {
		if want := uint64(i + 3); e.Seq != want {
			t.Fatalf("event %d has Seq %d, want %d", i, e.Seq, want)
		}
	}
}

func TestEventSeqIsOptionalInJSON(t *testing.T) {
	old, _ := json.Marshal(Event{Time: time.Unix(1, 0), Msg: "x"})
	if strings.Contains(string(old), "seq") {
		t.Fatalf("unnumbered event writes seq: %s", old)
	}
	var e Event
	if err := json.Unmarshal([]byte(`{"t":"2026-01-01T00:00:00Z","msg":"x"}`), &e); err != nil || e.Seq != 0 {
		t.Fatalf("old report did not parse: %v %+v", err, e)
	}
}
