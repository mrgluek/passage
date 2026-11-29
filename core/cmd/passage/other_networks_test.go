package main

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/mrgluek/passage/core/tunnel"
)

func TestOtherNetworksTextHasNoAddresses(t *testing.T) {
	for lang, table := range texts {
		for _, key := range []string{"other_title", "other_row", "other_more", "other_local_title"} {
			if table[key] == "" {
				t.Errorf("%s: %s is missing", lang, key)
			}
		}
	}
	tx := tr(texts["en"])
	sum := &tunnel.OtherSummary{More: 7}
	for i := 0; i < 20; i++ {
		sum.Networks = append(sum.Networks, tunnel.OtherNet{Net: fmt.Sprintf("198.51.%d.0/24", i), Port: 443})
	}
	lines := otherNetworkLines(tx, sum)
	if len(lines) != 22 || !strings.Contains(lines[21], "7 more networks") {
		t.Fatalf("lines = %d: %v", len(lines), lines)
	}
	if !strings.Contains(lines[1], "198.51.0.0/24 port 443") {
		t.Errorf("row: %q", lines[1])
	}
	full := fullStatus(tx, tunnel.Status{OtherNetworks: sum})
	if !strings.Contains(full, "198.51.0.0/24") || strings.Contains(full, "198.51.0.1") {
		t.Errorf("status text: %s", full)
	}
	if otherNetworkLines(tx, nil) != nil {
		t.Error("lines without a summary")
	}
}

func TestOtherLocalShowsFullAddresses(t *testing.T) {
	tx := tr(texts["en"])
	rows := []tunnel.OtherAddr{{Addr: "192.0.2.45", Port: 443}, {Addr: "2001:db8:7:1::5", Port: 5222}}
	rows[0].OK, rows[0].Stalled, rows[0].Last = 3, 2, time.Now()
	text := otherLocal(tx, rows)
	for _, want := range []string{"192.0.2.45 port 443: ok 3, no reply 2", "2001:db8:7:1::5 port 5222"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in %q", want, text)
		}
	}
	if otherLocal(tx, nil) != "" {
		t.Error("text for no addresses")
	}
	if !strings.Contains(indexHTML, "v.local_other") {
		t.Error("the window does not show local_other")
	}
}
