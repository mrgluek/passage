package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/mrgluek/passage/core/internal/statustext"
	"github.com/mrgluek/passage/core/tunnel"
)

// stdout stays JSON; the note is in it and in words.
func TestRunExtended(t *testing.T) {
	router, err := tunnel.Start(tunnel.Config{Mode: tunnel.ModeOff})
	if err != nil {
		t.Fatal(err)
	}
	defer router.Close()
	var out, words bytes.Buffer
	if err := runExtended(router, statustext.CLITable("en"), &out, &words); err != nil {
		t.Fatal(err)
	}
	var d tunnel.Diagnosis
	if err := json.Unmarshal(out.Bytes(), &d); err != nil || d.LadderNote != tunnel.LadderNotConfigured {
		t.Fatalf("%v %q", err, d.LadderNote)
	}
	if !strings.Contains(words.String(), "Not set up") {
		t.Fatal(words.String())
	}
}
