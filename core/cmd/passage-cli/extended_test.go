package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/mrgluek/passage/core/internal/statustext"
	"github.com/mrgluek/passage/core/tunnel"
)

func TestExtendedNeedsSources(t *testing.T) {
	router, err := tunnel.Start(tunnel.Config{Mode: tunnel.ModeOff})
	if err != nil {
		t.Fatal(err)
	}
	defer router.Close()
	var words bytes.Buffer
	if extendedAvailable(router, &words) || strings.Count(words.String(), "\n") != 1 || !strings.Contains(words.String(), "not available") {
		t.Fatalf("%q", words.String())
	}
}

// With a source (-ladder-url here) stdout stays JSON; the cost and the ladder
// are in words on stderr, without the address.
func TestRunExtended(t *testing.T) {
	router, err := tunnel.Start(tunnel.Config{Mode: tunnel.ModeOff, LadderURL: "https://127.0.0.1:1/hidden-path"})
	if err != nil {
		t.Fatal(err)
	}
	defer router.Close()
	var out, words bytes.Buffer
	if !extendedAvailable(router, &words) || words.Len() != 0 {
		t.Fatalf("%q", words.String())
	}
	if err := runExtended(router, statustext.CLITable("en"), &out, &words); err != nil {
		t.Fatal(err)
	}
	var d tunnel.Diagnosis
	if err := json.Unmarshal(out.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(words.String(), "After the usual test") || !strings.Contains(words.String(), "up to about 8 MB") ||
		!strings.Contains(words.String(), "Direct, source own: nothing passed; 64 KB failed: connection refused") {
		t.Fatal(words.String())
	}
	if all := out.String() + words.String(); strings.Contains(all, "hidden-path") {
		t.Fatal(all)
	}
}
