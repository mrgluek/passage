package main

import (
	"testing"

	"github.com/mrgluek/passage/core/tunnel"
)

func TestSessionsLine(t *testing.T) {
	got := sessionsLine(tunnel.HTTPExitSessions{Plain: 1, Keyed: 2})
	if got != "sessions http=1 http-keyed=2" {
		t.Fatalf("%q", got)
	}
}
