package main

import (
	"strings"
	"testing"
)

func TestStatusDotRipple(t *testing.T) {
	for _, css := range []string{
		".dot.flow::after",
		"animation: dot-ripple 1.2s ease-out infinite",
		"@keyframes dot-ripple",
		"transform: scale(2.2); opacity: 0",
		".window-hidden .dot.flow::after, .hidden .dot.flow::after { animation: none; }",
		"@media (prefers-reduced-motion: reduce) { .dot.flow::after { animation: none; } }",
	} {
		if !strings.Contains(indexHTML, css) {
			t.Errorf("status dot CSS missing %q", css)
		}
	}
}

// Without test sources the window has no extended diagnostics switch.
func TestExtendedSwitchIsHiddenByDefault(t *testing.T) {
	for _, part := range []string{
		`<div class="ext hidden" id="extBlock">`,
		`setHidden("extBlock", !v.extended);`,
		`$("extended").checked = false;`,
		`renderExtended(v);`,
		// The cost is said before the download starts.
		`await modal(t("ext_switch"), last.extended_confirm, t("ext_start"), t("cancel"))`,
	} {
		if !strings.Contains(indexHTML, part) {
			t.Errorf("window misses %q", part)
		}
	}
}
