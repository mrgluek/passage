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

// A new language reaches the header without leaving Settings.
func TestLanguageSwitchRenamesHeader(t *testing.T) {
	_, after, ok := strings.Cut(indexHTML, "function renderLang() {")
	body, _, _ := strings.Cut(after, "\n}")
	if !ok || !strings.Contains(body, `$("title").textContent = t("settings");`) {
		t.Error("the header is not renamed on a language switch")
	}
}

// The update buttons keep a gap in every window, and instructions for an
// update by hand are not repeated as an error.
func TestUpdateCards(t *testing.T) {
	for _, part := range []string{
		"#updateSettings > div { display: flex; flex-wrap: wrap; column-gap: 8px; }",
		// The second switch depends on the first and keeps its saved value.
		`const box = $("autoInstall"), usable = autoInstallState === "ok" && $("autoUpdate").checked;`,
		`box.checked = usable && autoInstall;`,
		`setHidden("autoInstallRow", !autoInstallState);`,
		`"installing", "manual"].includes(u.state)`,
		`else if (u.state === "manual") status.textContent = u.error;`,
		`reason.textContent = u.state === "manual" ? ""`,
	} {
		if !strings.Contains(indexHTML, part) {
			t.Errorf("window misses %q", part)
		}
	}
}
