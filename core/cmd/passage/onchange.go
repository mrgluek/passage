package main

import "strings"

// lastText calls set only when the text differs from the previous call.
// Setting a tray tooltip or a window title again with the same text is not
// free: on macOS it can leave a stale tooltip behind.
type lastText struct {
	text string
	done bool
}

func (l *lastText) apply(text string, set func(string)) {
	if l.done && l.text == text {
		return
	}
	l.text, l.done = text, true
	set(text)
}

// macTooltip is the constant tray tooltip on macOS. A changing tooltip left a
// stale one behind, so the status text is the first line of the tray menu.
const macTooltip = "Passage"

// trayStatusLine is the tray status text as one menu line.
func trayStatusLine(tooltip string) string {
	return strings.ReplaceAll(tooltip, "\n", " / ")
}

// trayTexts keeps the macOS tray texts and sets each only when it changes: the
// tooltip once, the status line of the menu and the window title on change.
type trayTexts struct {
	tooltip, status, title          lastText
	setTooltip, setStatus, setTitle func(string)
}

func (x *trayTexts) apply(tooltip string) {
	x.tooltip.apply(macTooltip, x.setTooltip)
	x.status.apply(trayStatusLine(tooltip), x.setStatus)
	x.title.apply(strings.SplitN(tooltip, "\n", 2)[0], x.setTitle)
}

// menuRebuilt forgets the status line: the rebuilt menu has a new item.
func (x *trayTexts) menuRebuilt() { x.status = lastText{} }
