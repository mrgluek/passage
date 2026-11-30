package main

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
