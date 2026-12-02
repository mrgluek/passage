package main

import (
	"slices"
	"testing"
)

func TestLastTextSetsOncePerDistinctText(t *testing.T) {
	var l lastText
	var got []string
	set := func(s string) { got = append(got, s) }
	for i := 0; i < 100; i++ {
		l.apply("a", set)
	}
	l.apply("b", set)
	for i := 0; i < 100; i++ {
		l.apply("b", set)
	}
	l.apply("a", set)
	l.apply("", set)
	l.apply("", set)
	want := []string{"a", "b", "a", ""}
	if len(got) != len(want) {
		t.Fatalf("calls = %q, want %q", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("calls = %q, want %q", got, want)
		}
	}
}

func TestLastTextFirstEmptyIsSet(t *testing.T) {
	var l lastText
	n := 0
	l.apply("", func(string) { n++ })
	l.apply("", func(string) { n++ })
	if n != 1 {
		t.Fatalf("calls = %d, want 1", n)
	}
}

func TestTrayTextsSetTooltipOnceAndKeepStatusCurrent(t *testing.T) {
	var tips, status, titles []string
	x := trayTexts{
		setTooltip: func(s string) { tips = append(tips, s) },
		setStatus:  func(s string) { status = append(status, s) },
		setTitle:   func(s string) { titles = append(titles, s) },
	}
	for i := 0; i < 200; i++ {
		x.apply("Passage: working\nTg: via a")
	}
	x.apply("Passage: working\nTg: via b")
	for i := 0; i < 200; i++ {
		x.apply("Passage: working\nTg: via b")
	}
	if len(tips) != 1 || tips[0] != "Passage" {
		t.Fatalf("tooltip calls = %q", tips)
	}
	if want := []string{"Passage: working / Tg: via a", "Passage: working / Tg: via b"}; !slices.Equal(status, want) {
		t.Fatalf("status line calls = %q, want %q", status, want)
	}
	if want := []string{"Passage: working"}; !slices.Equal(titles, want) {
		t.Fatalf("title calls = %q, want %q", titles, want)
	}
	// A rebuilt menu has a new item: the line is set again.
	x.menuRebuilt()
	x.apply("Passage: working\nTg: via b")
	if len(status) != 3 || len(tips) != 1 {
		t.Fatalf("after a rebuild: status %q, tooltip %q", status, tips)
	}
}
