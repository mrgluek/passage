package main

import "testing"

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
