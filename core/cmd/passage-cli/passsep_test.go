package main

import "testing"

func TestCheckPassSeparator(t *testing.T) {
	for _, tc := range []struct {
		sep, mode, my string
		ok            bool
	}{
		{"", "auto", "", true},
		{"_", "my", "127.0.0.1:9050", true},
		{"_", "my", "", false},
		{"_", "auto", "127.0.0.1:9050", false},
		{"_", "always", "127.0.0.1:9050", false},
	} {
		if err := checkPassSeparator(tc.sep, tc.mode, tc.my); (err == nil) != tc.ok {
			t.Errorf("%+v: %v", tc, err)
		}
	}
}
