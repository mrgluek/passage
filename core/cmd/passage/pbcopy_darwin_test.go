//go:build darwin && cgo

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCopyTextUTF8Locale(t *testing.T) {
	dir := t.TempDir()
	tool, got := filepath.Join(dir, "pbcopy"), filepath.Join(dir, "got")
	script := "#!/bin/sh\n{ echo \"$LC_ALL|$LC_CTYPE|$KEPT\"; /bin/cat; } > '" + got + "'\n"
	if err := os.WriteFile(tool, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	old := pbcopyPath
	pbcopyPath = tool
	t.Cleanup(func() { pbcopyPath = old })
	t.Setenv("KEPT", "yes")
	for _, locale := range []string{"", "C"} {
		t.Setenv("LC_ALL", locale)
		t.Setenv("LC_CTYPE", locale)
		if err := (macPlatform{}).copyText("Привет"); err != nil {
			t.Fatal(err)
		}
		out, err := os.ReadFile(got)
		if err != nil {
			t.Fatal(err)
		}
		if want := "|UTF-8|yes\nПривет"; string(out) != want {
			t.Errorf("locale %q: got %q, want %q", locale, out, want)
		}
	}
}
