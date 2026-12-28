package reporttext

import (
	"os"
	"testing"
)

func TestHideHome(t *testing.T) {
	unix := homePattern("/home/alice", false)
	for in, want := range map[string]string{
		"open /home/alice/.config/Passage/passage.ini: permission denied": "open ~/.config/Passage/passage.ini: permission denied",
		"chdir /home/alice: no such file":                                 "chdir ~: no such file",
		`rename "/home/alice" "/home/alice/b"`:                            `rename "~" "~/b"`,
		"open /home/alice2/x":                                             "open /home/alice2/x",
		"open /home/Alice/x":                                              "open /home/Alice/x",
	} {
		if got := hideHome(in, unix); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	windows := homePattern(`C:\Users\Alice`, true)
	for in, want := range map[string]string{
		`open C:\Users\Alice\passage.ini: denied`: `open ~\passage.ini: denied`,
		`open "c:\\users\\alice\\x"`:              `open "~\\x"`,
		"open C:/Users/Alice/x":                   "open ~/x",
	} {
		if got := hideHome(in, windows); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	for _, dir := range []string{"", "/", "/var", `C:\`} {
		if homePattern(dir, false) != nil {
			t.Errorf("%q: a pattern", dir)
		}
	}
}

func TestRedactHidesTheHomeDirectory(t *testing.T) {
	dir, err := os.UserHomeDir()
	if err != nil || homeDir == nil {
		t.Skip("no home directory")
	}
	if got := Redact("open " + dir + "/passage.ini: denied"); got != "open ~/passage.ini: denied" {
		t.Fatal(got)
	}
}
