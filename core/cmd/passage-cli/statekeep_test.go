package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mrgluek/passage/core/tunnel"
)

// goodState saves one subscription into dir and returns its config and invite.
func goodState(t *testing.T, dir string) (tunnel.Config, string) {
	t.Helper()
	invite := cliInvite(t, 1)
	sub, err := tunnel.SubscribeLink(tunnel.Config{}, invite, false)
	if err != nil {
		t.Fatal(err)
	}
	if err = tunnel.SaveSubscriptionStateTo(mustState(t, dir), sub.Config); err != nil {
		t.Fatal(err)
	}
	return sub.Config, invite
}

func readState(t *testing.T, dir string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, stateName))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func copiesOf(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	for _, pattern := range []string{stateName + ".corrupt-*", stateName + ".lost*"} {
		m, _ := filepath.Glob(filepath.Join(dir, pattern))
		out = append(out, m...)
	}
	return out
}

func TestLoadStateKeepsBadStateAndSaysSo(t *testing.T) {
	sealedDamaged := func(t *testing.T, dir string) {
		if err := mustState(t, dir).Write([]byte("{not json")); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		name    string
		prepare func(t *testing.T, dir string)
		exists  bool
		subs    int
		copy    bool   // a copy of the original bytes must exist
		warn    string // substring of the message, "" for none
		held    bool
	}{
		{"missing", func(t *testing.T, dir string) {}, false, 0, false, "", false},
		{"valid", func(t *testing.T, dir string) { goodState(t, dir) }, true, 1, false, "", false},
		{"truncated", func(t *testing.T, dir string) {
			goodState(t, dir)
			p := filepath.Join(dir, stateName)
			raw := readState(t, dir)
			if err := os.WriteFile(p, raw[:len(raw)/2], 0o600); err != nil {
				t.Fatal(err)
			}
		}, false, 0, true, "cannot be decrypted", false},
		{"cut to a few bytes", func(t *testing.T, dir string) {
			goodState(t, dir)
			if err := os.WriteFile(filepath.Join(dir, stateName), []byte("PS"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, false, 0, true, "cannot be decrypted", false},
		{"garbage bytes", func(t *testing.T, dir string) {
			goodState(t, dir)
			if err := os.WriteFile(filepath.Join(dir, stateName), bytes.Repeat([]byte{0xff, 0x00, 'x'}, 200), 0o600); err != nil {
				t.Fatal(err)
			}
		}, false, 0, true, "cannot be decrypted", false},
		{"flipped byte", func(t *testing.T, dir string) {
			goodState(t, dir)
			raw := readState(t, dir)
			raw[len(raw)-3] ^= 0xff
			if err := os.WriteFile(filepath.Join(dir, stateName), raw, 0o600); err != nil {
				t.Fatal(err)
			}
		}, false, 0, true, "cannot be decrypted", false},
		{"wrong key", func(t *testing.T, dir string) {
			goodState(t, dir)
			if err := os.Remove(filepath.Join(dir, "portable.bin")); err != nil {
				t.Fatal(err)
			}
		}, false, 0, true, "cannot be decrypted", false},
		{"opens but is not a state", sealedDamaged, false, 0, true, "the file is damaged", false},
		{"unreadable", func(t *testing.T, dir string) {
			if runtime.GOOS == "windows" || os.Geteuid() == 0 {
				t.Skip("permissions are not enforced here")
			}
			goodState(t, dir)
			if err := os.Chmod(filepath.Join(dir, stateName), 0); err != nil {
				t.Fatal(err)
			}
		}, false, 0, false, "no copy was possible", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			c.prepare(t, dir)
			p := filepath.Join(dir, stateName)
			var before []byte
			if info, err := os.Stat(p); err == nil {
				os.Chmod(p, 0o600)
				before = readState(t, dir)
				os.Chmod(p, info.Mode())
			}
			var warn bytes.Buffer
			state, cfg, exists, err := loadState(dir, &warn)
			if err != nil {
				t.Fatal(err)
			}
			if exists != c.exists || len(cfg.Subscriptions) != c.subs {
				t.Fatalf("exists=%v subs=%d\n%s", exists, len(cfg.Subscriptions), warn.String())
			}
			msg := warn.String()
			if c.warn == "" && msg != "" || !strings.Contains(msg, c.warn) {
				t.Fatalf("message %q lacks %q", msg, c.warn)
			}
			if c.warn != "" {
				if strings.Count(msg, "\n") != 1 || !strings.Contains(msg, dir) {
					t.Fatalf("not one line naming the directory: %q", msg)
				}
				for _, secret := range []string{"read_key", "invite", "psg", "http"} {
					if strings.Contains(strings.ToLower(msg), secret) {
						t.Fatalf("message shows %q: %s", secret, msg)
					}
				}
			}
			copies := copiesOf(t, dir)
			if !c.copy {
				if len(copies) != 0 {
					t.Fatalf("unexpected copies %v", copies)
				}
			} else {
				if len(copies) != 1 || !strings.Contains(msg, copies[0]) {
					t.Fatalf("copies %v, message %q", copies, msg)
				}
				if got, _ := os.ReadFile(copies[0]); !bytes.Equal(got, before) && c.name != "wrong key" {
					t.Fatal("copy differs from the original bytes")
				}
				if info, _ := os.Stat(copies[0]); runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
					t.Fatalf("copy mode %v", info.Mode())
				}
			}
			_, isHeld := state.(heldState)
			if isHeld != c.held {
				t.Fatalf("held=%v", isHeld)
			}
			if c.held {
				if err := state.Write([]byte("x")); err == nil {
					t.Fatal("held state accepted a write")
				}
				os.Chmod(p, 0o600)
				if now := readState(t, dir); !bytes.Equal(now, before) {
					t.Fatal("unreadable file changed")
				}
			}
			if c.name == "opens but is not a state" || c.name == "garbage bytes" || c.name == "truncated" {
				// Nothing is rewritten at start; the original stays until a save.
				if c.name != "truncated" {
					if now := readState(t, dir); !bytes.Equal(now, before) {
						t.Fatal("original changed at load")
					}
				}
			}
		})
	}
}

func TestLoadStateLaterGoodSaveWorksAndCopyStays(t *testing.T) {
	for _, mode := range []string{"damaged", "garbage"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			good, _ := goodState(t, dir)
			if mode == "damaged" {
				if err := mustState(t, dir).Write([]byte("[1,")); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(filepath.Join(dir, stateName), []byte("garbage"), 0o600); err != nil {
				t.Fatal(err)
			}
			before := readState(t, dir)
			var warn bytes.Buffer
			state, _, exists, err := loadState(dir, &warn)
			if err != nil || exists {
				t.Fatal(exists, err)
			}
			if err = tunnel.SaveSubscriptionStateTo(state, good); err != nil {
				t.Fatal(err)
			}
			var w2 bytes.Buffer
			_, cfg, exists, err := loadState(dir, &w2)
			if err != nil || !exists || len(cfg.Subscriptions) != 1 || w2.Len() != 0 {
				t.Fatalf("new state not read: %v %v %d %q", err, exists, len(cfg.Subscriptions), w2.String())
			}
			copies := copiesOf(t, dir)
			if len(copies) != 1 {
				t.Fatal(copies)
			}
			if got, _ := os.ReadFile(copies[0]); !bytes.Equal(got, before) {
				t.Fatal("copy lost the old bytes")
			}
		})
	}
}

func TestRepeatedStartsDoNotMultiplyCopies(t *testing.T) {
	dir := t.TempDir()
	goodState(t, dir)
	if err := os.WriteFile(filepath.Join(dir, stateName), []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ {
		var warn bytes.Buffer
		if _, _, _, err := loadState(dir, &warn); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(copiesOf(t, dir)); n != 1 {
		t.Fatalf("same bytes gave %d copies", n)
	}
	// Different damage each time: the newest few stay.
	for i := 0; i < 8; i++ {
		if err := os.WriteFile(filepath.Join(dir, stateName), []byte{'g', byte('a' + i)}, 0o600); err != nil {
			t.Fatal(err)
		}
		var warn bytes.Buffer
		if _, _, _, err := loadState(dir, &warn); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(copiesOf(t, dir)); n > 2*copiesKept {
		t.Fatalf("%d copies", n)
	}
	m, _ := filepath.Glob(filepath.Join(dir, stateName+".corrupt-*"))
	if len(m) > copiesKept {
		t.Fatalf("%d corrupt copies, cap %d", len(m), copiesKept)
	}
	last, _ := os.ReadFile(m[len(m)-1])
	if !bytes.Equal(last, []byte{'g', 'a' + 7}) {
		t.Fatal("newest copy was pruned")
	}
}

func TestKeepCopyNamesAndCap(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "state")
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	for i := 0; i < 5; i++ {
		if err := os.WriteFile(p, []byte{byte(i)}, 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := keepCopy(p, now) // same instant: names must not collide
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(c, p+".corrupt-20261207T100000.0000000") {
			t.Fatal(c)
		}
	}
	m, _ := filepath.Glob(p + ".corrupt-*")
	if len(m) != copiesKept {
		t.Fatalf("%v", m)
	}
	if _, err := keepCopy(filepath.Join(dir, "none"), now); err == nil {
		t.Fatal("missing file copied")
	}
}
