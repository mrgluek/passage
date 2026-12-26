package about

import (
	"strings"
	"testing"

	"github.com/mrgluek/passage/core/tunnel"
)

func helper(t *testing.T, line string) tunnel.HelperInfo {
	t.Helper()
	h, ok := tunnel.ParseHelperVersion("dumbpipe " + line)
	if !ok {
		t.Fatalf("%q does not parse", line)
	}
	h.Expected = tunnel.ExpectedHelper()
	return h
}

func texts2(rows []Row) []string {
	var out []string
	for _, r := range rows {
		out = append(out, r.Text())
	}
	return out
}

func TestRowsEnglish(t *testing.T) {
	in := Info{App: "1.2.3", Soar: "v0.2.6", Helper: helper(t, tunnel.ExpectedHelper())}
	rows := Rows("en", in)
	want := []string{
		"Passage 1.2.3",
		"Website: https://passage.gluek.info",
		"Source code: https://github.com/mrgluek/passage",
		"Used: soar v0.2.6; dumbpipe-over-chatmail 0.41.1 (f82b67a) and iroh 0.35.0",
		"Open-source licenses",
	}
	got := texts2(rows)
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("rows:\n%s", strings.Join(got, "\n"))
	}
	used := rows[3].Parts
	if used[1].URL != SoarURL || used[3].URL != HelperURL || used[5].URL != IrohURL {
		t.Fatalf("links: %+v", used)
	}
	if last := rows[len(rows)-1].Parts[0]; last.Action != ActionLicenses || last.URL != "" {
		t.Fatalf("licenses part: %+v", last)
	}
}

func TestRowsRussian(t *testing.T) {
	in := Info{App: "1.2.3", Build: 123, Soar: "v0.2.6", Helper: helper(t, tunnel.ExpectedHelper())}
	got := texts2(Rows("ru", in))
	want := []string{
		"Passage 1.2.3 (сборка 123)",
		"Сайт: https://passage.gluek.info",
		"Исходный код: https://github.com/mrgluek/passage",
		"Используются: soar v0.2.6; dumbpipe-over-chatmail 0.41.1 (f82b67a) и iroh 0.35.0",
		"Лицензии открытого ПО",
	}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("rows:\n%s", strings.Join(got, "\n"))
	}
	if en := texts2(Rows("fr", in)); !strings.HasPrefix(en[1], "Website:") {
		t.Fatalf("unknown language is not English: %q", en[1])
	}
}

func TestEveryLanguageHasTheSameKeys(t *testing.T) {
	for key := range texts["en"] {
		if texts["ru"][key] == "" {
			t.Errorf("ru lacks %q", key)
		}
	}
	for key := range texts["ru"] {
		if texts["en"][key] == "" {
			t.Errorf("en lacks %q", key)
		}
	}
}

func TestMissingHelperShowsNotFound(t *testing.T) {
	in := Info{App: "1.2.3", Soar: "v0.2.6", Helper: tunnel.ReadHelper("/nonexistent/passage-iroh")}
	rows := texts2(Rows("en", in))
	if !strings.Contains(rows[3], "dumbpipe-over-chatmail not found") {
		t.Fatalf("used line: %q", rows[3])
	}
	if !strings.Contains(rows[4], "was not found") || !strings.Contains(rows[4], tunnel.ExpectedHelper()) {
		t.Fatalf("warning row: %q", rows[4])
	}
	ru := texts2(Rows("ru", in))
	if !strings.Contains(ru[3], "не найден") {
		t.Fatalf("ru used line: %q", ru[3])
	}
	if lines := StatusLines("en", in); len(lines) != 2 || !strings.Contains(lines[0], "not found") {
		t.Fatalf("status lines: %q", lines)
	}
}

func TestMismatchIsReported(t *testing.T) {
	stale := helper(t, "0.40.0 (1234567), iroh 0.35.0, patches 1")
	in := Info{App: "1.2.3", Soar: "v0.2.6", Helper: stale}
	rows := texts2(Rows("en", in))
	if !strings.Contains(rows[3], "dumbpipe-over-chatmail 0.40.0 (1234567)") {
		t.Fatalf("used line shows %q", rows[3])
	}
	w := Warning("en", stale)
	if !strings.Contains(w, "0.40.0 (1234567), iroh 0.35.0, patches 1") || !strings.Contains(w, tunnel.ExpectedHelper()) {
		t.Fatalf("warning: %q", w)
	}
	if rows[4] != w {
		t.Fatalf("warning is not in the block: %q", rows)
	}
	if ru := Warning("ru", stale); !strings.Contains(ru, "Переустановите") {
		t.Fatalf("ru warning: %q", ru)
	}
	if lines := StatusLines("ru", in); len(lines) != 2 || !strings.HasPrefix(lines[0], "Версии: soar v0.2.6, dumbpipe-over-chatmail 0.40.0") {
		t.Fatalf("status lines: %q", lines)
	}
	if got := Warning("en", helper(t, tunnel.ExpectedHelper())); got != "" {
		t.Fatalf("expected helper warns: %q", got)
	}
}

func TestLabelAndVersionText(t *testing.T) {
	if got := Label(tunnel.HelperInfo{}); got != "not found" {
		t.Fatal(got)
	}
	if got := Label(tunnel.HelperInfo{Found: true}); got != "no version answer" {
		t.Fatal(got)
	}
	if got := Label(helper(t, tunnel.ExpectedHelper())); got != tunnel.ExpectedHelper() {
		t.Fatal(got)
	}
	text := Version("en", Info{App: "dev", Soar: "v1", Helper: helper(t, tunnel.ExpectedHelper())})
	if strings.Contains(text, "licenses") || !strings.HasPrefix(text, "Passage dev\n") {
		t.Fatalf("version text:\n%s", text)
	}
}

func TestHelperThatDidNotStartSaysWhy(t *testing.T) {
	h := tunnel.HelperInfo{Found: true, Error: "exit 0xC0000135"}
	if got := Label(h); got != "no version answer (exit 0xC0000135)" {
		t.Fatal(got)
	}
	for _, lang := range []string{"en", "ru"} {
		if w := Warning(lang, h); !strings.Contains(w, "exit 0xC0000135") || strings.Contains(w, "%") {
			t.Errorf("%s warning: %q", lang, w)
		}
	}
	h.Error = "unexpected output"
	if w := Warning("en", h); !strings.Contains(w, "did not report its version") || !strings.Contains(w, "unexpected output") {
		t.Fatal(w)
	}
	for _, c := range []struct{ goos, class, want string }{
		{"windows", "exit 0xC0000135", "hint_file"},
		{"windows", "start error 225", "hint_blocked"},
		{"windows", "start error 4551", "hint_blocked"},
		{"linux", "start error 5", "hint_other"},
		{"darwin", "timeout", "hint_timeout"},
		{"windows", "exit 0x00000001", "hint_other"},
	} {
		if got := hint(c.goos, c.class); got != c.want {
			t.Errorf("hint(%s, %q) = %s", c.goos, c.class, got)
		}
	}
}
