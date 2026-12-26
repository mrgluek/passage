// Package about is the one source of the About block and the version lines
// of the status, for every platform: the desktop window, passage-cli and
// the Android app.
package about

import (
	"cmp"
	"fmt"
	"runtime"
	"strings"

	"github.com/mrgluek/passage/core/tunnel"
)

const (
	SiteURL   = "https://passage.gluek.info"
	SourceURL = "https://github.com/mrgluek/passage"
	SoarURL   = "https://github.com/getlantern/soar"
	HelperURL = "https://github.com/weavedwires/dumbpipe-over-chatmail"
	IrohURL   = "https://github.com/n0-computer/iroh"
)

// ActionLicenses is the Part.Action of the licenses link.
const ActionLicenses = "licenses"

// Links are the addresses an About link may open.
var Links = []string{SiteURL, SourceURL, SoarURL, HelperURL, IrohURL}

// Part is a piece of a row: plain text, a link (URL) or an action.
type Part struct {
	Text   string `json:"text"`
	URL    string `json:"url,omitempty"`
	Action string `json:"action,omitempty"`
}

// Row is one line of the block.
type Row struct {
	Parts []Part `json:"parts"`
}

// Text is the row as plain text.
func (r Row) Text() string {
	var b strings.Builder
	for _, p := range r.Parts {
		b.WriteString(p.Text)
	}
	return b.String()
}

// Info is what the block shows. Build is the Android version code, 0 elsewhere.
type Info struct {
	App    string
	Build  int
	Soar   string
	Helper tunnel.HelperInfo
}

var texts = map[string]map[string]string{
	"en": {
		"app":        "Passage %s",
		"app_build":  "Passage %s (build %d)",
		"site":       "Website: ",
		"source":     "Source code: ",
		"used":       "Used: ",
		"and":        " and ",
		"licenses":   "Open-source licenses",
		"not_found":  "not found",
		"no_version": "version unknown",
		"missing":    "dumbpipe-over-chatmail was not found; this build needs %s.",
		"unreadable": "dumbpipe-over-chatmail did not report its version; this build needs %s.",
		"differs":    "dumbpipe-over-chatmail is %s; this build needs %s. Reinstall Passage.",
		"versions":   "Versions: soar %s, dumbpipe-over-chatmail %s, iroh %s",

		"did_not_start": "dumbpipe-over-chatmail did not start (%s). %s",
		"hint_file":     "Windows cannot find a file it needs. Update or reinstall Passage.",
		"hint_blocked":  "Antivirus or a Windows security setting may be blocking passage-iroh.exe. Allow it, then restart Passage.",
		"hint_timeout":  "It did not answer in time, perhaps while antivirus checked it. Restart Passage.",
		"hint_other":    "Reinstall Passage. If it happens again, send a report.",
	},
	"ru": {
		"app":        "Passage %s",
		"app_build":  "Passage %s (сборка %d)",
		"site":       "Сайт: ",
		"source":     "Исходный код: ",
		"used":       "Используются: ",
		"and":        " и ",
		"licenses":   "Лицензии открытого ПО",
		"not_found":  "не найден",
		"no_version": "версия неизвестна",
		"missing":    "dumbpipe-over-chatmail не найден; этой сборке нужен %s.",
		"unreadable": "dumbpipe-over-chatmail не сообщил версию; этой сборке нужен %s.",
		"differs":    "dumbpipe-over-chatmail: %s; этой сборке нужен %s. Переустановите Passage.",
		"versions":   "Версии: soar %s, dumbpipe-over-chatmail %s, iroh %s",

		"did_not_start": "dumbpipe-over-chatmail не запустился (%s). %s",
		"hint_file":     "Windows не находит нужный ему файл. Обновите или переустановите Passage.",
		"hint_blocked":  "Возможно, passage-iroh.exe блокирует антивирус или защита Windows. Разрешите его и перезапустите Passage.",
		"hint_timeout":  "Ответа не было вовремя: возможно, файл проверял антивирус. Перезапустите Passage.",
		"hint_other":    "Переустановите Passage. Если это повторится, отправьте отчёт.",
	},
}

func table(lang string) map[string]string {
	if t, ok := texts[lang]; ok {
		return t
	}
	return texts["en"]
}

func helperName(t map[string]string, h tunnel.HelperInfo) string {
	switch {
	case !h.Found:
		return t["not_found"]
	case !h.Read:
		return t["no_version"]
	}
	return h.Version + " (" + h.Commit + ")"
}

func irohName(h tunnel.HelperInfo) string {
	if !h.Read {
		return "?"
	}
	return h.Iroh
}

// Warning is the visible line for a helper that is not the one this build
// expects, or "" when it is.
func Warning(lang string, h tunnel.HelperInfo) string {
	t := table(lang)
	expected := cmp.Or(h.Expected, tunnel.ExpectedHelper())
	switch h.Problem() {
	case "missing":
		return fmt.Sprintf(t["missing"], expected)
	case "unreadable":
		switch h.Error {
		case "":
			return fmt.Sprintf(t["unreadable"], expected)
		case "unexpected output":
			return fmt.Sprintf(t["unreadable"], expected) + " (" + h.Error + ")"
		}
		return fmt.Sprintf(t["did_not_start"], h.Error, t[hint(runtime.GOOS, h.Error)])
	case "differs":
		return fmt.Sprintf(t["differs"], h.Label, expected)
	}
	return ""
}

// hint picks the advice for a helper that did not start. The numbers are
// Windows ones: missing DLL or entry point, and the refusals of access,
// antivirus, group policy and application control.
func hint(goos, class string) string {
	if class == "timeout" {
		return "hint_timeout"
	}
	if goos == "windows" {
		switch class {
		case "exit 0xC0000135", "exit 0xC0000139":
			return "hint_file"
		case "start error 5", "start error 225", "start error 1260", "start error 4551",
			"exit 0xC0000022", "exit 0xC0000428":
			return "hint_blocked"
		}
	}
	return "hint_other"
}

// Label is the helper's version line for the report header (English, as the
// rest of the report), or why there is none.
func Label(h tunnel.HelperInfo) string {
	switch {
	case !h.Found:
		return "not found"
	case !h.Read && h.Error != "":
		return "no version answer (" + h.Error + ")"
	case !h.Read:
		return "no version answer"
	}
	return h.Label
}

// Rows is the About block, without the licenses text.
func Rows(lang string, in Info) []Row {
	t := table(lang)
	name := fmt.Sprintf(t["app"], in.App)
	if in.Build > 0 {
		name = fmt.Sprintf(t["app_build"], in.App, in.Build)
	}
	rows := []Row{
		{[]Part{{Text: name}}},
		{[]Part{{Text: t["site"]}, {Text: SiteURL, URL: SiteURL}}},
		{[]Part{{Text: t["source"]}, {Text: SourceURL, URL: SourceURL}}},
		{[]Part{
			{Text: t["used"]},
			{Text: "soar " + cmp.Or(in.Soar, "?"), URL: SoarURL},
			{Text: "; "},
			{Text: "dumbpipe-over-chatmail " + helperName(t, in.Helper), URL: HelperURL},
			{Text: t["and"]},
			{Text: "iroh " + irohName(in.Helper), URL: IrohURL},
		}},
	}
	if w := Warning(lang, in.Helper); w != "" {
		rows = append(rows, Row{[]Part{{Text: w}}})
	}
	return append(rows, Row{[]Part{{Text: t["licenses"], Action: ActionLicenses}}})
}

// StatusLines are the version lines of the status: the versions, then the
// warning when the helper is not the expected one.
func StatusLines(lang string, in Info) []string {
	t := table(lang)
	lines := []string{fmt.Sprintf(t["versions"], cmp.Or(in.Soar, "?"), helperName(t, in.Helper), irohName(in.Helper))}
	if w := Warning(lang, in.Helper); w != "" {
		lines = append(lines, w)
	}
	return lines
}

// Version is the text of `passage-cli -version`: the block as plain lines.
func Version(lang string, in Info) string {
	var b strings.Builder
	for _, r := range Rows(lang, in) {
		if len(r.Parts) == 1 && r.Parts[0].Action != "" {
			continue
		}
		b.WriteString(r.Text() + "\n")
	}
	return b.String()
}

// FromHelper is Info for a helper at path, with this binary's soar version.
func FromHelper(app string, build int, helperPath string) Info {
	return Info{App: app, Build: build, Soar: tunnel.SoarVersion(), Helper: tunnel.ReadHelper(helperPath)}
}
