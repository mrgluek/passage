// Package statustext is the router's status in words, shared by the
// desktop app and passage-cli. The Android app has its own StatusText in
// Kotlin; the route, channel and health texts here must stay in sync with it.
package statustext

import "fmt"

// Tr is a string table; F formats one entry the way the window does.
type Tr map[string]string

func (t Tr) F(key string, args ...any) string {
	s, ok := t[key]
	if !ok {
		s = key
	}
	if len(args) == 0 {
		return s
	}
	return fmt.Sprintf(s, args...)
}

// Quantity picks the singular, few or plural form of key.
func (t Tr) Quantity(key string, count int64, args ...any) string {
	form := "other"
	if _, russian := t[key+"_few"]; russian {
		switch {
		case count%10 == 1 && count%100 != 11:
			form = "one"
		case count%10 >= 2 && count%10 <= 4 && (count%100 < 12 || count%100 > 14):
			form = "few"
		default:
			form = "many"
		}
	} else if count == 1 {
		form = "one"
	}
	return t.F(key+"_"+form, args...)
}

// Table is the shared strings for lang, English where one is missing.
func Table(lang string) map[string]string {
	out := map[string]string{}
	for k, v := range texts["en"] {
		out[k] = v
	}
	for k, v := range texts[lang] {
		out[k] = v
	}
	return out
}

// Texts is the shared strings by language, for a table that extends them.
func Texts() map[string]map[string]string { return texts }
