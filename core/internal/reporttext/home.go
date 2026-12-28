package reporttext

import (
	"os"
	"regexp"
	"runtime"
	"strings"
)

var homeDir = homePattern(userHome(), runtime.GOOS == "windows")

func userHome() string {
	dir, _ := os.UserHomeDir()
	return dir
}

// homePattern matches the home directory as paths in error texts write it:
// as is, with forward slashes or with quoted backslashes. A directory too
// short to name a person gives nil.
func homePattern(dir string, foldCase bool) *regexp.Regexp {
	dir = strings.TrimRight(dir, `/\`)
	if strings.Count(dir, "/")+strings.Count(dir, `\`) < 2 && dir != "/root" {
		return nil
	}
	forms := []string{dir}
	if strings.Contains(dir, `\`) {
		forms = []string{strings.ReplaceAll(dir, `\`, `\\`), dir, strings.ReplaceAll(dir, `\`, "/")}
	}
	for i := range forms {
		forms[i] = regexp.QuoteMeta(forms[i])
	}
	flags := ""
	if foldCase {
		flags = "(?i)"
	}
	// The next character must end the name, so a longer one is left alone.
	return regexp.MustCompile(flags + `(?:` + strings.Join(forms, "|") + `)($|[^\pL\pN_-])`)
}

func hideHome(s string, home *regexp.Regexp) string {
	if home == nil {
		return s
	}
	return home.ReplaceAllString(s, "~${1}")
}
