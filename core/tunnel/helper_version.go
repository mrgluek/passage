package tunnel

import (
	"context"
	_ "embed"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

// expectedHelper is the version line of the helper this build is made for:
// "<version> (<short commit>), iroh <version>, patches <n>". scripts/prepare-iroh.py
// builds the helper from the same file, so the two cannot drift apart.
//
//go:embed iroh-helper.txt
var expectedHelper string

// helperVersionTimeout bounds the one `--version` run (a variable for tests).
var helperVersionTimeout = 3 * time.Second

var helperVersionRE = regexp.MustCompile(`^(\d+\.\d+\.\d+[0-9A-Za-z.+-]*) \(([0-9a-f]{7,40})\), iroh (\d+\.\d+\.\d+[0-9A-Za-z.+-]*), patches (\d+)$`)

// HelperInfo is what the helper file says about itself.
type HelperInfo struct {
	// Found is whether a helper file exists; Read is whether it answered
	// `--version` with a line this build can parse.
	Found    bool   `json:"found"`
	Read     bool   `json:"read"`
	Version  string `json:"version,omitempty"`  // dumbpipe-over-chatmail version
	Commit   string `json:"commit,omitempty"`   // short source commit
	Iroh     string `json:"iroh,omitempty"`     // iroh version
	Patches  string `json:"patches,omitempty"`  // Passage patch level
	Label    string `json:"label,omitempty"`    // the version line as printed
	Expected string `json:"expected,omitempty"` // the line this build expects
	// Error is why a found helper did not answer: a class only, see helperClass.
	Error string `json:"error,omitempty"`
}

// ExpectedHelper is the version line this build expects from the helper.
func ExpectedHelper() string { return strings.TrimSpace(expectedHelper) }

// ParseHelperVersion reads the output of `<helper> --version`: a program
// name, then the version line. ok is false for any other output.
func ParseHelperVersion(out string) (HelperInfo, bool) {
	line, _, _ := strings.Cut(strings.TrimSpace(out), "\n")
	_, label, found := strings.Cut(strings.TrimSpace(line), " ")
	m := helperVersionRE.FindStringSubmatch(label)
	if !found || m == nil {
		return HelperInfo{}, false
	}
	return HelperInfo{Found: true, Read: true, Label: label, Version: m[1], Commit: m[2], Iroh: m[3], Patches: m[4]}, true
}

// Matches is whether the helper is the one this build expects.
func (h HelperInfo) Matches() bool { return h.Read && h.Label == ExpectedHelper() }

// Problem is "" when the helper is the expected one, else "missing", "unreadable" or "differs".
func (h HelperInfo) Problem() string {
	switch {
	case !h.Found:
		return "missing"
	case !h.Read:
		return "unreadable"
	case !h.Matches():
		return "differs"
	}
	return ""
}

type helperKey struct {
	path string
	size int64
	time time.Time
}

var (
	helperMu    sync.Mutex
	helperCache = map[helperKey]HelperInfo{}
)

// ReadHelper asks the helper file for its version, once per file: a changed
// file (size or time) is asked again, and so is one that did not answer. An empty or missing path is not found.
// It never fails: a helper that does not answer is Found but not Read.
func ReadHelper(path string) HelperInfo { return ReadHelperContext(context.Background(), path) }

// ReadHelperContext is ReadHelper that stops the run when ctx ends.
func ReadHelperContext(ctx context.Context, path string) HelperInfo {
	info := HelperInfo{Expected: ExpectedHelper()}
	if path == "" {
		return info
	}
	fi, err := os.Stat(path)
	if err != nil || fi.IsDir() {
		return info
	}
	key := helperKey{path, fi.Size(), fi.ModTime()}
	helperMu.Lock()
	defer helperMu.Unlock()
	if cached, ok := helperCache[key]; ok {
		return cached
	}
	info.Found = true
	out, err := runHelperVersion(ctx, path, helperVersionTimeout)
	if parsed, ok := ParseHelperVersion(out); ok {
		info = parsed
		info.Expected = ExpectedHelper()
	} else {
		info.Error = helperClass(err)
	}
	if info.Read { // a failed run may be a slow start: ask again next time
		helperCache[key] = info
	}
	return info
}
