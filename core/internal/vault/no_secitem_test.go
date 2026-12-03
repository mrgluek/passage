package vault

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The key reaches the Keychain only through /usr/bin/security with its own
// approval (-T). An item made through the Security framework by the app is
// tied to an ad hoc signature and asks for access after every update, so no
// SecItem or other framework call may come back anywhere in the program.
func TestNoSecurityFrameworkInTheApp(t *testing.T) {
	banned := []string{"SecItem", "SecKeychain", "SecAccess", "SecTrustedApplication", "kSecClass", "kSecAttr", "kSecValue", "framework Security", "Security/Security.h", "LAContext"}
	root := filepath.Join("..", "..")
	var scanned int
	filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if d.Name() == "third_party" || d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		switch filepath.Ext(path) {
		case ".go", ".m", ".h", ".c":
		default:
			return nil
		}
		if strings.HasSuffix(path, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		scanned++
		for _, word := range banned {
			if strings.Contains(string(b), word) {
				t.Errorf("%s mentions %q: the Keychain must only be used through /usr/bin/security", path, word)
			}
		}
		return nil
	})
	if scanned < 50 {
		t.Fatalf("scanned only %d files: wrong root", scanned)
	}
}
