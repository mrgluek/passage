package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/mrgluek/passage/core/tunnel"
)

const stateDirEnv = "PASSAGE_STATE_DIR"

// resolveStateDir picks the state directory: the flag, then the environment,
// then the user cache directory (the temp directory if there is none). The
// result is absolute; custom reports that the user chose it.
func resolveStateDir(flagValue, envValue string) (dir string, custom bool, err error) {
	chosen := strings.TrimSpace(flagValue)
	if chosen == "" {
		chosen = strings.TrimSpace(envValue)
	}
	if chosen == "" {
		return defaultStateDir(), false, nil
	}
	dir, err = filepath.Abs(chosen)
	return dir, true, err
}

// defaultStateDir keeps iroh's socket path short: macOS limits it to 104 bytes.
func defaultStateDir() string {
	base, err := os.UserCacheDir()
	if err != nil {
		base = os.TempDir()
	}
	return filepath.Join(base, "passage")
}

// noCacheDirNotice is printed when the default directory fell back to the
// temp directory because there is no user cache directory (HOME unset, as
// under procd): that state may not survive a reboot.
func noCacheDirNotice(dir string, custom bool, cacheErr error) string {
	if custom || cacheErr == nil {
		return ""
	}
	return fmt.Sprintf("passage-cli: no user cache directory (%s); state goes to \"%s\" and may not survive a reboot; use -state-dir (or %s) to choose a directory", cacheErr, dir, stateDirEnv)
}

// checkStateDir creates dir and proves it is writable.
func checkStateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".write-check-*")
	if err != nil {
		return err
	}
	f.Close()
	return os.Remove(f.Name())
}

// reasonText is the OS reason without the file name, which messages name once.
func reasonText(err error) string {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	var le *os.LinkError
	if errors.As(err, &le) {
		return le.Err.Error()
	}
	return err.Error()
}

func stateDirFatal(dir string, err error) string {
	return fmt.Sprintf("passage-cli: cannot use state directory \"%s\": %s; use -state-dir (or %s) with a writable directory, or fix its permissions", dir, reasonText(err), stateDirEnv)
}

func stateDirWarning(dir string, err error) string {
	return fmt.Sprintf("passage-cli: warning: cannot write to \"%s\": %s; state is not saved (use -state-dir to choose another directory, or fix its permissions)", dir, reasonText(err))
}

func stateDirNeeded(dir string, err error) string {
	return fmt.Sprintf("passage-cli: write permission needed for \"%s\" to save the subscription state: %s; use -state-dir to choose another directory, or fix its permissions", dir, reasonText(err))
}

// irohSocketExtra is what iroh adds to the state directory: /iroh-<10 digits>/proxy.sock.
const irohSocketExtra = len("/iroh-") + 10 + len("/proxy.sock")

// irohSocketLimit is the size of a unix socket path (with its terminating
// zero) on goos; 0 where the helper listens on a loopback port instead.
func irohSocketLimit(goos string) int {
	switch goos {
	case "windows":
		return 0
	case "linux", "android":
		return 108
	}
	return 104
}

// longPathWarning is non-empty when dir leaves no room for iroh's socket.
func longPathWarning(dir, goos string) string {
	limit := irohSocketLimit(goos)
	if limit == 0 {
		return ""
	}
	if n := len(dir) + irohSocketExtra; n >= limit {
		return fmt.Sprintf("passage-cli: warning: state directory path is too long for iroh sockets (%d bytes, limit %d); iroh routes will fail, use a shorter -state-dir", n, limit-1)
	}
	return ""
}

func hasIrohRoute(cfg tunnel.Config) bool {
	for _, r := range cfg.Routes {
		if r.Type == "iroh" {
			return true
		}
	}
	return false
}

// stateSaver saves the subscription state and reports a failure once.
type stateSaver struct {
	file   tunnel.StateFile
	dir    string
	warn   io.Writer
	warned bool
}

func (s *stateSaver) save(cfg tunnel.Config) error {
	err := tunnel.SaveSubscriptionStateTo(s.file, cfg)
	if err != nil && !s.warned {
		s.warned = true
		fmt.Fprintf(s.warn, "passage-cli: subscription state not saved to \"%s\": %s\n", s.dir, reasonText(err))
	}
	return err
}
