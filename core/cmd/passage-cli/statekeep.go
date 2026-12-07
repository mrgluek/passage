package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/mrgluek/passage/core/internal/vault"
	"github.com/mrgluek/passage/core/tunnel"
)

// errStateDamaged marks a state file that was read but is not a valid state.
var errStateDamaged = errors.New("subscription state damaged")

// errStateHeld is what a held state answers to a save.
var errStateHeld = errors.New("the saved subscription state could not be read and is not overwritten")

// heldState refuses writes: the file on disk is not ours to replace.
type heldState struct{ tunnel.StateFile }

func (heldState) Write([]byte) error { return errStateHeld }

// stateUnreadable is the one line printed when the saved subscriptions
// cannot be used. It names no subscription content.
func stateUnreadable(dir, why, copyPath string) string {
	return fmt.Sprintf("passage-cli: the saved subscriptions in %q could not be read (%s); the file was not changed and its copy is %q; the subscription list is empty in memory until you add a subscription link again, and the next save then writes a new file (the copy keeps the old data and can be given to support)", dir, why, copyPath)
}

func stateUnreadableNoCopy(dir string, err error) string {
	return fmt.Sprintf("passage-cli: the saved subscriptions in %q could not be read (%s); the file was not changed and no copy was possible; nothing is saved in this run, fix the file permissions and start again", dir, reasonText(err))
}

// afterBadRead handles a state that exists but gave no subscriptions:
// damaged content is copied aside, anything else (permissions) is held.
func afterBadRead(state tunnel.StateFile, dir string, err error, warn io.Writer) (tunnel.StateFile, tunnel.Config, bool, error) {
	if errors.Is(err, errStateDamaged) {
		path, e := keepCopy(filepath.Join(dir, stateName), time.Now())
		if e == nil {
			fmt.Fprintln(warn, stateUnreadable(dir, "the file is damaged", path))
			return state, tunnel.Config{}, false, nil
		}
		err = e
	}
	fmt.Fprintln(warn, stateUnreadableNoCopy(dir, err))
	return heldState{state}, tunnel.Config{}, false, nil
}

// copiesKept is how many copies of a damaged state stay next to it.
const copiesKept = vault.KeptCopies

// keepCopy saves the bytes of path as path.corrupt-<UTC time> (mode 0600,
// same directory) and returns the copy. A copy with the same bytes already
// there is reused, so repeated starts add nothing; older copies beyond
// copiesKept are removed. The file itself is never touched.
func keepCopy(path string, now time.Time) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	prefix := path + ".corrupt-"
	old, _ := filepath.Glob(prefix + "*")
	sort.Strings(old)
	for _, c := range old {
		if b, err := os.ReadFile(c); err == nil && bytes.Equal(b, raw) {
			return c, nil
		}
	}
	// Nanoseconds keep the names in time order, so pruning by name drops the oldest.
	var name string
	for n := 0; ; n++ {
		name = prefix + now.UTC().Add(time.Duration(n)).Format("20060102T150405.000000000Z")
		f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			_, err = f.Write(raw)
			if e := f.Sync(); err == nil {
				err = e
			}
			if e := f.Close(); err == nil {
				err = e
			}
			if err != nil {
				os.Remove(name)
				return "", err
			}
			break
		}
		if !os.IsExist(err) || n > 99 {
			return "", err
		}
	}
	vault.PruneCopies(prefix, copiesKept)
	return name, nil
}
