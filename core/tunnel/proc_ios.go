//go:build ios

package tunnel

import (
	"context"
	"errors"
	"time"
)

var errNoHelperHere = errors.New("helpers cannot run on iOS")

// startHelper always fails: iOS apps cannot start other processes.
func startHelper(context.Context, string, []string, []string, string) (<-chan struct{}, error) {
	return nil, errNoHelperHere
}

// runHelperVersion always fails: there is no helper to ask.
func runHelperVersion(context.Context, string, time.Duration) (string, error) {
	return "", errNoHelperHere
}

// KillHelpers does nothing: no helper runs on iOS.
func KillHelpers() {}
