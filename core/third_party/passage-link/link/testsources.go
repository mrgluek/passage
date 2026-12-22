package link

import (
	"errors"
	"strings"
)

const (
	MaxTestSources = 4
	MaxTestLabel   = 16
	MaxTestURL     = 256
)

// TestSource is one place the files of the apps' extended network test are
// downloaded from. Apps show the label, never the address.
type TestSource struct {
	Label string `json:"label" cbor:"label"`
	URL   string `json:"url" cbor:"url"`
}

// ValidateTestSources checks the optional list of test sources: labels of
// letters, digits and dashes, unique regardless of case, and https addresses
// without user info, query or fragment. The error never quotes an address.
func ValidateTestSources(sources []TestSource) error {
	if len(sources) > MaxTestSources {
		return errors.New("too many test sources")
	}
	seen := map[string]bool{}
	for _, s := range sources {
		label := strings.ToLower(s.Label)
		if len(s.Label) < 1 || len(s.Label) > MaxTestLabel || seen[label] || strings.Trim(label, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
			return errors.New("invalid test source label")
		}
		seen[label] = true
		// A subscription source has the same shape.
		if len(s.URL) > MaxTestURL || ValidateSources([]string{s.URL}) != nil {
			return errors.New("invalid test source address")
		}
	}
	return nil
}
