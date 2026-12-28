package tunnel

import (
	"errors"
	"strings"
)

// Why a link cannot be used, for the apps to say in their own language.
const (
	LinkNotALink    = "not_a_link"
	LinkDamaged     = "damaged"
	LinkNewer       = "newer" // made for a later version of Passage
	LinkUntrusted   = "untrusted"
	LinkNeedsInvite = "needs_invite"
	LinkRouteLimit  = "route_limit"
	LinkClosed      = "closed"
)

type linkError struct {
	code string
	err  error
}

func (e *linkError) Error() string { return e.err.Error() }
func (e *linkError) Unwrap() error { return e.err }

// LinkErrorCode names why ImportLink, SubscribeLink or ParseLink refused a
// link, or "" for an error that is not about the link.
func LinkErrorCode(err error) string {
	var e *linkError
	switch {
	case errors.As(err, &e):
		return e.code
	case errors.Is(err, ErrSubscriptionClosed):
		return LinkClosed
	}
	return ""
}

// badLink marks an error of the link codec or of a link's content.
func badLink(err error) error {
	if err == nil {
		return nil
	}
	code := LinkDamaged
	switch s := err.Error(); {
	case strings.Contains(s, "not a v2 link"):
		code = LinkNotALink
	case strings.Contains(s, "update Passage"):
		code = LinkNewer
	case strings.Contains(s, "installed route limit"), strings.Contains(s, "too many installed routes"):
		code = LinkRouteLimit
	}
	return &linkError{code, err}
}
