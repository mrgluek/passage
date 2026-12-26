package tunnel

import (
	"context"
	"errors"
	"fmt"
	"syscall"
)

// A helper that does not start is described by a class only: an error's text
// can hold paths and user names, and it goes into reports.

// helperExitError is a helper that ran and ended badly.
type helperExitError struct{ class string }

func (e *helperExitError) Error() string { return e.class }

// exitClass is how a helper process ended. On Windows the status is what the
// loader or the system gave, such as 0xC0000135 for a missing DLL.
func exitClass(status syscall.WaitStatus) string {
	if status.Signaled() {
		return fmt.Sprintf("signal %d", int(status.Signal()))
	}
	return fmt.Sprintf("exit 0x%08X", uint32(status.ExitStatus()))
}

// helperClass is the class of a `--version` run that gave no usable answer;
// "" when the run was cancelled. A nil error means the answer was not ours.
func helperClass(err error) string {
	var exit *helperExitError
	var errno syscall.Errno
	switch {
	case err == nil:
		return "unexpected output"
	case errors.Is(err, context.Canceled):
		return ""
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.As(err, &exit):
		return exit.class
	case errors.As(err, &errno):
		return fmt.Sprintf("start error %d", uintptr(errno))
	}
	return "start error"
}

// helperStartError is a helper the system did not start. Its text is short
// enough for the network test's cells.
type helperStartError struct{ cause error }

func (e *helperStartError) Error() string { return "helper failed (" + helperClass(e.cause) + ")" }

func (e *helperStartError) Unwrap() error { return e.cause }

func startError(err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return &helperStartError{err}
}

// exitedError is errIrohExited with how the helper ended, if known.
func exitedError(class string) error {
	if class == "" {
		return errIrohExited
	}
	return fmt.Errorf("%w (%s)", errIrohExited, class)
}
