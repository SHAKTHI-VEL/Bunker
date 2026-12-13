package cli

import (
	"errors"

	"github.com/YOUR_ORG/bunker/internal/pipeline"
)

// Exit codes documented in CLAUDE.md.
const (
	ExitOK                = 0
	ExitError             = 1
	ExitUsage             = 2
	ExitVerificationError = 3
	ExitLockHeld          = 4
	ExitMissingDependency = 5
)

// ExitCoder is implemented by errors that map to a specific exit code.
type ExitCoder interface {
	error
	ExitCode() int
}

// usageError marks an error caused by bad flags or arguments.
type usageError struct{ err error }

func (e *usageError) Error() string { return e.err.Error() }
func (e *usageError) Unwrap() error { return e.err }
func (e *usageError) ExitCode() int { return ExitUsage }

// exitCodeFor returns the process exit code for err.
func exitCodeFor(err error) int {
	if err == nil {
		return ExitOK
	}
	var ec ExitCoder
	if errors.As(err, &ec) {
		return ec.ExitCode()
	}
	if errors.Is(err, pipeline.ErrVerification) {
		return ExitVerificationError
	}
	return ExitError
}
