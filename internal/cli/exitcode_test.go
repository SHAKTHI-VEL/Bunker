package cli

import (
	"fmt"
	"testing"

	"github.com/YOUR_ORG/bunker/internal/pgtools"
)

func TestExitCodeMissingDependency(t *testing.T) {
	t.Parallel()

	err := fmt.Errorf("starting backup: %w", &pgtools.ErrMissingDependency{ServerMajor: 16})
	if got := exitCodeFor(err); got != ExitMissingDependency {
		t.Errorf("exit code = %d, want %d", got, ExitMissingDependency)
	}
}
