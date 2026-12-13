package none

import (
	"testing"

	"github.com/YOUR_ORG/bunker/internal/compress/compresstest"
)

func TestContract(t *testing.T) {
	t.Parallel()
	compresstest.Suite(t, New(), compresstest.Options{DetectsDamage: false, Shrinks: false})
}
