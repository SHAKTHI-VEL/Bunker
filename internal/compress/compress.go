// Package compress defines compressors. Compression always happens before
// encryption: dump -> compress -> encrypt -> store.
package compress

import (
	"io"

	"github.com/YOUR_ORG/bunker/internal/registry"
)

// Compressor wraps a stream with compression and unwraps it again.
type Compressor interface {
	Name() string // "none", "gzip", "zstd"
	Ext() string  // "", ".gz", ".zst"

	// Wrap returns a writer that compresses into w. The caller must Close it
	// to flush the final block and release encoder goroutines, must check the
	// error, and must also Close it on the error path. Close does not close w.
	Wrap(w io.Writer) (io.WriteCloser, error)

	// Unwrap returns a reader that decompresses r. The caller must Close it.
	// Truncated or corrupt input must produce an error (such as
	// io.ErrUnexpectedEOF), never a clean io.EOF. Close does not close r.
	Unwrap(r io.Reader) (io.ReadCloser, error)
}

var compressors = registry.New[Compressor]("compressor")

// Register makes a compressor available under c.Name(). Call it from cmd/bunker.
func Register(c Compressor) {
	if c == nil {
		panic("compress: Register called with a nil compressor")
	}
	compressors.Register(c.Name(), c)
}

// Get returns the compressor called name.
func Get(name string) (Compressor, error) { return compressors.Get(name) }

// Names lists the registered compressors, sorted.
func Names() []string { return compressors.Names() }
