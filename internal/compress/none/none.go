// Package none is the pass-through compressor, for when compression is off.
package none

import (
	"errors"
	"io"

	"github.com/YOUR_ORG/bunker/internal/compress"
)

// Compressor passes data through unchanged.
type Compressor struct{}

var _ compress.Compressor = Compressor{}

// New returns the pass-through compressor.
func New() Compressor { return Compressor{} }

// Name implements compress.Compressor.
func (Compressor) Name() string { return "none" }

// Ext implements compress.Compressor.
func (Compressor) Ext() string { return "" }

// Wrap implements compress.Compressor. Close does not close w.
func (Compressor) Wrap(w io.Writer) (io.WriteCloser, error) {
	if w == nil {
		return nil, errors.New("wrapping a nil writer")
	}
	return nopWriteCloser{w}, nil
}

// Unwrap implements compress.Compressor. Close does not close r.
func (Compressor) Unwrap(r io.Reader) (io.ReadCloser, error) {
	if r == nil {
		return nil, errors.New("unwrapping a nil reader")
	}
	return io.NopCloser(r), nil
}

type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }
