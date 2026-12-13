// Package gzip is the gzip compressor (klauspost/compress, a faster drop-in
// for compress/gzip that writes standard gzip).
package gzip

import (
	"errors"
	"fmt"
	"io"

	"github.com/klauspost/compress/gzip"

	"github.com/YOUR_ORG/bunker/internal/compress"
)

// Compressor compresses with gzip at the default level.
type Compressor struct{}

var _ compress.Compressor = Compressor{}

// New returns the gzip compressor.
func New() Compressor { return Compressor{} }

// Name implements compress.Compressor.
func (Compressor) Name() string { return "gzip" }

// Ext implements compress.Compressor.
func (Compressor) Ext() string { return ".gz" }

// Wrap implements compress.Compressor. Close flushes the trailer and does not
// close w.
func (Compressor) Wrap(w io.Writer) (io.WriteCloser, error) {
	if w == nil {
		return nil, errors.New("wrapping a nil writer")
	}
	return gzip.NewWriter(w), nil
}

// Unwrap implements compress.Compressor. Input that is empty, cut short or
// damaged returns an error; it never ends as a clean io.EOF.
func (Compressor) Unwrap(r io.Reader) (io.ReadCloser, error) {
	if r == nil {
		return nil, errors.New("unwrapping a nil reader")
	}
	zr, err := gzip.NewReader(r)
	if err != nil {
		if errors.Is(err, io.EOF) { // nothing at all, not even a header
			err = io.ErrUnexpectedEOF
		}
		return nil, fmt.Errorf("reading gzip header: %w", err)
	}
	return zr, nil
}
