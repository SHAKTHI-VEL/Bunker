// Package zstd is the Zstandard compressor (klauspost/compress).
package zstd

import (
	"errors"
	"fmt"
	"io"

	"github.com/klauspost/compress/zstd"

	"github.com/YOUR_ORG/bunker/internal/compress"
)

// maxWindow caps the decoder's window so a hostile or corrupt stream cannot
// make restore allocate gigabytes. Frames written by bunker use far less.
const maxWindow = 256 << 20

// Compressor compresses with zstd at the default level.
type Compressor struct{}

var _ compress.Compressor = Compressor{}

// New returns the zstd compressor.
func New() Compressor { return Compressor{} }

// Name implements compress.Compressor.
func (Compressor) Name() string { return "zstd" }

// Ext implements compress.Compressor.
func (Compressor) Ext() string { return ".zst" }

// Wrap implements compress.Compressor. Close flushes the final block, stops
// the encoder's goroutines and does not close w.
func (Compressor) Wrap(w io.Writer) (io.WriteCloser, error) {
	if w == nil {
		return nil, errors.New("wrapping a nil writer")
	}
	enc, err := zstd.NewWriter(w)
	if err != nil {
		return nil, fmt.Errorf("creating zstd encoder: %w", err)
	}
	return enc, nil
}

// Unwrap implements compress.Compressor. Input that is empty, cut short or
// damaged returns an error; it never ends as a clean io.EOF.
func (Compressor) Unwrap(r io.Reader) (io.ReadCloser, error) {
	if r == nil {
		return nil, errors.New("unwrapping a nil reader")
	}
	src := &countingReader{r: r}
	dec, err := zstd.NewReader(src, zstd.WithDecoderMaxWindow(maxWindow))
	if err != nil {
		return nil, fmt.Errorf("creating zstd decoder: %w", err)
	}
	return &reader{dec: dec, src: src}, nil
}

type reader struct {
	dec *zstd.Decoder
	src *countingReader
}

func (r *reader) Read(p []byte) (int, error) {
	n, err := r.dec.Read(p)
	if errors.Is(err, io.EOF) && r.src.n == 0 {
		// zstd of empty data still has a frame header, so no input at all
		// is a missing stream, not an empty one.
		return n, io.ErrUnexpectedEOF
	}
	return n, err
}

func (r *reader) Close() error {
	r.dec.Close()
	return nil
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}
