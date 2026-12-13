// Package compresstest is the contract every compress.Compressor must pass.
// Run Suite from a compressor's own tests.
package compresstest

import (
	"bytes"
	"errors"
	"io"
	"math/rand"
	"strings"
	"sync"
	"testing"

	"github.com/YOUR_ORG/bunker/internal/compress"
)

// Options say which checks apply. A pass-through compressor cannot detect
// truncation or damage, so it turns those off.
type Options struct {
	DetectsDamage bool // truncation, corruption and empty input are errors
	Shrinks       bool // repetitive data comes out smaller
}

type closeSpy struct {
	bytes.Buffer
	closed bool
}

func (c *closeSpy) Close() error { c.closed = true; return nil }

type spyReader struct {
	io.Reader
	closed bool
}

func (s *spyReader) Close() error { s.closed = true; return nil }

func compressAll(t *testing.T, c compress.Compressor, data []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	w, err := c.Wrap(&out)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}
	if _, err := w.Write(data); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	return out.Bytes()
}

// readAll unwraps and drains, returning the first error from either step.
func readAll(c compress.Compressor, data []byte) ([]byte, error) {
	r, err := c.Unwrap(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	return io.ReadAll(r)
}

func sampleData() map[string][]byte {
	rnd := rand.New(rand.NewSource(1))
	random := make([]byte, 300_000)
	rnd.Read(random)
	return map[string][]byte{
		"empty":       {},
		"one byte":    {'x'},
		"short text":  []byte("hello, bunker"),
		"repetitive":  bytes.Repeat([]byte("INSERT INTO items VALUES (1, 'note');\n"), 30_000),
		"random":      random,
		"binary dump": append([]byte("PGDMP\x01\x0e\x00"), random[:50_000]...),
	}
}

// Suite runs the contract against c.
func Suite(t *testing.T, c compress.Compressor, opts Options) {
	t.Helper()

	t.Run("names", func(t *testing.T) {
		if c.Name() == "" {
			t.Error("Name is empty")
		}
		if (c.Name() == "none") != (c.Ext() == "") {
			t.Errorf("Ext %q does not fit name %q: only none has an empty extension", c.Ext(), c.Name())
		}
		if c.Ext() != "" && !strings.HasPrefix(c.Ext(), ".") {
			t.Errorf("Ext %q must start with a dot", c.Ext())
		}
	})

	t.Run("round trip", func(t *testing.T) {
		for name, data := range sampleData() {
			t.Run(name, func(t *testing.T) {
				packed := compressAll(t, c, data)
				got, err := readAll(c, packed)
				if err != nil {
					t.Fatalf("read back: %v", err)
				}
				if !bytes.Equal(got, data) {
					t.Fatalf("round trip changed the data (%d bytes in, %d out)", len(data), len(got))
				}
			})
		}
	})

	t.Run("many small writes and reads", func(t *testing.T) {
		data := sampleData()["repetitive"]
		var out bytes.Buffer
		w, err := c.Wrap(&out)
		if err != nil {
			t.Fatal(err)
		}
		for off := 0; off < len(data); off += 997 {
			end := min(off+997, len(data))
			if _, err := w.Write(data[off:end]); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		r, err := c.Unwrap(&out)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = r.Close() }()
		var got bytes.Buffer
		buf := make([]byte, 13) // tiny reads
		for {
			n, err := r.Read(buf)
			got.Write(buf[:n])
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		if !bytes.Equal(got.Bytes(), data) {
			t.Error("data changed")
		}
	})

	if opts.Shrinks {
		t.Run("compresses repetitive data", func(t *testing.T) {
			data := sampleData()["repetitive"]
			if packed := compressAll(t, c, data); len(packed) >= len(data)/10 {
				t.Errorf("%d bytes became %d: not compressed", len(data), len(packed))
			}
		})
	}

	t.Run("Close does not close the underlying stream", func(t *testing.T) {
		spy := &closeSpy{}
		w, err := c.Wrap(spy)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte("data"))
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		if spy.closed {
			t.Error("Wrap's Close closed the destination")
		}

		sr := &spyReader{Reader: bytes.NewReader(compressAll(t, c, []byte("data")))}
		r, err := c.Unwrap(sr)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, r)
		_ = r.Close()
		if sr.closed {
			t.Error("Unwrap's Close closed the source")
		}
	})

	t.Run("a failing destination is reported", func(t *testing.T) {
		boom := errors.New("disk full")
		w, err := c.Wrap(failingWriter{boom})
		if err != nil {
			t.Fatal(err)
		}
		_, werr := w.Write(sampleData()["random"])
		cerr := w.Close()
		if !errors.Is(werr, boom) && !errors.Is(cerr, boom) {
			t.Errorf("Write = %v, Close = %v: the write failure was swallowed", werr, cerr)
		}
	})

	t.Run("a failing source is reported, not read as the end", func(t *testing.T) {
		boom := errors.New("storage went away")
		packed := compressAll(t, c, sampleData()["repetitive"])
		r, err := c.Unwrap(io.MultiReader(bytes.NewReader(packed[:len(packed)/2]), failingReader{boom}))
		if err != nil {
			return // refusing to start is also a clear failure
		}
		defer func() { _ = r.Close() }()
		_, err = io.ReadAll(r)
		if !errors.Is(err, boom) && (!opts.DetectsDamage || !errors.Is(err, io.ErrUnexpectedEOF)) {
			t.Errorf("err = %v, want the source's error", err)
		}
	})

	t.Run("concurrent streams", func(t *testing.T) {
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				data := sampleData()["repetitive"]
				var out bytes.Buffer
				w, err := c.Wrap(&out)
				if err != nil {
					t.Error(err)
					return
				}
				_, _ = w.Write(data)
				if err := w.Close(); err != nil {
					t.Error(err)
					return
				}
				got, err := readAll(c, out.Bytes())
				if err != nil || !bytes.Equal(got, data) {
					t.Errorf("concurrent round trip failed: %v", err)
				}
			}()
		}
		wg.Wait()
	})

	t.Run("nil arguments are errors", func(t *testing.T) {
		if _, err := c.Wrap(nil); err == nil {
			t.Error("Wrap(nil) should fail")
		}
		if _, err := c.Unwrap(nil); err == nil {
			t.Error("Unwrap(nil) should fail")
		}
	})

	if !opts.DetectsDamage {
		return
	}

	t.Run("empty input is an error, not an empty stream", func(t *testing.T) {
		if got, err := readAll(c, nil); err == nil {
			t.Errorf("read %d bytes from nothing without an error", len(got))
		}
	})

	t.Run("truncation is always an error", func(t *testing.T) {
		data := sampleData()["repetitive"]
		packed := compressAll(t, c, data)
		cuts := map[int]bool{}
		for i := 1; i < len(packed) && i < 40; i++ {
			cuts[i] = true
		}
		for i := 1; i <= 60; i++ {
			cuts[len(packed)*i/61] = true
		}
		for i := 1; i <= 12; i++ {
			cuts[len(packed)-i] = true // inside the trailer
		}
		for cut := range cuts {
			if cut <= 0 || cut >= len(packed) {
				continue
			}
			got, err := readAll(c, packed[:cut])
			if err == nil {
				t.Fatalf("cut at %d of %d: %d bytes read back with no error: a truncated backup looked complete", cut, len(packed), len(got))
			}
		}
	})

	t.Run("corruption is detected", func(t *testing.T) {
		data := sampleData()["random"]
		packed := compressAll(t, c, data)
		for _, at := range []int{len(packed) / 3, len(packed) / 2, len(packed) - 6} {
			bad := append([]byte(nil), packed...)
			bad[at] ^= 0xff
			got, err := readAll(c, bad)
			if err == nil && bytes.Equal(got, data) {
				t.Errorf("flipping byte %d went unnoticed and the data came back unchanged", at)
			}
			if err == nil && !bytes.Equal(got, data) {
				t.Errorf("flipping byte %d silently changed the restored data", at)
			}
		}
	})

	t.Run("garbage is rejected", func(t *testing.T) {
		if _, err := readAll(c, []byte("this is not a compressed stream at all")); err == nil {
			t.Error("garbage was accepted")
		}
	})
}

type failingWriter struct{ err error }

func (f failingWriter) Write([]byte) (int, error) { return 0, f.err }

type failingReader struct{ err error }

func (f failingReader) Read([]byte) (int, error) { return 0, f.err }
