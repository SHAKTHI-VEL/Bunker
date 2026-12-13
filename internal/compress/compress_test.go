package compress

import (
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"testing"
)

type fakeCompressor struct{ name, ext string }

func (f fakeCompressor) Name() string { return f.name }
func (f fakeCompressor) Ext() string  { return f.ext }
func (fakeCompressor) Wrap(w io.Writer) (io.WriteCloser, error) {
	return nopWriteCloser{w}, nil
}
func (fakeCompressor) Unwrap(r io.Reader) (io.ReadCloser, error) { return io.NopCloser(r), nil }

type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }

var counter atomic.Int64

func TestRegisterAndGet(t *testing.T) {
	t.Parallel()

	name := fmt.Sprintf("fake-gz-%d", counter.Add(1))
	Register(fakeCompressor{name: name, ext: ".fgz"})

	c, err := Get(name)
	if err != nil || c.Ext() != ".fgz" {
		t.Fatalf("Get = %v, %v", c, err)
	}
	if _, err := Get("lz4"); err == nil || !strings.Contains(err.Error(), `unknown compressor "lz4"`) {
		t.Errorf("err = %v, want unknown compressor", err)
	}
	found := false
	for _, n := range Names() {
		found = found || n == name
	}
	if !found {
		t.Errorf("Names() = %v, want %s", Names(), name)
	}
}

func TestRegisterNil(t *testing.T) {
	t.Parallel()

	defer func() {
		if recover() == nil {
			t.Error("Register(nil) should panic")
		}
	}()
	Register(nil)
}
