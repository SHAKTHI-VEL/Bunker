package database

import (
	"bytes"
	"errors"
	"io"
)

const trailerWindow = 4096

// RequireTrailer passes a plain SQL dump through and, instead of a clean end of
// input, fails with err if the stream does not finish with marker, the line the
// dump tool writes last: the dump was cut off, or the tool did not write it.
func RequireTrailer(r io.Reader, marker string, err error) io.Reader {
	return &trailerReader{r: r, marker: []byte(marker), err: err}
}

// Tail is a writer that keeps the end of a stream, to check a dump's last line.
type Tail struct{ b []byte }

func (t *Tail) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if len(t.b) > 2*trailerWindow {
		k := copy(t.b, t.b[len(t.b)-trailerWindow:])
		t.b = t.b[:k]
	}
	return len(p), nil
}

// LastLineStarts reports whether the last non-empty line starts with marker.
func (t *Tail) LastLineStarts(marker string) bool { return LastLineStarts(t.b, marker) }

// LastLineStarts reports whether the last non-empty line of b starts with
// marker. Stricter than a search: row data holding the marker does not count.
func LastLineStarts(b []byte, marker string) bool {
	b = bytes.TrimRight(b, " \r\n")
	return bytes.HasPrefix(b[bytes.LastIndexByte(b, '\n')+1:], []byte(marker))
}

// RequireLastLine is RequireTrailer for tools that write nothing after marker:
// the last line must start with it.
func RequireLastLine(r io.Reader, marker string, err error) io.Reader {
	return &trailerReader{r: r, marker: []byte(marker), err: err, lastLine: true}
}

type trailerReader struct {
	r      io.Reader
	marker []byte
	err    error
	tail   []byte

	lastLine bool
}

func (t *trailerReader) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	t.tail = append(t.tail, p[:n]...)
	if len(t.tail) > 2*trailerWindow {
		k := copy(t.tail, t.tail[len(t.tail)-trailerWindow:])
		t.tail = t.tail[:k]
	}
	if errors.Is(err, io.EOF) {
		ended := bytes.Contains(t.tail, t.marker)
		if t.lastLine {
			ended = LastLineStarts(t.tail, string(t.marker))
		}
		if !ended {
			return n, t.err
		}
	}
	return n, err
}
