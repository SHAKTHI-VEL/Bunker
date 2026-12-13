package detect

import (
	"bufio"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func TestDetect(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   string
		want Format
	}{
		{"age", MagicAge + "\n-> X25519 abc", Age},
		{"gzip", "\x1f\x8b\x08\x00rest", Gzip},
		{"zstd", "\x28\xb5\x2f\xfdrest", Zstd},
		{"postgres custom", "PGDMP\x01\x0e\x00", PostgresCustom},
		{"plain sql", "-- PostgreSQL database dump\nSET x = 1;", PlainSQL},
		{"plain sql starting with P", "PGDM is not a signature", PlainSQL},
		{"one byte", "S", PlainSQL},
		{"almost age", "age-encryption.org/v2\n", PlainSQL},
		{"almost zstd", "\x28\xb5\x2f", PlainSQL},
		{"zstd at exactly 4 bytes", "\x28\xb5\x2f\xfd", Zstd},
		{"just the age magic", MagicAge, Age},
		{"just the gzip magic", "\x1f\x8b", Gzip},
		{"binary garbage", "\x00\x01\x02\x03\x04\x05", PlainSQL},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			br := bufio.NewReader(strings.NewReader(tt.in))
			got, err := Detect(br)
			if err != nil || got != tt.want {
				t.Fatalf("Detect = %q, %v; want %q", got, err, tt.want)
			}
			rest, _ := io.ReadAll(br)
			if string(rest) != tt.in {
				t.Errorf("Detect consumed bytes: %q left of %q", rest, tt.in)
			}
		})
	}
}

func TestDetectIgnoresNames(t *testing.T) {
	t.Parallel()
	// The API takes no name, so a ".sql" that holds gzip is still gzip.
	got, _ := Detect(bufio.NewReader(strings.NewReader("\x1f\x8bpayload")))
	if got != Gzip {
		t.Errorf("got %q", got)
	}
}

func TestDetectEmptyAndErrors(t *testing.T) {
	t.Parallel()

	if _, err := Detect(bufio.NewReader(strings.NewReader(""))); !errors.Is(err, ErrEmpty) {
		t.Errorf("empty: %v", err)
	}
	boom := errors.New("disk on fire")
	if _, err := Detect(bufio.NewReader(iotest.ErrReader(boom))); !errors.Is(err, boom) {
		t.Errorf("read error: %v", err)
	}
	// Data arriving one byte at a time is still detected.
	got, err := Detect(bufio.NewReader(iotest.OneByteReader(strings.NewReader(MagicAge + "\nx"))))
	if err != nil || got != Age {
		t.Errorf("one-byte reads: %q, %v", got, err)
	}
	// A buffer too small for the longest signature must fail, not guess "plain SQL".
	if f, err := Detect(bufio.NewReaderSize(strings.NewReader(MagicAge), 16)); err == nil {
		t.Errorf("small buffer: got %q with no error", f)
	}
}

func TestDetectTruncatedHeaders(t *testing.T) {
	t.Parallel()

	for _, in := range []string{"age-encr", MagicAge[:20], "PGDM", "PGD"} {
		if f, err := Detect(bufio.NewReader(strings.NewReader(in))); err == nil {
			t.Errorf("Detect(%q) = %q with no error: a cut-off header must not be sent to psql as SQL", in, f)
		}
	}
	// Short but unrelated text is still plain SQL.
	if f, err := Detect(bufio.NewReader(strings.NewReader("SELECT 1"))); err != nil || f != PlainSQL {
		t.Errorf("short SQL = %q, %v", f, err)
	}
}
