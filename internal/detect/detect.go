package detect

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"
)

// ErrEmpty means the stream has no bytes at all.
var ErrEmpty = errors.New("the backup stream is empty")

// Detect identifies the layer or dump format at the start of br by its magic
// bytes. It only peeks, so br still yields every byte, and it never looks at
// a file name. Streams that match no signature are PlainSQL, because plain
// SQL has none.
func Detect(br *bufio.Reader) (Format, error) {
	// Size the peek to the longest signature.
	n := len(MagicAge)
	head, err := br.Peek(n)
	if err != nil && !errors.Is(err, io.EOF) {
		if errors.Is(err, bufio.ErrBufferFull) {
			// Looking at fewer bytes than the longest signature could call encrypted data plain SQL.
			return "", fmt.Errorf("detecting the format needs a reader buffer of at least %d bytes", n)
		}
		return "", fmt.Errorf("reading the start of the backup: %w", err)
	}
	if len(head) == 0 {
		return "", ErrEmpty
	}
	s := string(head)
	if len(head) < n && strings.HasPrefix(MagicAge, s) && len(s) > 1 {
		// A proper prefix of the age magic: a stream cut off inside its header.
		return "", fmt.Errorf("the backup is cut off inside its header (%d bytes of an age header): it is truncated", len(head))
	}
	if len(head) < len(MagicPostgresCustom) && len(s) > 1 && strings.HasPrefix(MagicPostgresCustom, s) {
		return "", fmt.Errorf("the backup is cut off inside its header (%d bytes of a postgres archive header): it is truncated", len(head))
	}
	switch {
	case strings.HasPrefix(s, MagicAge):
		return Age, nil
	case strings.HasPrefix(s, MagicGzip):
		return Gzip, nil
	case strings.HasPrefix(s, MagicZstd):
		return Zstd, nil
	case strings.HasPrefix(s, MagicPostgresCustom):
		return PostgresCustom, nil
	case strings.HasPrefix(s, MagicMongoArchive):
		return MongoArchive, nil
	}
	return PlainSQL, nil
}
