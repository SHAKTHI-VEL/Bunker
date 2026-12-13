package pipeline

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/YOUR_ORG/bunker/internal/compress"
	"github.com/YOUR_ORG/bunker/internal/database"
	"github.com/YOUR_ORG/bunker/internal/detect"
)

// ErrVerification means the stored object does not match its recorded
// checksum. The CLI maps it to exit code 3.
var ErrVerification = errors.New("verification failed")

// ErrAfterRestore means the restore itself succeeded, so the database was
// modified, but the stream was found damaged or changed afterwards. It is not
// ErrVerification: scripts must not read it as "refused, nothing touched".
var ErrAfterRestore = errors.New("restore finished but the backup failed its final checks")

// ErrEncrypted means the backup is encrypted and no Decryptor was given.
var ErrEncrypted = errors.New("the backup is encrypted")

// maxTrailing bounds how much unread data may follow what the database read.
const maxTrailing = 64 << 20

// Decryptor peels an encryption layer. It is implemented by internal/crypto.
type Decryptor interface {
	Unwrap(r io.Reader) (io.Reader, error)
}

// RestoreParams describe one restore.
type RestoreParams struct {
	DB        database.Database
	DBOptions database.RestoreOptions
	// Open returns a fresh stream of the stored object each time it is
	// called: it is read twice, once to verify and once to restore.
	Open func(ctx context.Context) (io.ReadCloser, error)
	// SHA256 is the expected checksum (hex) of the stored bytes, from the manifest.
	SHA256 string
	// InsecureSkipVerify allows restoring with no checksum. Without it an
	// empty SHA256 is an error.
	InsecureSkipVerify bool
	// Compressors are the compressors that can be peeled, by name ("gzip", "zstd").
	Compressors map[string]compress.Compressor
	Decryptor   Decryptor // nil: encrypted backups are refused
	// ExpectEncrypted is what the manifest says about encryption. When set, an
	// object whose outer layer disagrees is refused before the database is touched:
	// a plaintext object under an "encrypted" manifest (or the reverse) was swapped.
	ExpectEncrypted *bool
}

// RestoreResult describes a finished restore.
type RestoreResult struct {
	Format   detect.Format   // the dump format that was restored
	Layers   []detect.Format // layers peeled, outermost first
	Verified bool
	Duration time.Duration
}

// Restore verifies the stored object's checksum, then peels its layers by
// magic bytes (never by file name) and restores the dump. The target database
// is not touched unless the checksum matched.
func Restore(ctx context.Context, p RestoreParams) (RestoreResult, error) {
	start := time.Now()
	switch {
	case p.DB == nil:
		return RestoreResult{}, errors.New("restore: no database given")
	case p.Open == nil:
		return RestoreResult{}, errors.New("restore: no source given")
	}
	want := strings.ToLower(strings.TrimSpace(p.SHA256))
	switch {
	case want == "" && !p.InsecureSkipVerify:
		return RestoreResult{}, errors.New("restore: no checksum to verify against: use the backup's manifest, or pass --insecure-skip-verify to restore unverified data")
	case want != "":
		if b, err := hex.DecodeString(want); err != nil || len(b) != sha256.Size {
			return RestoreResult{}, fmt.Errorf("restore: invalid sha256 %q: want 64 hex characters", p.SHA256)
		}
	}

	if want != "" {
		if err := verify(ctx, p.Open, want); err != nil {
			return RestoreResult{}, err
		}
	}

	rc, err := p.Open(ctx)
	if err != nil {
		return RestoreResult{}, fmt.Errorf("opening the backup: %w", err)
	}
	defer func() { _ = rc.Close() }()

	// The restore pass hashes what it really reads. Storage can change between
	// the two passes (a replaced key, a swapped file) and bunker cannot stop
	// that without a temporary file, so it detects it and says so.
	h := sha256.New()
	raw := io.Reader(&ctxReader{ctx: ctx, r: rc})
	if want != "" {
		raw = io.TeeReader(raw, h)
	}
	br := bufio.NewReader(raw)
	var layers []detect.Format
	seen := map[detect.Format]bool{}
	var format detect.Format
	for {
		f, err := detect.Detect(br)
		if err != nil {
			return RestoreResult{}, fmt.Errorf("restore: %w", err)
		}
		if f != detect.Age && f != detect.Gzip && f != detect.Zstd {
			format = f
			break
		}
		// bunker writes at most one compression layer and one encryption layer,
		// compress then encrypt (so age is outermost); anything else is damaged
		// data or a decompression bomb.
		if seen[f] || (f == detect.Age && len(layers) > 0) || (f != detect.Age && (seen[detect.Gzip] || seen[detect.Zstd])) {
			return RestoreResult{}, fmt.Errorf("restore: unexpected %s layer inside %v: the backup is damaged or was not written by bunker", f, layers)
		}
		seen[f] = true
		layers = append(layers, f)

		if f == detect.Age {
			if p.Decryptor == nil {
				return RestoreResult{}, fmt.Errorf("restore: %w: decrypt it with the identity (private key) matching one of its recipients", ErrEncrypted)
			}
			dr, err := p.Decryptor.Unwrap(br)
			if err != nil {
				return RestoreResult{}, fmt.Errorf("decrypting the backup: %w", err)
			}
			br = bufio.NewReader(dr)
			continue
		}
		c, ok := p.Compressors[string(f)]
		if !ok || c == nil {
			return RestoreResult{}, fmt.Errorf("restore: the backup is %s-compressed but no %s compressor is available", f, f)
		}
		zr, err := c.Unwrap(br)
		if err != nil {
			return RestoreResult{}, fmt.Errorf("decompressing the backup (%s): %w", f, err)
		}
		defer func() { _ = zr.Close() }()
		br = bufio.NewReader(zr)
	}

	if p.ExpectEncrypted != nil && *p.ExpectEncrypted != seen[detect.Age] {
		return RestoreResult{}, fmt.Errorf("restore: %w: the manifest says encrypted=%t but the object is not: it was replaced or its manifest was", ErrVerification, *p.ExpectEncrypted)
	}
	if err := p.DBOptions.Validate(format); err != nil {
		return RestoreResult{}, fmt.Errorf("restore: %w", err)
	}
	if err := p.DB.Restore(ctx, p.DBOptions, br, format); err != nil {
		return RestoreResult{}, fmt.Errorf("restoring %s: %w", p.DB.Name(), err)
	}
	// From here the database has been modified, so every failure says so.
	res := RestoreResult{Format: format, Layers: layers, Duration: time.Since(start)}
	late := func(err error) (RestoreResult, error) {
		return res, fmt.Errorf("%w: the database WAS modified, because the restore itself succeeded, but %w: inspect the target, or restore again from a good copy", ErrAfterRestore, err)
	}
	// Read to the end: decompressors check their checksums only there, and a
	// restore that stopped early must not look complete.
	if n, err := io.Copy(io.Discard, io.LimitReader(br, maxTrailing+1)); err != nil {
		return late(fmt.Errorf("the backup stream is damaged after the data the database read: %w", err))
	} else if n > maxTrailing {
		return late(errors.New("far more data follows the dump than the database read"))
	}
	if want != "" {
		// Trailing bytes after the last layer were never hashed: take them too.
		if _, err := io.Copy(io.Discard, raw); err != nil {
			return late(fmt.Errorf("reading the rest of the backup failed: %w", err))
		}
		if got := hex.EncodeToString(h.Sum(nil)); got != want {
			return late(fmt.Errorf("the stored backup changed between verification and restore (sha256 %s, expected %s)", got, want))
		}
		res.Verified = true
	}
	return res, nil
}

// ctxReader stops reads once the context is cancelled, so a Ctrl-C ends a
// multi-GB verify or drain even when the source ignores the context.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c *ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

// verify reads the whole stored object and compares its sha256.
func verify(ctx context.Context, open func(context.Context) (io.ReadCloser, error), want string) error {
	rc, err := open(ctx)
	if err != nil {
		return fmt.Errorf("opening the backup to verify it: %w", err)
	}
	defer func() { _ = rc.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, &ctxReader{ctx: ctx, r: rc}); err != nil {
		return fmt.Errorf("reading the backup to verify it: %w", err)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		return fmt.Errorf("%w: the stored backup has sha256 %s but its manifest says %s: it is corrupt or was changed; the database was not touched", ErrVerification, got, want)
	}
	return nil
}
