// Package verify checks a stored backup without touching any database: the
// manifest, the object's size and sha256, its layers and dump format by magic
// bytes, and that it decompresses cleanly to the size the manifest records.
// Everything happens in one streaming pass; nothing is buffered or written.
//
// What this proves, and what it does not: the object is the one the manifest
// describes (size, sha256), its layers decode cleanly to the recorded size, and
// the dump has the right kind of start (and, for plain SQL, pg_dump's closing
// marker). It cannot prove a custom archive is complete beyond its header, and
// the manifest itself is unsigned until signing exists, so whoever can rewrite
// both files can make a damaged backup verify. Restoring into a scratch
// database is the only full test.
package verify

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/YOUR_ORG/bunker/internal/compress"
	"github.com/YOUR_ORG/bunker/internal/database"
	"github.com/YOUR_ORG/bunker/internal/detect"
	"github.com/YOUR_ORG/bunker/internal/manifest"
	"github.com/YOUR_ORG/bunker/internal/storage"
)

// Status is the outcome of one check.
type Status string

// Check outcomes. Skip means the check could not be made (and says why); it
// never counts as a pass.
const (
	OK   Status = "ok"
	Fail Status = "fail"
	Skip Status = "skip"
)

// Check names, in the order they are reported.
const (
	CheckManifest   = "manifest"
	CheckObject     = "object"
	CheckSize       = "size"
	CheckChecksum   = "checksum"
	CheckLayers     = "layers"
	CheckFormat     = "format"
	CheckDecompress = "decompress"
	CheckSignature  = "signature"
)

// Check is one finding.
type Check struct {
	Name   string `json:"check"`
	Status Status `json:"status"`
	Detail string `json:"detail"`
}

// Options tune a verification.
type Options struct {
	// Signature checks a manifest's signature. Nil means no signing key is
	// configured: the check is reported as skipped, never as ok.
	Signature func(manifest.Manifest) error
}

// Result is the outcome for one backup.
type Result struct {
	Key      string  `json:"key"`
	Database string  `json:"database,omitempty"`
	Checks   []Check `json:"checks"`
	// Errored means storage could not be read for this backup: it has no
	// verdict, which is different from a failed verification.
	Errored bool `json:"errored,omitempty"`
}

// OK reports whether no check failed. Skipped checks do not fail a backup,
// but the report shows them.
func (r Result) OK() bool {
	for _, c := range r.Checks {
		if c.Status == Fail {
			return false
		}
	}
	return true
}

// Skipped counts the checks that could not be made.
func (r Result) Skipped() int {
	n := 0
	for _, c := range r.Checks {
		if c.Status == Skip {
			n++
		}
	}
	return n
}

// Failure returns the first failing check's detail, or "".
func (r Result) Failure() string {
	for _, c := range r.Checks {
		if c.Status == Fail {
			return c.Name + ": " + c.Detail
		}
	}
	return ""
}

func (r *Result) add(name string, s Status, format string, args ...any) {
	r.Checks = append(r.Checks, Check{Name: name, Status: s, Detail: fmt.Sprintf(format, args...)})
}

// Object verifies the backup stored under key. It returns an error only when
// storage cannot be read (or ctx ends): that is not a verification failure,
// and a flaky network must not look like a corrupt backup.
func Object(ctx context.Context, store storage.Storage, key string, comps map[string]compress.Compressor, opts ...Options) (Result, error) {
	var opt Options
	if len(opts) > 0 {
		opt = opts[0]
	}
	res := Result{Key: key}
	if err := storage.ValidateKey(key); err != nil {
		return res, err
	}
	m, err := readManifest(ctx, store, key, &res)
	if err != nil {
		return res, err
	}
	if m == nil {
		if len(res.Checks) == 1 && strings.HasPrefix(res.Checks[0].Detail, "no manifest") {
			// With no manifest and no object there is no backup at all.
			if rc, gerr := store.Get(ctx, key); gerr != nil {
				if errors.Is(gerr, storage.ErrNotFound) {
					return res, fmt.Errorf("no backup at %q: %w", key, storage.ErrNotFound)
				}
				return res, fmt.Errorf("opening %q: %w", key, gerr)
			} else {
				_ = rc.Close()
			}
		}
		return res, nil // the manifest check already failed
	}
	res.Database = m.Database.Name
	if err := checkObject(ctx, store, key, m, comps, &res); err != nil {
		return res, err
	}
	switch {
	case opt.Signature == nil && m.Signature != "":
		res.add(CheckSignature, Skip, "the manifest is signed, but no signing key is configured: set signing.enabled and signing.public_key to check it")
	case opt.Signature == nil:
		res.add(CheckSignature, Skip, "the backup is not signed")
	case m.Signature == "":
		res.add(CheckSignature, Fail, "signing is enabled but this backup's manifest is not signed: it was written without a key, or the signature was removed")
	default:
		if err := opt.Signature(*m); err != nil {
			res.add(CheckSignature, Fail, "invalid signature: %v", err)
		} else {
			res.add(CheckSignature, OK, "valid Ed25519 signature over the manifest")
		}
	}
	return res, nil
}

// All verifies every backup under prefix, in key order. Objects without a
// manifest and manifests without an object are failures too.
func All(ctx context.Context, store storage.Storage, prefix string, comps map[string]compress.Compressor, opts ...Options) ([]Result, error) {
	objs, err := store.List(ctx, prefix)
	if err != nil {
		return nil, fmt.Errorf("listing the storage: %w", err)
	}
	have := make(map[string]bool, len(objs))
	for _, o := range objs {
		have[o.Key] = true
	}
	var keys []string
	var orphans []Result
	for _, o := range objs {
		switch {
		case storage.IsProbeKey(o.Key):
		case manifest.IsKey(o.Key):
			if obj, ok := manifest.ObjectKey(o.Key); ok && !have[obj] {
				r := Result{Key: obj}
				r.add(CheckObject, Fail, "the manifest %q exists but the backup object is missing", o.Key)
				orphans = append(orphans, r)
			}
		default:
			keys = append(keys, o.Key)
		}
	}
	var out []Result
	var firstErr error
	for _, k := range keys {
		r, err := Object(ctx, store, k, comps, opts...)
		if err != nil {
			if ctx.Err() != nil {
				firstErr = err
				break
			}
			// A storage hiccup on one object must not throw away the rest of a long run:
			// keep going, and return the error with the results that were obtained.
			r.add(CheckObject, Fail, "could not be read: %v", err)
			if firstErr == nil {
				firstErr = err
			}
			r.Errored = true
		}
		out = append(out, r)
	}
	out = append(out, orphans...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, firstErr
}

func readManifest(ctx context.Context, store storage.Storage, key string, res *Result) (*manifest.Manifest, error) {
	mkey := manifest.Key(key)
	rc, err := store.Get(ctx, mkey)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			res.add(CheckManifest, Fail, "no manifest at %q: the backup cannot be verified", mkey)
			return nil, nil
		}
		return nil, fmt.Errorf("reading the manifest %q: %w", mkey, err)
	}
	defer func() { _ = rc.Close() }()
	m, err := manifest.Parse(rc)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		res.add(CheckManifest, Fail, "%v", err)
		return nil, nil
	}
	if m.ObjectKey != key {
		res.add(CheckManifest, Fail, "the manifest describes %q, not %q: it was copied or renamed", m.ObjectKey, key)
		return nil, nil
	}
	res.add(CheckManifest, OK, "valid, created %s by %s", m.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"), m.Tool)
	return m, nil
}

// checkObject streams the object once: hashing and counting the raw bytes while
// the layers are peeled and the dump is counted.
func checkObject(ctx context.Context, store storage.Storage, key string, m *manifest.Manifest, comps map[string]compress.Compressor, res *Result) error {
	rc, err := store.Get(ctx, key)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			res.add(CheckObject, Fail, "the backup object is missing (its manifest exists)")
			return nil
		}
		return fmt.Errorf("opening %q: %w", key, err)
	}
	defer func() { _ = rc.Close() }()
	res.add(CheckObject, OK, "present")

	src := &trackedReader{ctx: ctx, r: rc}
	h := sha256.New()
	var stored int64
	// Read at most one byte past the recorded size: a larger object already
	// fails the size check, and an endless one must not run forever.
	bounded := io.LimitReader(src, m.SizeBytes+1)
	br := bufio.NewReader(io.TeeReader(bounded, io.MultiWriter(h, countWriter{&stored})))

	layers := peel(br, m, comps)
	// Whatever the layers did, hash and count the rest of the stored bytes.
	_, drainErr := io.Copy(io.Discard, br)
	if src.err != nil { // storage failed mid-read: not a verdict about the backup
		return fmt.Errorf("reading %q: %w", key, src.err)
	}
	if drainErr != nil {
		return fmt.Errorf("reading %q: %w", key, drainErr)
	}

	if stored != m.SizeBytes {
		res.add(CheckSize, Fail, "the object has %s bytes, the manifest says %d (truncated or replaced)", sizeText(stored, m.SizeBytes), m.SizeBytes)
	} else {
		res.add(CheckSize, OK, "%d bytes", stored)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != m.SHA256 {
		res.add(CheckChecksum, Fail, "sha256 is %s, the manifest says %s", got, m.SHA256)
	} else {
		res.add(CheckChecksum, OK, "sha256 matches")
	}
	res.Checks = append(res.Checks, layers...)
	sortChecks(res)
	return nil
}

var order = map[string]int{CheckManifest: 0, CheckObject: 1, CheckSize: 2, CheckChecksum: 3, CheckLayers: 4, CheckFormat: 5, CheckDecompress: 6, CheckSignature: 7}

func sortChecks(r *Result) {
	sort.SliceStable(r.Checks, func(i, j int) bool { return order[r.Checks[i].Name] < order[r.Checks[j].Name] })
}

// peel inspects the layers and the dump format from the stream and returns
// those findings. Decode problems are findings; read errors from storage are
// recorded by the trackedReader and handled by the caller.
func peel(br *bufio.Reader, m *manifest.Manifest, comps map[string]compress.Compressor) []Check {
	var out Result
	outer, err := detect.Detect(br)
	if err != nil {
		if errors.Is(err, detect.ErrEmpty) {
			out.add(CheckLayers, Fail, "the object is empty")
		} else {
			out.add(CheckLayers, Fail, "%v", err)
		}
		return out.Checks
	}

	wantOuter := detect.PlainSQL // "no layer": plain SQL or a custom archive
	switch {
	case m.Encryption != nil:
		wantOuter = detect.Age
	case m.Compression == "gzip":
		wantOuter = detect.Gzip
	case m.Compression == "zstd":
		wantOuter = detect.Zstd
	}
	noLayer := outer == detect.PlainSQL || outer == detect.PostgresCustom || outer == detect.MongoArchive
	if outer != wantOuter && (wantOuter != detect.PlainSQL || !noLayer) {
		out.add(CheckLayers, Fail, "the object starts as %s but the manifest says encryption=%t compression=%s", outer, m.Encryption != nil, m.Compression)
		return out.Checks
	}
	out.add(CheckLayers, OK, "outer layer %s, as the manifest says", describe(outer))

	if outer == detect.Age {
		reason := "the backup is encrypted: its dump format and decompression need the identity (age support is not built into this version yet)"
		out.add(CheckFormat, Skip, "%s", reason)
		out.add(CheckDecompress, Skip, "%s", reason)
		return out.Checks
	}

	inner := io.Reader(br)
	var closer io.Closer
	if outer == detect.Gzip || outer == detect.Zstd {
		c, ok := comps[string(outer)]
		if !ok || c == nil {
			out.add(CheckDecompress, Skip, "no %s compressor is available in this build", outer)
			return out.Checks
		}
		zr, err := c.Unwrap(br)
		if err != nil {
			out.add(CheckDecompress, Fail, "cannot start decompression: %v", err)
			return out.Checks
		}
		closer = zr
		inner = bufio.NewReader(zr)
	}
	if closer != nil {
		defer func() { _ = closer.Close() }()
	}
	ibr, ok := inner.(*bufio.Reader)
	if !ok {
		ibr = bufio.NewReader(inner)
	}

	format, err := detect.Detect(ibr)
	switch {
	case errors.Is(err, detect.ErrEmpty):
		out.add(CheckFormat, Fail, "the dump is empty")
	case err != nil:
		out.add(CheckFormat, Fail, "%v", err)
	case m.Format == "custom" && format != detect.PostgresCustom:
		out.add(CheckFormat, Fail, "the manifest says custom, but the dump does not start with PGDMP (it looks like %s)", format)
	case m.Format == "archive" && format != detect.MongoArchive:
		out.add(CheckFormat, Fail, "the manifest says archive, but the dump is not a mongodump archive (it looks like %s)", format)
	case m.Format == "plain" && format != detect.PlainSQL:
		out.add(CheckFormat, Fail, "the manifest says plain, but the dump looks like %s", format)
	default:
		out.add(CheckFormat, OK, "%s dump, as the manifest says", m.Format)
	}

	// Reading to the end makes the decompressor check its integrity trailer.
	// Stop one byte past the recorded size: a hostile stream that expands without
	// end must not run for hours.
	var raw int64
	tail := &tailBuffer{max: len(plainTrailer) + 2048}
	_, err = io.Copy(io.MultiWriter(countWriter{&raw}, tail), io.LimitReader(ibr, m.RawSizeBytes+1))
	switch {
	case err != nil:
		out.add(CheckDecompress, Fail, "the compressed stream is damaged after %d bytes: %v", raw, err)
	case raw > m.RawSizeBytes:
		out.add(CheckDecompress, Fail, "the dump expands beyond the %d bytes the manifest records (stopped reading)", m.RawSizeBytes)
	case raw != m.RawSizeBytes:
		out.add(CheckDecompress, Fail, "the dump has %d bytes, the manifest says %d", raw, m.RawSizeBytes)
	default:
		out.add(CheckDecompress, OK, "decompresses cleanly to %d bytes", raw)
	}
	// Amend the format finding with what the whole stream showed. Restore refuses a
	// plain dump without pg_dump's closing marker, so verify must too: a plain dump cut
	// off mid-statement is otherwise a clean stream.
	for i := range out.Checks {
		c := &out.Checks[i]
		if c.Name != CheckFormat || c.Status != OK || raw != m.RawSizeBytes {
			continue
		}
		switch m.Format {
		case "plain":
			// pg_dump may write lines after its marker; mysqldump does not.
			trailer, ended := plainTrailer, bytes.Contains(tail.Bytes(), []byte(plainTrailer))
			if m.Database.Type == "mysql" || m.Database.Type == "mariadb" {
				trailer, ended = mysqlTrailer, database.LastLineStarts(tail.Bytes(), mysqlTrailer)
			}
			if ended {
				c.Detail = "plain dump, ends with the dump tool's closing marker"
			} else {
				c.Status, c.Detail = Fail, fmt.Sprintf("the plain dump does not end with %q: it was cut off", trailer)
			}
		case "archive":
			c.Detail = "mongodump archive (its end is not checked)"
		case "custom":
			c.Detail = "custom archive, starts with PGDMP (its end is not checked)"
		}
	}
	return out.Checks
}

// plainTrailer is the last line pg_dump writes in a plain dump.
const plainTrailer = "-- PostgreSQL database dump complete"

// mysqlTrailer is the last line of a mysqldump or mariadb-dump.
const mysqlTrailer = "-- Dump completed"

// tailBuffer keeps the last max bytes written to it.
type tailBuffer struct {
	max int
	buf []byte
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.buf = append(t.buf, p...)
	if len(t.buf) > 2*t.max {
		t.buf = append([]byte(nil), t.buf[len(t.buf)-t.max:]...)
	}
	return len(p), nil
}

func (t *tailBuffer) Bytes() []byte {
	if len(t.buf) > t.max {
		return t.buf[len(t.buf)-t.max:]
	}
	return t.buf
}

// sizeText is the byte count, or "more than N" when reading stopped at the limit.
func sizeText(stored, want int64) string {
	if stored > want {
		return fmt.Sprintf("more than %d", want)
	}
	return fmt.Sprintf("%d", stored)
}

func describe(f detect.Format) string {
	if f == detect.PlainSQL || f == detect.PostgresCustom || f == detect.MongoArchive {
		return "none"
	}
	return string(f)
}

// trackedReader remembers the first read error from storage (or the context),
// so a failure of storage is not mistaken for a damaged backup.
type trackedReader struct {
	ctx context.Context
	r   io.Reader
	err error
}

func (t *trackedReader) Read(p []byte) (int, error) {
	if err := t.ctx.Err(); err != nil {
		t.err = err
		return 0, err
	}
	n, err := t.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) && t.err == nil {
		t.err = err
	}
	return n, err
}

type countWriter struct{ n *int64 }

func (c countWriter) Write(p []byte) (int, error) { *c.n += int64(len(p)); return len(p), nil }
