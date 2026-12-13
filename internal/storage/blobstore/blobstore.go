// Package blobstore implements storage.Storage on a gocloud.dev/blob bucket. The
// cloud backends (s3, azure, gcs) are thin factories that open the right bucket
// and hand it to this package, so streaming, abort and listing rules live once.
//
// Uploads stream: Put reads the source in bounded parts, so memory use is a few
// part buffers however large the dump is, and an object only becomes visible when
// the upload is committed. If the source fails or the context is cancelled the
// upload is aborted: nothing appears under the key and an existing object stays as
// it was.
package blobstore

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"gocloud.dev/blob"
	"gocloud.dev/gcerrors"

	"github.com/YOUR_ORG/bunker/internal/storage"
)

const (
	// DefaultPartSize is the upload part size; memory use is PartSize x Concurrency.
	// With S3's 10,000-part limit it caps one object at about 320 GB.
	DefaultPartSize    = 32 << 20
	DefaultConcurrency = 4
)

// Store is a storage backed by a blob bucket (already scoped to any key prefix).
type Store struct {
	Bkt         *blob.Bucket
	Abort       func(key, uploadID string) // aborts a multipart upload; nil if the backend has none
	PartSize    int
	Concurrency int
}

var _ storage.Storage = (*Store)(nil)

// New wraps b with the default part size and concurrency.
func New(b *blob.Bucket) *Store {
	return &Store{Bkt: b, PartSize: DefaultPartSize, Concurrency: DefaultConcurrency}
}

// NormalisePrefix makes a configured prefix "folder/" form, or "" for none.
func NormalisePrefix(p string) (string, error) {
	if strings.HasPrefix(strings.TrimSpace(p), "//") {
		return "", errors.New("invalid prefix: must be a relative folder path with single forward slashes")
	}
	p = strings.Trim(strings.TrimSpace(p), "/")
	if p == "" {
		return "", nil
	}
	if err := storage.ValidatePrefix(p); err != nil {
		return "", fmt.Errorf("invalid prefix: %w", err)
	}
	return p + "/", nil
}

// Put streams r into key. A failing source or a cancelled
// context aborts the upload and leaves nothing visible. One exception: if the
// context is cancelled while the final "complete" request is in flight, the server
// may still commit it; the object is whole but has no manifest (`list` shows
// "no manifest" and retention never counts it). Put does not delete the key then,
// because that could destroy the previous good object it was replacing.
//
// The source goes straight to the uploader (never through a pipe we close
// ourselves): a pipe closed "cleanly" after a source error would look like the end
// of the dump and commit a truncated object. Failures are aborted by the uploader
// itself, but it does that with the caller's context, which is useless after a
// cancel, so Put aborts again on a fresh context using the upload ID in the error.
func (s *Store) Put(ctx context.Context, key string, r io.Reader) error {
	if err := storage.ValidateKey(key); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// A source error must abort the write, never end it: some blob drivers would
	// otherwise commit what they already have.
	wctx, cancel := context.WithCancel(ctx)
	defer cancel()
	src := &cancelOnError{r: r, cancel: cancel}
	err := s.Bkt.Upload(wctx, key, src, &blob.WriterOptions{
		BufferSize:     s.PartSize,
		MaxConcurrency: s.Concurrency,
		ContentType:    "application/octet-stream",
	})
	if err == nil {
		return nil
	}
	var up interface{ UploadID() string }
	if errors.As(err, &up) && s.Abort != nil {
		s.Abort(key, up.UploadID())
	}
	if cerr := ctx.Err(); cerr != nil {
		return cerr
	}
	if src.err != nil {
		return src.err // the dump's own failure, not the abort it caused
	}
	return fmt.Errorf("uploading %q: %w", key, err)
}

// cancelOnError cancels a context when its source fails.
type cancelOnError struct {
	r      io.Reader
	cancel context.CancelFunc
	err    error // the first non-EOF error from r
}

func (c *cancelOnError) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		if c.err == nil {
			c.err = err
		}
		c.cancel()
	}
	return n, err
}

// Get opens key. ctx covers the lifetime of the stream.
func (s *Store) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	if err := storage.ValidateKey(key); err != nil {
		return nil, err
	}
	rc, err := s.Bkt.NewReader(ctx, key, nil)
	if err != nil {
		if gcerrors.Code(err) == gcerrors.NotFound {
			return nil, fmt.Errorf("%w: %s", storage.ErrNotFound, key)
		}
		return nil, fmt.Errorf("opening %q: %w", key, err)
	}
	return &ctxReadCloser{ctx: ctx, rc: rc}, nil
}

// ctxReadCloser ends a stream when its context ends, whatever the backend does: the
// Storage contract says ctx covers the lifetime of the stream.
type ctxReadCloser struct {
	ctx context.Context
	rc  io.ReadCloser
}

func (c *ctxReadCloser) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.rc.Read(p)
}

func (c *ctxReadCloser) Close() error { return c.rc.Close() }

// List returns every object whose key starts with prefix, sorted by key. A
// listing error fails the call instead of returning a shorter list, because
// retention acts on what List returns.
func (s *Store) List(ctx context.Context, prefix string) ([]storage.Object, error) {
	if err := storage.ValidatePrefix(prefix); err != nil {
		return nil, err
	}
	it := s.Bkt.List(&blob.ListOptions{Prefix: prefix})
	var out []storage.Object
	for {
		o, err := it.Next(ctx)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("listing %q: %w", prefix, err)
		}
		if o.IsDir {
			continue
		}
		// Keys that bunker could never address (made by other tools) are not backups.
		if storage.ValidateKey(o.Key) != nil {
			continue
		}
		out = append(out, storage.Object{Key: o.Key, Size: o.Size, ModTime: o.ModTime})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// Delete removes key. A missing key wraps storage.ErrNotFound.
func (s *Store) Delete(ctx context.Context, key string) error {
	if err := storage.ValidateKey(key); err != nil {
		return err
	}
	if err := s.Bkt.Delete(ctx, key); err != nil {
		if gcerrors.Code(err) == gcerrors.NotFound {
			return fmt.Errorf("%w: %s", storage.ErrNotFound, key)
		}
		return fmt.Errorf("deleting %q: %w", key, err)
	}
	return nil
}
