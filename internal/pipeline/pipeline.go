// Package pipeline wires a backup together:
//
//	database -> compress -> encrypt -> sha256/size tee -> io.Pipe -> storage
//
// Nothing is buffered: the dump flows through an unbuffered io.Pipe, so
// memory use does not depend on the dump size. Errors travel both ways. If
// the dump (or a compressor or encryptor) fails, the storage's reader gets
// that error, so the object is never committed. If storage fails, the dump is
// cancelled and its writes fail, so the child process stops.
package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"strings"
	"time"

	"github.com/YOUR_ORG/bunker/internal/compress"
	"github.com/YOUR_ORG/bunker/internal/database"
	"github.com/YOUR_ORG/bunker/internal/storage"
)

// Encryptor wraps a stream with encryption. It is implemented by
// internal/crypto. Close must flush and must not close the destination.
type Encryptor interface {
	Wrap(w io.Writer) (io.WriteCloser, error)
}

// BackupParams describe one backup.
type BackupParams struct {
	DB         database.Database
	DBOptions  database.BackupOptions // Compressed is set by the pipeline
	Compressor compress.Compressor
	Encryptor  Encryptor // nil: no encryption
	Store      storage.Storage
	Key        string // object key, see ObjectKey
}

// Result describes a stored backup. It feeds the manifest.
type Result struct {
	Key      string
	SHA256   string        // hex, over the stored bytes (after compression and encryption)
	Size     int64         // stored bytes
	RawSize  int64         // bytes the dump tool produced
	Duration time.Duration // wall time of the whole backup
}

// Backup streams a dump into storage under p.Key. It returns only after the
// dump, compression and upload have all finished, and on any error nothing is
// left visible under the key.
func Backup(ctx context.Context, p BackupParams) (Result, error) {
	start := time.Now()
	switch {
	case p.DB == nil:
		return Result{}, errors.New("backup: no database given")
	case p.Compressor == nil:
		return Result{}, errors.New("backup: no compressor given")
	case p.Store == nil:
		return Result{}, errors.New("backup: no storage given")
	}
	if err := storage.ValidateKey(p.Key); err != nil {
		return Result{}, fmt.Errorf("backup: %w", err)
	}
	opts := p.DBOptions
	opts.Compressed = p.Compressor.Name() != "none"
	if err := opts.Validate(); err != nil {
		return Result{}, fmt.Errorf("backup: %w", err)
	}

	parent := ctx
	// Cancelling this context stops the dump (and kills its child process)
	// as soon as storage fails.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	pr, pw := io.Pipe()
	defer func() { _ = pr.CloseWithError(errors.New("backup ended")) }() // frees the producer even if Put panics
	tee := &teeWriter{w: pw, h: sha256.New()}
	raw := &counter{}

	prodDone := make(chan error, 1)
	go func() {
		err := produce(ctx, p, opts, tee, raw)
		if err != nil {
			pw.CloseWithError(err) // storage sees the failure, never a clean EOF
		} else {
			_ = pw.Close()
		}
		prodDone <- err
	}()

	putErr := p.Store.Put(ctx, p.Key, pr)
	if putErr != nil {
		cancel()
	}
	// Unblock the producer if storage stopped reading (it gets putErr).
	if putErr != nil {
		_ = pr.CloseWithError(putErr)
	} else {
		_ = pr.Close()
	}
	prodErr := <-prodDone

	if putErr == nil && prodErr != nil {
		// Storage reported success although the stream failed (it ignored the
		// reader's error). Never leave that object behind.
		dctx := context.WithoutCancel(parent)
		if derr := p.Store.Delete(dctx, p.Key); derr != nil && !errors.Is(derr, storage.ErrNotFound) {
			prodErr = fmt.Errorf("%w (storage accepted the truncated object and it could not be removed, delete %q by hand: %w)", prodErr, p.Key, derr)
		}
	}
	if putErr != nil && parent.Err() == nil {
		// Storage failed first: the producer's error is only the symptom
		// (its child was killed), so report the storage error alone.
		prodErr = nil
	}
	if err := firstError(putErr, prodErr); err != nil {
		return Result{}, fmt.Errorf("backup to %q: %w", p.Key, err)
	}
	return Result{
		Key:      p.Key,
		SHA256:   hex.EncodeToString(tee.h.Sum(nil)),
		Size:     tee.n,
		RawSize:  raw.n,
		Duration: time.Since(start),
	}, nil
}

// firstError picks the most useful error: the root cause when one side only
// echoes the other's failure through the pipe.
func firstError(putErr, prodErr error) error {
	switch {
	case putErr == nil && prodErr == nil:
		return nil
	case putErr == nil:
		return prodErr
	case prodErr == nil:
		return putErr
	case errors.Is(putErr, prodErr):
		return prodErr // storage only re-reported the dump's error
	case errors.Is(prodErr, putErr):
		return putErr
	}
	return errors.Join(putErr, prodErr)
}

// produce runs the database through compression and encryption into out.
func produce(ctx context.Context, p BackupParams, opts database.BackupOptions, out io.Writer, raw *counter) (err error) {
	top := out
	var enc io.WriteCloser
	if p.Encryptor != nil {
		enc, err = p.Encryptor.Wrap(out)
		if err != nil {
			return fmt.Errorf("starting encryption: %w", err)
		}
		top = enc
	}
	comp, err := p.Compressor.Wrap(top)
	if err != nil {
		if enc != nil {
			_ = enc.Close()
		}
		return fmt.Errorf("starting %s compression: %w", p.Compressor.Name(), err)
	}
	raw.w = comp

	dbErr := p.DB.Backup(ctx, opts, raw)
	// Always close, to release encoder goroutines, even after a failure.
	compErr := comp.Close()
	var encErr error
	if enc != nil {
		encErr = enc.Close()
	}
	if dbErr == nil {
		// A driver that returns nil after cancellation must not commit a truncated dump.
		dbErr = ctx.Err()
	}
	switch {
	case dbErr != nil:
		return fmt.Errorf("dumping %s: %w", p.DB.Name(), dbErr)
	case compErr != nil:
		return fmt.Errorf("finishing %s compression: %w", p.Compressor.Name(), compErr)
	case encErr != nil:
		return fmt.Errorf("finishing encryption: %w", encErr)
	}
	return nil
}

// counter counts the bytes written through it.
type counter struct {
	w io.Writer
	n int64
}

func (c *counter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// teeWriter hashes and counts the bytes that were accepted downstream.
type teeWriter struct {
	w io.Writer
	h hash.Hash
	n int64
}

func (t *teeWriter) Write(p []byte) (int, error) {
	n, err := t.w.Write(p)
	t.h.Write(p[:n])
	t.n += int64(n)
	return n, err
}

// ObjectKey builds the storage key
// "<db-name>/<UTC timestamp, to the millisecond>.<format><compress-ext>[.age]".
// Storage replaces an existing key, so the timestamp has millisecond
// resolution to keep two runs in the same second apart. format must be
// resolved by the caller ("custom", "plain" or "archive"): empty is refused, because the
// extension would then guess the config's format.
func ObjectKey(dbName string, t time.Time, format string, c compress.Compressor, encrypted bool) (string, error) {
	if dbName == "" || strings.ContainsAny(dbName, "/\\") || dbName == "." || dbName == ".." {
		return "", fmt.Errorf("invalid database name %q for a storage key: it must be a single folder name", dbName)
	}
	var ext string
	switch format {
	case database.FormatCustom:
		ext = "dump"
	case database.FormatPlain:
		ext = "sql"
	case database.FormatArchive:
		ext = "archive"
	default:
		return "", fmt.Errorf("invalid backup format %q", format)
	}
	key := dbName + "/" + t.UTC().Format("2006-01-02T15-04-05.000Z") + "." + ext + c.Ext()
	if encrypted {
		key += ".age"
	}
	if err := storage.ValidateKey(key); err != nil {
		return "", err
	}
	return key, nil
}
