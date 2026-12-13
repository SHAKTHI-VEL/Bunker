// Package local stores backups in a directory: a local disk, or any mounted
// share such as NFS.
//
// Writes are atomic. Put streams into a hidden ".<random>.partial" file in the
// object's folder, fsyncs it, renames it into place and fsyncs the
// directories, so a crash, a full disk, a cancelled run or a failing source
// never leaves something that looks like a complete object. List and Get never
// show .partial files. (The partial's name is short and fixed-length on
// purpose: appending to the object's name would fail for names near the file
// system's 255-byte limit.)
//
// The storage root must already exist: if a share is not mounted, bunker must
// not quietly create the directory and write backups to the local disk below
// the mount point. Directories below the root are created as needed.
//
// Every file operation goes through an os.Root, so a path can never leave the
// storage root, even if someone with write access to a shared folder swaps a
// directory for a symbolic link while bunker is working. In addition, bunker
// never follows links inside the root: a link is reported as an error rather
// than read or written through. The root itself may be a link.
package local

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/storage"
)

const (
	dirMode  = 0o750
	fileMode = 0o640
)

// Store is a storage backed by a directory.
type Store struct {
	root string
	ops  fileOps
}

var _ storage.Storage = (*Store)(nil)

// fileOps are the durability steps, replaceable in tests so their order
// (sync file, rename, sync directories) can be checked. Paths are relative to
// the storage root, with "." for the root itself.
type fileOps struct {
	syncFile func(*os.File) error
	rename   func(root *os.Root, oldname, newname string) error
	syncDir  func(root *os.Root, dir string) error
}

func defaultOps() fileOps {
	return fileOps{
		syncFile: func(f *os.File) error { return f.Sync() },
		rename:   func(root *os.Root, oldname, newname string) error { return root.Rename(oldname, newname) },
		syncDir:  syncDir,
	}
}

// New returns a store rooted at root, which must be an absolute path.
func New(root string) (*Store, error) {
	if root == "" {
		return nil, errors.New("local storage needs a path")
	}
	if !filepath.IsAbs(root) {
		return nil, fmt.Errorf("local storage path %q must be absolute: a relative path depends on the working directory", root)
	}
	return &Store{root: filepath.Clean(root), ops: defaultOps()}, nil
}

// Factory is the storage.Factory for type "local".
func Factory(_ string, cfg config.Storage) (storage.Storage, error) { return New(cfg.Path) }

// open resolves the root (it may be a link), checks it is a directory and
// opens it as an os.Root. The caller closes it.
func (s *Store) open() (*os.Root, error) {
	r, err := filepath.EvalSymlinks(s.root)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("storage path %s does not exist: create the directory, or mount the share, before running bunker", s.root)
		}
		return nil, fmt.Errorf("resolving storage path %s: %w", s.root, err)
	}
	fi, err := os.Stat(r)
	if err != nil {
		return nil, fmt.Errorf("checking storage path %s: %w", s.root, err)
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("storage path %s is not a directory", s.root)
	}
	root, err := os.OpenRoot(r)
	if err != nil {
		return nil, fmt.Errorf("opening storage path %s: %w", s.root, err)
	}
	return root, nil
}

// errNotDir means a path component is a file where a folder was expected.
var errNotDir = errors.New("is a file, not a directory")

// safeDir checks the folder rel (slash-separated, "." for the root), refusing
// links. With create it makes missing folders and reports the folders whose
// entries were added (their parents need syncing); without, a missing folder
// is reported as !exists.
func safeDir(root *os.Root, rel string, create bool) (exists bool, created []string, err error) {
	if rel == "." || rel == "" {
		return true, nil, nil
	}
	cur := "."
	for _, comp := range strings.Split(rel, "/") {
		next := path.Join(cur, comp)
		os := filepath.FromSlash(next)
		fi, lerr := root.Lstat(os)
		if errors.Is(lerr, fs.ErrNotExist) {
			if !create {
				return false, nil, nil
			}
			if merr := root.Mkdir(os, dirMode); merr != nil && !errors.Is(merr, fs.ErrExist) {
				return false, nil, fmt.Errorf("creating folder %s: %w", next, merr)
			}
			created = append(created, cur)
			fi, lerr = root.Lstat(os) // a racing link must not be accepted
		}
		switch {
		case lerr != nil:
			return false, nil, fmt.Errorf("checking %s: %w", next, lerr)
		case fi.Mode()&fs.ModeSymlink != 0:
			return false, nil, fmt.Errorf("%s is a symbolic link: bunker does not follow links inside a storage", next)
		case !fi.IsDir():
			return false, nil, fmt.Errorf("%s %w", next, errNotDir)
		}
		cur = next
	}
	return true, created, nil
}

func notFound(op, key string) error {
	return fmt.Errorf("%s %q: %w", op, key, storage.ErrNotFound)
}

// Put implements storage.Storage.
//
// Cancellation: Put checks ctx between reads, so it stops promptly when the
// source keeps delivering data. A Read that is already blocked cannot be
// interrupted; the caller must unblock it (the pipeline closes the pipe and
// stops the producer when the context ends).
func (s *Store) Put(ctx context.Context, key string, r io.Reader) (err error) {
	if err := storage.ValidateKey(key); err != nil {
		return err
	}
	if r == nil {
		return errors.New("storing an object: no data given")
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("storing %q: %w", key, err)
	}
	root, err := s.open()
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	dir := path.Dir(key)
	_, created, err := safeDir(root, dir, true)
	if err != nil {
		return fmt.Errorf("storing %q: %w", key, err)
	}
	if fi, lerr := root.Lstat(filepath.FromSlash(key)); lerr == nil && fi.IsDir() {
		return fmt.Errorf("storing %q: a folder with that name exists", key)
	}

	var suffix [6]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return fmt.Errorf("storing %q: %w", key, err)
	}
	// A unique name lets two runs write the same key at once (the last rename
	// wins), and a stale partial from a crash never blocks a new upload.
	tmp := path.Join(dir, "."+hex.EncodeToString(suffix[:])+storage.PartialSuffix)
	f, err := root.OpenFile(filepath.FromSlash(tmp), os.O_WRONLY|os.O_CREATE|os.O_EXCL, fileMode)
	if err != nil {
		return fmt.Errorf("storing %q: creating the temporary file: %w", key, err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = f.Close()
			_ = root.Remove(filepath.FromSlash(tmp))
		}
	}()

	if _, err := io.Copy(f, &ctxReader{ctx: ctx, r: r}); err != nil {
		if cerr := ctx.Err(); cerr != nil {
			return fmt.Errorf("storing %q: %w", key, cerr)
		}
		return fmt.Errorf("storing %q: %w", key, err)
	}
	if err := s.ops.syncFile(f); err != nil {
		return fmt.Errorf("storing %q: syncing to disk: %w", key, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("storing %q: closing: %w", key, err)
	}
	if err := ctx.Err(); err != nil { // a last chance to abort before the object appears
		return fmt.Errorf("storing %q: %w", key, err)
	}
	if err := s.ops.rename(root, filepath.FromSlash(tmp), filepath.FromSlash(key)); err != nil {
		return fmt.Errorf("storing %q: moving into place: %w", key, err)
	}
	committed = true

	// The object is in place; make the names durable too.
	for _, d := range append([]string{dir}, created...) {
		if err := s.ops.syncDir(root, filepath.FromSlash(d)); err != nil {
			return fmt.Errorf("object %q was written but its folder could not be synced: %w", key, err)
		}
	}
	return nil
}

// Get implements storage.Storage.
func (s *Store) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	if err := storage.ValidateKey(key); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("getting %q: %w", key, err)
	}
	root, err := s.open()
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	ok, err := locate(root, key)
	if err != nil {
		return nil, fmt.Errorf("getting %q: %w", key, err)
	}
	if !ok {
		return nil, notFound("getting", key)
	}
	f, err := root.Open(filepath.FromSlash(key))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, notFound("getting", key)
		}
		return nil, fmt.Errorf("getting %q: %w", key, err)
	}
	// What was opened must be what was checked: a regular file, not something
	// swapped in between (a FIFO would block a read forever).
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, notFound("getting", key)
	}
	return &fileReader{ctx: ctx, f: f}, nil
}

// locate reports whether key is a regular file (not a link, folder or special
// file), refusing links on the way.
func locate(root *os.Root, key string) (bool, error) {
	ok, _, err := safeDir(root, path.Dir(key), false)
	if errors.Is(err, errNotDir) {
		return false, nil // a file where a folder should be: no such object
	}
	if err != nil || !ok {
		return false, err
	}
	name := filepath.FromSlash(key)
	fi, err := root.Lstat(name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	case err != nil:
		return false, err
	case fi.Mode()&fs.ModeSymlink != 0:
		return false, fmt.Errorf("%s is a symbolic link: bunker does not follow links inside a storage", key)
	}
	return fi.Mode().IsRegular(), nil // a folder or special file is not an object
}

// Delete implements storage.Storage.
func (s *Store) Delete(ctx context.Context, key string) error {
	if err := storage.ValidateKey(key); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("deleting %q: %w", key, err)
	}
	root, err := s.open()
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	ok, err := locate(root, key)
	if err != nil {
		return fmt.Errorf("deleting %q: %w", key, err)
	}
	if !ok {
		return notFound("deleting", key)
	}
	if err := root.Remove(filepath.FromSlash(key)); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return notFound("deleting", key)
		}
		return fmt.Errorf("deleting %q: %w", key, err)
	}
	// A deletion that is not durable could bring a backup back after a crash.
	if err := s.ops.syncDir(root, filepath.FromSlash(path.Dir(key))); err != nil {
		return fmt.Errorf("deleted %q but could not sync its folder: %w", key, err)
	}
	return nil
}

// List implements storage.Storage. Keys come back sorted. There are no pages:
// the walk is a single pass that skips folders which cannot hold a match. A
// folder that cannot be read is an error, never a silently shorter list.
func (s *Store) List(ctx context.Context, prefix string) ([]storage.Object, error) {
	if err := storage.ValidatePrefix(prefix); err != nil {
		return nil, err
	}
	root, err := s.open()
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	// Start at the deepest folder the prefix names ("orders/2026" starts in "orders").
	start := "."
	if i := strings.LastIndex(prefix, "/"); i > 0 {
		start = prefix[:i]
	}
	ok, _, err := safeDir(root, start, false)
	if errors.Is(err, errNotDir) {
		return nil, nil // the prefix runs through a file: nothing can match
	}
	if err != nil {
		return nil, fmt.Errorf("listing %q: %w", prefix, err)
	}
	if !ok {
		return nil, nil
	}

	var out []storage.Object
	err = fs.WalkDir(root.FS(), start, func(p string, d fs.DirEntry, werr error) error {
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		if werr != nil {
			if errors.Is(werr, fs.ErrNotExist) {
				return nil // removed while walking
			}
			return werr
		}
		if d.IsDir() {
			// Only folders on the way to, or under, the prefix can hold matches.
			if p != "." && !strings.HasPrefix(p+"/", prefix) && !strings.HasPrefix(prefix, p+"/") {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || strings.HasSuffix(d.Name(), storage.PartialSuffix) {
			return nil // links, special files and partials are not objects
		}
		if !strings.HasPrefix(p, prefix) {
			return nil
		}
		fi, ierr := d.Info()
		if ierr != nil {
			if errors.Is(ierr, fs.ErrNotExist) {
				return nil
			}
			return ierr
		}
		out = append(out, storage.Object{Key: p, Size: fi.Size(), ModTime: fi.ModTime().UTC()})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("listing %q: %w", prefix, err)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

// ctxReader stops a copy as soon as the context is cancelled.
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

// fileReader is the stream Get returns: its life is tied to the context.
type fileReader struct {
	ctx context.Context
	f   *os.File
}

func (r *fileReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.f.Read(p)
}

func (r *fileReader) Close() error { return r.f.Close() }

// syncDir makes a folder's entries durable. Platforms and file systems that
// cannot sync a folder (Windows, some network shares) are not an error, and
// neither is a folder bunker may traverse but not open for reading; that one
// is logged, because the entry may then not survive a crash.
func syncDir(root *os.Root, dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := root.Open(dir)
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			slog.Warn("cannot open a storage folder to sync it; the entry may not survive a crash", "folder", dir, "error", err)
			return nil
		}
		return err
	}
	serr := d.Sync()
	cerr := d.Close()
	if serr != nil && !errors.Is(serr, syscall.EINVAL) && !errors.Is(serr, errors.ErrUnsupported) {
		return serr
	}
	return cerr
}
