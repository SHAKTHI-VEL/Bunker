package local

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/storage"
	"github.com/YOUR_ORG/bunker/internal/storage/storagetest"
)

func TestContract(t *testing.T) {
	t.Parallel()
	storagetest.Suite(t, func(t *testing.T) storage.Storage {
		s, err := New(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		return s
	})
}

func newStore(t *testing.T) (*Store, string) {
	t.Helper()
	root := t.TempDir()
	s, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	return s, root
}

// leftovers lists every file under root, including hidden partials.
func leftovers(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			rel, _ := filepath.Rel(root, p)
			out = append(out, rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestNewValidates(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct{ path, want string }{
		{"", "needs a path"},
		{"relative/dir", "must be absolute"},
		{"./here", "must be absolute"},
	} {
		if _, err := New(tt.path); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("New(%q) = %v, want %q", tt.path, err, tt.want)
		}
	}
	if _, err := Factory("nfs", config.Storage{Type: "local", Path: t.TempDir()}); err != nil {
		t.Errorf("Factory: %v", err)
	}
}

// A missing root must never be created: with an unmounted share that would
// put backups on the local disk under the mount point.
func TestMissingRootIsNotCreated(t *testing.T) {
	t.Parallel()

	root := filepath.Join(t.TempDir(), "mnt", "nfs")
	s, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	err = s.Put(ctx, "db/a.dump", strings.NewReader("x"))
	if err == nil || !strings.Contains(err.Error(), "does not exist") || !strings.Contains(err.Error(), "mount the share") {
		t.Errorf("Put err = %v, want a hint to create the directory or mount the share", err)
	}
	if _, err := os.Stat(root); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the root was created (%v)", err)
	}
	if _, err := s.List(ctx, ""); err == nil {
		t.Error("List of a missing root must fail, not return an empty list")
	}
	if _, err := s.Get(ctx, "db/a.dump"); err == nil || errors.Is(err, storage.ErrNotFound) {
		t.Errorf("Get on a missing root = %v: it is an error, not 'not found'", err)
	}
}

func TestRootMustBeADirectory(t *testing.T) {
	t.Parallel()

	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, _ := New(file)
	if err := s.Put(context.Background(), "a", strings.NewReader("x")); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Errorf("err = %v", err)
	}
}

// ---- atomic write mechanics ----------------------------------------------------------

func TestPutDurabilityOrder(t *testing.T) {
	t.Parallel()

	s, root := newStore(t)
	var mu sync.Mutex
	var steps []string
	record := func(step string) {
		mu.Lock()
		steps = append(steps, step)
		mu.Unlock()
	}
	s.ops = fileOps{
		syncFile: func(f *os.File) error {
			// The data is complete and still hidden when it is synced.
			record("sync-file")
			if !strings.HasSuffix(f.Name(), ".partial") {
				t.Errorf("the object is written under %q, want a .partial name", f.Name())
			}
			if _, err := os.Stat(filepath.Join(root, "db", "a.dump")); err == nil {
				t.Error("the final name existed before the data was synced")
			}
			return f.Sync()
		},
		rename: func(r *os.Root, oldpath, newpath string) error {
			record("rename")
			if !strings.HasSuffix(oldpath, ".partial") || strings.HasSuffix(newpath, ".partial") {
				t.Errorf("rename %s -> %s", oldpath, newpath)
			}
			return r.Rename(oldpath, newpath)
		},
		syncDir: func(_ *os.Root, dir string) error {
			record("sync-dir:" + dir)
			return nil
		},
	}
	if err := s.Put(context.Background(), "db/a.dump", strings.NewReader("data")); err != nil {
		t.Fatal(err)
	}
	// db/ was new, so its parent (the root) is synced too.
	want := []string{"sync-file", "rename", "sync-dir:db", "sync-dir:."}
	if strings.Join(steps, ",") != strings.Join(want, ",") {
		t.Errorf("steps = %v, want %v: fsync the file, then rename, then fsync the directories", steps, want)
	}
}

func TestPutFailuresLeaveNothing(t *testing.T) {
	t.Parallel()

	boom := errors.New("injected")
	tests := []struct {
		name   string
		mutate func(*fileOps)
	}{
		{"sync fails", func(o *fileOps) { o.syncFile = func(*os.File) error { return boom } }},
		{"rename fails", func(o *fileOps) { o.rename = func(*os.Root, string, string) error { return boom } }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s, root := newStore(t)
			tt.mutate(&s.ops)
			err := s.Put(context.Background(), "db/a.dump", strings.NewReader("data"))
			if !errors.Is(err, boom) {
				t.Fatalf("err = %v, want it to wrap the failure", err)
			}
			if left := leftovers(t, root); len(left) != 0 {
				t.Errorf("files left behind: %v", left)
			}
		})
	}
}

func TestPartialFileExistsDuringUploadAndIsHidden(t *testing.T) {
	t.Parallel()

	s, root := newStore(t)
	pr, pw := io.Pipe()
	done := make(chan error, 1)
	go func() { done <- s.Put(context.Background(), "db/a.dump", pr) }()
	defer func() { _ = pr.CloseWithError(errors.New("test over")) }()
	wrote := make(chan error, 1)
	go func() { _, err := pw.Write([]byte("first part")); wrote <- err }()
	select {
	case err := <-wrote:
		if err != nil {
			t.Fatal(err)
		}
	case err := <-done:
		t.Fatalf("Put ended early: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("Put never read the data")
	}

	// The data is on disk under a .partial name, not under the final one.
	var partial string
	for range 200 {
		for _, f := range leftovers(t, root) {
			if strings.HasSuffix(f, ".partial") {
				partial = f
			}
		}
		if partial != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if filepath.Dir(partial) != "db" || !strings.HasPrefix(filepath.Base(partial), ".") {
		t.Fatalf("partial file = %q, want db/.<id>.partial", partial)
	}
	if _, err := os.Stat(filepath.Join(root, "db", "a.dump")); err == nil {
		t.Error("the final name exists mid-upload")
	}
	if objs, _ := s.List(context.Background(), ""); len(objs) != 0 {
		t.Errorf("List shows %v mid-upload", objs)
	}
	if _, err := s.Get(context.Background(), "db/a.dump"); !errors.Is(err, storage.ErrNotFound) {
		t.Errorf("Get mid-upload = %v", err)
	}

	_ = pw.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if left := leftovers(t, root); len(left) != 1 || left[0] != filepath.Join("db", "a.dump") {
		t.Errorf("files after the upload: %v", left)
	}
}

func TestStalePartialsAreIgnored(t *testing.T) {
	t.Parallel()

	s, root := newStore(t)
	if err := os.MkdirAll(filepath.Join(root, "db"), 0o750); err != nil {
		t.Fatal(err)
	}
	// What a crashed run leaves behind.
	if err := os.WriteFile(filepath.Join(root, "db", "a.dump.deadbeef.partial"), []byte("half"), 0o640); err != nil {
		t.Fatal(err)
	}
	if objs, err := s.List(context.Background(), ""); err != nil || len(objs) != 0 {
		t.Errorf("List = %v, %v", objs, err)
	}
	if err := s.Put(context.Background(), "db/a.dump", strings.NewReader("whole")); err != nil {
		t.Fatalf("a stale partial must not block a new upload: %v", err)
	}
}

func TestFileAndDirectoryModes(t *testing.T) {
	t.Parallel()

	s, root := newStore(t)
	if err := s.Put(context.Background(), "db/sub/a.dump", strings.NewReader("x")); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"db", filepath.Join("db", "sub"), filepath.Join("db", "sub", "a.dump")} {
		fi, err := os.Stat(filepath.Join(root, p))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm()&0o007 != 0 {
			t.Errorf("%s has mode %v: backups must not be world-accessible", p, fi.Mode().Perm())
		}
	}
}

func TestPutNilReader(t *testing.T) {
	t.Parallel()

	s, _ := newStore(t)
	if err := s.Put(context.Background(), "a", nil); err == nil {
		t.Error("Put(nil reader) should fail")
	}
}

func TestPutOverADirectoryNameFails(t *testing.T) {
	t.Parallel()

	s, root := newStore(t)
	ctx := context.Background()
	if err := s.Put(ctx, "db/a.dump", bytes.NewReader([]byte("x"))); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(ctx, "db", bytes.NewReader([]byte("x"))); err == nil {
		t.Error("an object cannot take the name of a folder")
	}
	if err := s.Put(ctx, "db/a.dump/inner", bytes.NewReader([]byte("x"))); err == nil {
		t.Error("an object cannot be created inside another object")
	}
	if left := leftovers(t, root); len(left) != 1 {
		t.Errorf("files = %v", left)
	}
}

func TestPutLongNames(t *testing.T) {
	t.Parallel()

	s, _ := newStore(t)
	ctx := context.Background()
	name := strings.Repeat("n", 255) // the longest name file systems allow
	if err := s.Put(ctx, "db/"+name, strings.NewReader("x")); err != nil {
		t.Fatalf("a valid 255-byte name must not fail because of the temporary file: %v", err)
	}
	if objs, err := s.List(ctx, "db/"); err != nil || len(objs) != 1 {
		t.Errorf("List = %v, %v", objs, err)
	}
}

func TestSyncDirFailureAfterCommitIsReportedButObjectIsWhole(t *testing.T) {
	t.Parallel()

	s, root := newStore(t)
	boom := errors.New("injected")
	s.ops.syncDir = func(*os.Root, string) error { return boom }
	err := s.Put(context.Background(), "db/a.dump", strings.NewReader("x"))
	if !errors.Is(err, boom) || !strings.Contains(err.Error(), "was written") {
		t.Errorf("err = %v, want it to say the object was written", err)
	}
	if left := leftovers(t, root); len(left) != 1 || left[0] != filepath.Join("db", "a.dump") {
		t.Errorf("files = %v", left)
	}
}

func TestDeleteSyncsFolder(t *testing.T) {
	t.Parallel()

	s, _ := newStore(t)
	ctx := context.Background()
	if err := s.Put(ctx, "db/a.dump", strings.NewReader("x")); err != nil {
		t.Fatal(err)
	}
	var synced []string
	s.ops.syncDir = func(_ *os.Root, d string) error { synced = append(synced, d); return nil }
	if err := s.Delete(ctx, "db/a.dump"); err != nil {
		t.Fatal(err)
	}
	if len(synced) != 1 || synced[0] != "db" {
		t.Errorf("synced = %v, want the object's folder", synced)
	}
}

func TestListThroughAFileIsEmpty(t *testing.T) {
	t.Parallel()

	s, _ := newStore(t)
	ctx := context.Background()
	if err := s.Put(ctx, "db/a.dump", strings.NewReader("x")); err != nil {
		t.Fatal(err)
	}
	if objs, err := s.List(ctx, "db/a.dump/"); err != nil || len(objs) != 0 {
		t.Errorf("List = %v, %v", objs, err)
	}
	if _, err := s.Get(ctx, "db/a.dump/x"); !errors.Is(err, storage.ErrNotFound) {
		t.Errorf("Get through a file = %v", err)
	}
}

func TestPartialLookalikeNamesInTheMiddleAreObjects(t *testing.T) {
	t.Parallel()

	s, _ := newStore(t)
	ctx := context.Background()
	for _, k := range []string{"a.partial.dump", "x.partial/a.dump"} {
		if err := s.Put(ctx, k, strings.NewReader("x")); err != nil {
			t.Fatalf("Put(%q): %v", k, err)
		}
	}
	objs, _ := s.List(ctx, "")
	if len(objs) != 2 {
		t.Errorf("List = %v", objs)
	}
}
