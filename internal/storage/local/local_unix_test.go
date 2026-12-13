//go:build !windows

package local

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Links planted inside a shared backup folder must not redirect bunker.
func TestSymlinksAreNeverFollowed(t *testing.T) {
	t.Parallel()

	s, root := newStore(t)
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secret, []byte("do not read"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "linkdir")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "db"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(root, "db", "link.dump")); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	if err := s.Put(ctx, "linkdir/evil.dump", strings.NewReader("x")); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Errorf("Put through a linked folder = %v", err)
	}
	if _, err := os.Stat(filepath.Join(outside, "evil.dump")); err == nil {
		t.Error("a file was written outside the storage")
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 1 {
		t.Errorf("the outside folder changed: %v", entries)
	}
	if _, err := s.Get(ctx, "linkdir/secret.txt"); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Errorf("Get through a linked folder = %v", err)
	}
	if _, err := s.Get(ctx, "db/link.dump"); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Errorf("Get of a linked file = %v", err)
	}
	if err := s.Delete(ctx, "db/link.dump"); err == nil {
		t.Error("Delete of a linked file should be refused")
	}
	if _, err := os.Stat(secret); err != nil {
		t.Error("the link target was deleted")
	}
	objs, err := s.List(ctx, "")
	if err != nil || len(objs) != 0 {
		t.Errorf("List = %v, %v: links are not objects", objs, err)
	}
	if _, err := s.List(ctx, "linkdir/"); err == nil {
		t.Error("List through a linked folder should be refused")
	}
}

func TestRootMayBeASymlink(t *testing.T) {
	t.Parallel()

	real := t.TempDir()
	link := filepath.Join(t.TempDir(), "mnt")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	s, err := New(link)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := s.Put(ctx, "db/a.dump", strings.NewReader("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(real, "db", "a.dump")); err != nil {
		t.Errorf("object not in the link's target: %v", err)
	}
	if objs, err := s.List(ctx, ""); err != nil || len(objs) != 1 || objs[0].Key != "db/a.dump" {
		t.Errorf("List = %v, %v", objs, err)
	}
}

func TestUnreadableDirectoryFailsListInsteadOfShorteningIt(t *testing.T) {
	t.Parallel()

	if os.Geteuid() == 0 {
		t.Skip("root can read everything")
	}
	s, root := newStore(t)
	ctx := context.Background()
	for _, k := range []string{"a/1.dump", "b/2.dump"} {
		if err := s.Put(ctx, k, strings.NewReader("x")); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(filepath.Join(root, "b"), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(root, "b"), 0o750) })
	if objs, err := s.List(ctx, ""); err == nil {
		t.Errorf("List = %v with no error: an incomplete list would make retention delete the wrong backups", objs)
	}
}
