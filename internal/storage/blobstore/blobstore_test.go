package blobstore

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"gocloud.dev/blob"
	"gocloud.dev/blob/fileblob"
	"gocloud.dev/blob/memblob"

	"github.com/YOUR_ORG/bunker/internal/storage"
	"github.com/YOUR_ORG/bunker/internal/storage/storagetest"
)

// The in-memory bucket speaks the same gocloud interface as S3, so the shared
// contract suite checks bunker's own logic (key validation, error mapping, abort
// on a failing source, listing) in `make test`. Integration tests run the same
// suite against a real S3-compatible server.
func TestContractOnAMemoryBucket(t *testing.T) {
	storagetest.Suite(t, func(t *testing.T) storage.Storage {
		b := memblob.OpenBucket(nil)
		t.Cleanup(func() { _ = b.Close() })
		return New(b)
	})
}

func TestContractWithAPrefix(t *testing.T) {
	storagetest.Suite(t, func(t *testing.T) storage.Storage {
		b := memblob.OpenBucket(nil)
		t.Cleanup(func() { _ = b.Close() })
		return New(blob.PrefixedBucket(b, "bunker/prod/"))
	})
}

// Objects live below the prefix in the bucket, are listed relative to it, and the
// store cannot see anything outside it. (PrefixedBucket closes the bucket it wraps,
// so the test inspects the same folder through a second handle.)
func TestPrefixScopesTheStore(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	open := func() *blob.Bucket {
		b, err := fileblob.OpenBucket(dir, &fileblob.Options{NoTempDir: true, Metadata: fileblob.MetadataDontWrite})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = b.Close() })
		return b
	}
	raw := open()
	ctx := context.Background()
	for _, k := range []string{"bunker/orders/a.dump", "other/secret.dump", "bunker-eu/b.dump", "root.dump"} {
		if err := raw.WriteAll(ctx, k, []byte("x"), nil); err != nil {
			t.Fatal(err)
		}
	}
	s := New(blob.PrefixedBucket(open(), "bunker/"))
	objs, err := s.List(ctx, "")
	if err != nil || len(objs) != 1 || objs[0].Key != "orders/a.dump" {
		t.Fatalf("List = %+v, %v: only objects below the prefix, with keys relative to it", objs, err)
	}
	if err := s.Put(ctx, "orders/new.dump", strings.NewReader("data")); err != nil {
		t.Fatal(err)
	}
	if ok, err := raw.Exists(ctx, "bunker/orders/new.dump"); err != nil || !ok {
		t.Errorf("the object was not written below the prefix (%v)", err)
	}
	for _, k := range []string{"other/secret.dump", "../other/secret.dump", "root.dump"} {
		if _, err := s.Get(ctx, k); err == nil {
			t.Errorf("Get(%q) reached outside the prefix", k)
		}
	}
	if err := s.Delete(ctx, "other/secret.dump"); !errors.Is(err, storage.ErrNotFound) {
		t.Errorf("Delete outside the prefix: %v", err)
	}
	if ok, err := raw.Exists(ctx, "other/secret.dump"); err != nil || !ok {
		t.Errorf("an object outside the prefix was deleted (%v)", err)
	}
}

// Keys created by other tools that bunker could never address are not listed.
func TestListSkipsKeysBunkerCannotAddress(t *testing.T) {
	t.Parallel()

	raw := memblob.OpenBucket(nil)
	t.Cleanup(func() { _ = raw.Close() })
	ctx := context.Background()
	for _, k := range []string{"db/ok.dump", "db//double.dump", "db/trailing/", "db/x.partial", "db/tab\there.dump"} {
		_ = raw.WriteAll(ctx, k, []byte("x"), nil)
	}
	objs, err := New(raw).List(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(objs) != 1 || objs[0].Key != "db/ok.dump" {
		t.Errorf("List = %+v", objs)
	}
}

// A listing error must fail the call: retention would otherwise act on a shorter list.
func TestListErrorsAreNotSwallowed(t *testing.T) {
	t.Parallel()

	raw := memblob.OpenBucket(nil)
	_ = raw.WriteAll(context.Background(), "db/a.dump", []byte("x"), nil)
	_ = raw.Close() // every later call fails
	if objs, err := New(raw).List(context.Background(), ""); err == nil {
		t.Errorf("List on a broken bucket returned %+v and no error", objs)
	}
}

// Uploads are multipart with bounded parts; a source of many parts round-trips
// byte for byte.
func TestLargeObjectRoundTripsInParts(t *testing.T) {
	t.Parallel()

	b := memblob.OpenBucket(nil)
	t.Cleanup(func() { _ = b.Close() })
	s := New(b)
	s.PartSize = 1 << 20
	data := bytes.Repeat([]byte("0123456789abcdef"), 5<<18) // 20 MiB
	if err := s.Put(context.Background(), "db/big.dump", bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	rc, err := s.Get(context.Background(), "db/big.dump")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rc.Close() }()
	got, err := io.ReadAll(rc)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("round trip: err = %v, equal = %v", err, bytes.Equal(got, data))
	}
	objs, _ := s.List(context.Background(), "db/")
	if len(objs) != 1 || objs[0].Size != int64(len(data)) {
		t.Errorf("List = %+v", objs)
	}
}

func TestNormalisePrefix(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]string{
		"": "", "  ": "", "/": "", "bunker": "bunker/", "bunker/": "bunker/", "/bunker/prod/": "bunker/prod/", " a/b ": "a/b/",
	} {
		if got, err := NormalisePrefix(in); err != nil || got != want {
			t.Errorf("NormalisePrefix(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"../x", "a/../b", "a//b", "a\\b", "a\x00b", "a/./b"} {
		if _, err := NormalisePrefix(bad); err == nil {
			t.Errorf("NormalisePrefix(%q) accepted", bad)
		}
	}
}
