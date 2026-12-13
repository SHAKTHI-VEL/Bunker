// Package storagetest is the contract every storage.Storage must pass. Run
// Suite from a backend's own tests, with a factory returning a fresh, empty
// storage for each call.
package storagetest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"sync"
	"testing"
	"time"

	"github.com/YOUR_ORG/bunker/internal/storage"
)

// New returns a fresh, empty storage.
type New func(t *testing.T) storage.Storage

func put(t *testing.T, s storage.Storage, key string, data []byte) {
	t.Helper()
	if err := s.Put(context.Background(), key, bytes.NewReader(data)); err != nil {
		t.Fatalf("Put(%q): %v", key, err)
	}
}

func get(t *testing.T, s storage.Storage, key string) []byte {
	t.Helper()
	rc, err := s.Get(context.Background(), key)
	if err != nil {
		t.Fatalf("Get(%q): %v", key, err)
	}
	defer func() { _ = rc.Close() }()
	b, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("reading %q: %v", key, err)
	}
	return b
}

func keys(t *testing.T, s storage.Storage, prefix string) []string {
	t.Helper()
	objs, err := s.List(context.Background(), prefix)
	if err != nil {
		t.Fatalf("List(%q): %v", prefix, err)
	}
	out := make([]string, len(objs))
	for i, o := range objs {
		out[i] = o.Key
	}
	return out
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// gated yields data in two halves and holds the second until released, so a
// test can look at the storage while a Put is in flight.
type gated struct {
	first, second []byte
	reachedMid    chan struct{}
	release       chan struct{}
	failWith      error // returned instead of the second half
	step          int
}

func newGated(first, second []byte) *gated {
	return &gated{first: first, second: second, reachedMid: make(chan struct{}), release: make(chan struct{})}
}

func (g *gated) Read(p []byte) (int, error) {
	switch g.step {
	case 0:
		g.step = 1
		return copy(p, g.first), nil
	case 1:
		close(g.reachedMid)
		<-g.release
		g.step = 2
		if g.failWith != nil {
			return 0, g.failWith
		}
		return copy(p, g.second), nil
	}
	return 0, io.EOF
}

// waitMid waits until the Put under test is blocked in its source, failing
// instead of hanging if the Put ends early.
func waitMid(t *testing.T, g *gated, done chan error) {
	t.Helper()
	select {
	case <-g.reachedMid:
	case err := <-done:
		t.Fatalf("Put ended before reading all of its source: %v", err)
	case <-time.After(30 * time.Second):
		t.Fatal("Put never read its source")
	}
}

// Suite runs the contract against storages made by newStore.
func Suite(t *testing.T, newStore New) {
	t.Helper()

	t.Run("put then get returns the same bytes", func(t *testing.T) {
		s := newStore(t)
		rnd := rand.New(rand.NewSource(7))
		for name, size := range map[string]int{"empty": 0, "one byte": 1, "small": 1000, "multi chunk": 5 << 20} {
			data := make([]byte, size)
			rnd.Read(data)
			key := "db/" + name + ".dump"
			put(t, s, key, data)
			if got := get(t, s, key); !bytes.Equal(got, data) {
				t.Errorf("%s: %d bytes in, %d out, or content differs", name, size, len(got))
			}
		}
	})

	t.Run("a large object streams", func(t *testing.T) {
		s := newStore(t)
		const total = 64 << 20
		pr, pw := io.Pipe()
		go func() {
			chunk := bytes.Repeat([]byte("0123456789abcdef"), 4096) // 64 KiB
			for n := 0; n < total; n += len(chunk) {
				if _, err := pw.Write(chunk); err != nil {
					return
				}
			}
			_ = pw.Close()
		}()
		if err := s.Put(context.Background(), "big/object.dump", pr); err != nil {
			t.Fatal(err)
		}
		objs, err := s.List(context.Background(), "big/")
		if err != nil || len(objs) != 1 || objs[0].Size != total {
			t.Fatalf("List = %+v, %v; want one object of %d bytes", objs, err, total)
		}
	})

	t.Run("put replaces an existing object", func(t *testing.T) {
		s := newStore(t)
		put(t, s, "db/a.dump", []byte("old contents"))
		put(t, s, "db/a.dump", []byte("new"))
		if got := get(t, s, "db/a.dump"); string(got) != "new" {
			t.Errorf("got %q", got)
		}
	})

	t.Run("an object under replacement stays whole until the new one is complete", func(t *testing.T) {
		s := newStore(t)
		put(t, s, "db/a.dump", []byte("old contents"))
		g := newGated([]byte("new, first half;"), []byte("second half"))
		done := make(chan error, 1)
		go func() { done <- s.Put(context.Background(), "db/a.dump", g) }()
		waitMid(t, g, done)
		if got := get(t, s, "db/a.dump"); string(got) != "old contents" {
			t.Errorf("mid-upload Get = %q: a partly written object became visible", got)
		}
		if got := keys(t, s, ""); !equal(got, []string{"db/a.dump"}) {
			t.Errorf("mid-upload List = %v: in-progress data must not be listed", got)
		}
		close(g.release)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if got := get(t, s, "db/a.dump"); string(got) != "new, first half;second half" {
			t.Errorf("after the upload: %q", got)
		}
	})

	t.Run("a failing source leaves nothing behind and keeps the old object", func(t *testing.T) {
		s := newStore(t)
		put(t, s, "db/keep.dump", []byte("keep me"))
		boom := errors.New("pg_dump exited with status 1")
		g := newGated([]byte("some bytes"), nil)
		g.failWith = boom
		done := make(chan error, 1)
		go func() { done <- s.Put(context.Background(), "db/keep.dump", g) }()
		waitMid(t, g, done)
		close(g.release)
		if err := <-done; !errors.Is(err, boom) {
			t.Fatalf("Put err = %v, want it to wrap the source's error", err)
		}
		if got := get(t, s, "db/keep.dump"); string(got) != "keep me" {
			t.Errorf("a failed Put damaged the old object: %q", got)
		}

		g2 := newGated([]byte("some bytes"), nil)
		g2.failWith = boom
		done = make(chan error, 1)
		go func() { done <- s.Put(context.Background(), "db/new.dump", g2) }()
		<-g2.reachedMid
		close(g2.release)
		if err := <-done; !errors.Is(err, boom) {
			t.Fatalf("Put err = %v", err)
		}
		if _, err := s.Get(context.Background(), "db/new.dump"); !errors.Is(err, storage.ErrNotFound) {
			t.Errorf("Get after a failed Put: %v, want ErrNotFound: a truncated dump must never look complete", err)
		}
		if got := keys(t, s, ""); !equal(got, []string{"db/keep.dump"}) {
			t.Errorf("List = %v", got)
		}
	})

	// A dump killed halfway (pg_dump crashing, a pipe closing) is the case that matters
	// most: cloud backends upload in parts, so the failure must also abort parts already sent.
	t.Run("a source that fails after many MiB leaves nothing behind", func(t *testing.T) {
		boom := errors.New("pg_dump: connection to server lost")
		for name, src := range map[string]func() io.Reader{
			"after 12 MiB":                 func() io.Reader { return &failingAfter{n: 12 << 20, err: boom} },
			"with data and error together": func() io.Reader { return &failingAfter{n: 6 << 20, err: boom, together: true} },
			"on the first read":            func() io.Reader { return &failingAfter{n: 0, err: boom} },
		} {
			t.Run(name, func(t *testing.T) {
				s := newStore(t)
				put(t, s, "db/keep.dump", []byte("keep me"))
				if err := s.Put(context.Background(), "db/keep.dump", src()); !errors.Is(err, boom) {
					t.Fatalf("Put over an existing object: err = %v, want the source's error", err)
				}
				if got := get(t, s, "db/keep.dump"); string(got) != "keep me" {
					t.Errorf("the failed Put damaged the old object: %.20q", got)
				}
				if err := s.Put(context.Background(), "db/new.dump", src()); !errors.Is(err, boom) {
					t.Fatalf("Put of a new object: err = %v", err)
				}
				if _, err := s.Get(context.Background(), "db/new.dump"); !errors.Is(err, storage.ErrNotFound) {
					t.Errorf("Get after a failed Put: %v, want ErrNotFound", err)
				}
				if got := keys(t, s, ""); !equal(got, []string{"db/keep.dump"}) {
					t.Errorf("List = %v", got)
				}
			})
		}
	})

	t.Run("a cancelled put leaves nothing behind", func(t *testing.T) {
		s := newStore(t)
		ctx, cancel := context.WithCancel(context.Background())
		g := newGated([]byte("some bytes"), []byte("never written"))
		done := make(chan error, 1)
		go func() { done <- s.Put(ctx, "db/cancel.dump", g) }()
		waitMid(t, g, done)
		cancel()
		close(g.release)
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("Put err = %v, want context.Canceled", err)
		}
		if got := keys(t, s, ""); len(got) != 0 {
			t.Errorf("List = %v after a cancelled Put", got)
		}
		if err := s.Put(ctx, "db/already.dump", bytes.NewReader([]byte("x"))); !errors.Is(err, context.Canceled) {
			t.Errorf("Put with a cancelled context = %v", err)
		}
		if got := keys(t, s, ""); len(got) != 0 {
			t.Errorf("List = %v", got)
		}
	})

	t.Run("missing objects wrap ErrNotFound", func(t *testing.T) {
		s := newStore(t)
		if _, err := s.Get(context.Background(), "db/none.dump"); !errors.Is(err, storage.ErrNotFound) {
			t.Errorf("Get = %v", err)
		}
		if err := s.Delete(context.Background(), "db/none.dump"); !errors.Is(err, storage.ErrNotFound) {
			t.Errorf("Delete = %v", err)
		}
		put(t, s, "db/x.dump", []byte("x"))
		if _, err := s.Get(context.Background(), "db"); !errors.Is(err, storage.ErrNotFound) {
			t.Errorf("Get of a folder name = %v, want ErrNotFound", err)
		}
	})

	t.Run("delete removes only that object", func(t *testing.T) {
		s := newStore(t)
		put(t, s, "db/a.dump", []byte("a"))
		put(t, s, "db/b.dump", []byte("b"))
		if err := s.Delete(context.Background(), "db/a.dump"); err != nil {
			t.Fatal(err)
		}
		if got := keys(t, s, ""); !equal(got, []string{"db/b.dump"}) {
			t.Errorf("List = %v", got)
		}
		if err := s.Delete(context.Background(), "db/a.dump"); !errors.Is(err, storage.ErrNotFound) {
			t.Errorf("second Delete = %v", err)
		}
	})

	t.Run("list matches by plain string prefix and reports size and time", func(t *testing.T) {
		s := newStore(t)
		before := time.Now().Add(-time.Minute)
		put(t, s, "orders/2026-01.dump", bytes.Repeat([]byte("x"), 10))
		put(t, s, "orders/2026-02.dump", bytes.Repeat([]byte("x"), 20))
		put(t, s, "orders/2026-02.dump.manifest.json", []byte("{}"))
		put(t, s, "orders-archive/old.dump", []byte("x"))
		put(t, s, "users/2026-01.dump", []byte("x"))
		put(t, s, "top-level.dump", []byte("x"))

		tests := []struct {
			prefix string
			want   []string
		}{
			{"", []string{"orders-archive/old.dump", "orders/2026-01.dump", "orders/2026-02.dump", "orders/2026-02.dump.manifest.json", "top-level.dump", "users/2026-01.dump"}},
			{"orders/", []string{"orders/2026-01.dump", "orders/2026-02.dump", "orders/2026-02.dump.manifest.json"}},
			{"orders", []string{"orders-archive/old.dump", "orders/2026-01.dump", "orders/2026-02.dump", "orders/2026-02.dump.manifest.json"}},
			{"orders/2026-02", []string{"orders/2026-02.dump", "orders/2026-02.dump.manifest.json"}},
			{"top", []string{"top-level.dump"}},
			{"nothing/", nil},
			{"nothing", nil},
			{"orders/2027", nil},
		}
		for _, tt := range tests {
			if got := keys(t, s, tt.prefix); !equal(got, tt.want) {
				t.Errorf("List(%q) = %v\nwant %v", tt.prefix, got, tt.want)
			}
		}
		objs, _ := s.List(context.Background(), "orders/2026-0")
		sizes := map[string]int64{}
		for _, o := range objs {
			sizes[o.Key] = o.Size
			if o.ModTime.Before(before) || o.ModTime.After(time.Now().Add(time.Minute)) {
				t.Errorf("%s has implausible ModTime %v", o.Key, o.ModTime)
			}
		}
		if sizes["orders/2026-01.dump"] != 10 || sizes["orders/2026-02.dump"] != 20 {
			t.Errorf("sizes = %v", sizes)
		}
	})

	t.Run("many objects are all listed", func(t *testing.T) {
		s := newStore(t)
		const n = 1200 // more than one page on any paginated backend
		for i := 0; i < n; i++ {
			put(t, s, fmt.Sprintf("many/%05d.dump", i), []byte("x"))
		}
		if got := keys(t, s, "many/"); len(got) != n || got[0] != "many/00000.dump" || got[n-1] != fmt.Sprintf("many/%05d.dump", n-1) {
			t.Errorf("listed %d of %d objects", len(got), n)
		}
	})

	t.Run("invalid keys are rejected by every method", func(t *testing.T) {
		s := newStore(t)
		ctx := context.Background()
		for _, key := range []string{"", "/abs", "../escape", "a/../../b", "a//b", "a/./b", `a\b`, "x.partial", "a/b.partial", "ctl\x00char"} {
			if err := s.Put(ctx, key, bytes.NewReader([]byte("x"))); err == nil {
				t.Errorf("Put(%q) succeeded", key)
			}
			if _, err := s.Get(ctx, key); err == nil {
				t.Errorf("Get(%q) succeeded", key)
			}
			if err := s.Delete(ctx, key); err == nil {
				t.Errorf("Delete(%q) succeeded", key)
			}
		}
		for _, prefix := range []string{"../x", "/abs", "a/../b", `a\b`} {
			if _, err := s.List(ctx, prefix); err == nil {
				t.Errorf("List(%q) succeeded", prefix)
			}
		}
		if got := keys(t, s, ""); len(got) != 0 {
			t.Errorf("rejected keys created objects: %v", got)
		}
	})

	t.Run("a get stream ends with its context", func(t *testing.T) {
		s := newStore(t)
		put(t, s, "db/a.dump", bytes.Repeat([]byte("x"), 1<<20))
		ctx, cancel := context.WithCancel(context.Background())
		rc, err := s.Get(ctx, "db/a.dump")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rc.Close() }()
		buf := make([]byte, 10)
		if _, err := rc.Read(buf); err != nil {
			t.Fatal(err)
		}
		cancel()
		if _, err := io.ReadAll(rc); !errors.Is(err, context.Canceled) {
			t.Errorf("read after cancel = %v, want context.Canceled", err)
		}
	})

	t.Run("concurrent puts to one key leave one whole object", func(t *testing.T) {
		s := newStore(t)
		contents := make([][]byte, 6)
		var wg sync.WaitGroup
		for i := range contents {
			contents[i] = bytes.Repeat([]byte{byte('a' + i)}, 2<<20)
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := s.Put(context.Background(), "db/race.dump", bytes.NewReader(contents[i])); err != nil {
					t.Errorf("Put %d: %v", i, err)
				}
			}()
		}
		wg.Wait()
		got := get(t, s, "db/race.dump")
		for _, c := range contents {
			if bytes.Equal(got, c) {
				return
			}
		}
		t.Errorf("the stored object (%d bytes) is a mix of the concurrent writes", len(got))
	})
}

// failingAfter yields n bytes of data, then fails with err. With together set, the
// last Read returns data and the error in one call.
type failingAfter struct {
	n        int
	err      error
	together bool
	sent     int
}

func (f *failingAfter) Read(p []byte) (int, error) {
	remaining := f.n - f.sent
	if remaining <= 0 {
		return 0, f.err
	}
	if len(p) > remaining {
		p = p[:remaining]
	}
	for i := range p {
		p[i] = byte(f.sent + i)
	}
	f.sent += len(p)
	if f.together && f.sent == f.n {
		return len(p), f.err
	}
	return len(p), nil
}
