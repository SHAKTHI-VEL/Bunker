package pipeline

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	gzipc "github.com/YOUR_ORG/bunker/internal/compress/gzip"
	"github.com/YOUR_ORG/bunker/internal/compress/none"
	"github.com/YOUR_ORG/bunker/internal/database"
	"github.com/YOUR_ORG/bunker/internal/detect"
	"github.com/YOUR_ORG/bunker/internal/storage"
	storagelocal "github.com/YOUR_ORG/bunker/internal/storage/local"
)

// fakeDB writes data in chunks, then fails with err if set.
type fakeDB struct {
	data              []byte
	err               error
	opts              database.BackupOptions
	sawCtx            context.Context
	waitCtx           bool          // block after writing until ctx is cancelled
	started           chan struct{} // closed once Backup is waiting (with waitCtx)
	ctxErrAtWriteFail error         // ctx.Err() at the moment a write failed
	nilOnCancel       bool          // return nil instead of ctx.Err() once cancelled
}

func (f *fakeDB) Name() string                            { return "orders" }
func (f *fakeDB) Version(context.Context) (string, error) { return "16.4", nil }
func (f *fakeDB) Restore(context.Context, database.RestoreOptions, io.Reader, detect.Format) error {
	return errors.New("not used")
}

func (f *fakeDB) Backup(ctx context.Context, o database.BackupOptions, w io.Writer) error {
	f.opts, f.sawCtx = o, ctx
	for b := f.data; len(b) > 0; {
		n := min(len(b), 32<<10)
		if _, err := w.Write(b[:n]); err != nil {
			f.ctxErrAtWriteFail = ctx.Err()
			return err
		}
		b = b[n:]
	}
	if f.waitCtx {
		if f.started != nil {
			close(f.started)
		}
		<-ctx.Done()
		if f.nilOnCancel {
			return nil
		}
		return ctx.Err()
	}
	return f.err
}

// failStore fails after reading limit bytes.
type failStore struct {
	storage.Storage
	limit int
	err   error
}

func (s failStore) Put(_ context.Context, _ string, r io.Reader) error {
	_, err := io.CopyN(io.Discard, r, int64(s.limit))
	if err != nil {
		return err
	}
	return s.err
}

type xorEnc struct{ wrapErr, closeErr error }

func (e xorEnc) Wrap(w io.Writer) (io.WriteCloser, error) {
	if e.wrapErr != nil {
		return nil, e.wrapErr
	}
	return &xorW{w: w, closeErr: e.closeErr}, nil
}

type xorW struct {
	w        io.Writer
	closeErr error
}

func (x *xorW) Write(p []byte) (int, error) {
	b := bytes.Clone(p)
	for i := range b {
		b[i] ^= 0x5a
	}
	return x.w.Write(b)
}
func (x *xorW) Close() error { return x.closeErr }

func localStore(t *testing.T) storage.Storage {
	t.Helper()
	s, err := storagelocal.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func read(t *testing.T, s storage.Storage, key string) []byte {
	t.Helper()
	rc, err := s.Get(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rc.Close() }()
	b, err := io.ReadAll(rc)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func payload(n int) []byte { return bytes.Repeat([]byte("row of data;"), n/12+1)[:n] }

func TestBackupRoundTrip(t *testing.T) {
	t.Parallel()

	data := payload(3 << 20)
	tests := []struct {
		name  string
		comp  func() (compressorUnderTest, bool)
		enc   Encryptor
		check func(t *testing.T, stored []byte)
	}{
		{"none", func() (compressorUnderTest, bool) { return none.New(), false }, nil, func(t *testing.T, s []byte) {
			if !bytes.Equal(s, data) {
				t.Error("stored bytes differ from the dump")
			}
		}},
		{"gzip", func() (compressorUnderTest, bool) { return gzipc.New(), true }, nil, func(t *testing.T, s []byte) {
			zr, err := gzip.NewReader(bytes.NewReader(s))
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(zr)
			if err != nil || !bytes.Equal(got, data) {
				t.Errorf("gunzip: %v, equal=%v", err, bytes.Equal(got, data))
			}
		}},
		{"gzip then encrypt", func() (compressorUnderTest, bool) { return gzipc.New(), true }, xorEnc{}, func(t *testing.T, s []byte) {
			// Compression happens before encryption: undo the cipher, then gunzip.
			plain := bytes.Clone(s)
			for i := range plain {
				plain[i] ^= 0x5a
			}
			zr, err := gzip.NewReader(bytes.NewReader(plain))
			if err != nil {
				t.Fatalf("the stored bytes are not an encrypted gzip stream: %v", err)
			}
			if got, err := io.ReadAll(zr); err != nil || !bytes.Equal(got, data) {
				t.Errorf("gunzip: %v", err)
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c, compressed := tt.comp()
			db := &fakeDB{data: data}
			store := localStore(t)
			res, err := Backup(context.Background(), BackupParams{DB: db, Compressor: c, Encryptor: tt.enc, Store: store, Key: "orders/x.dump"})
			if err != nil {
				t.Fatal(err)
			}
			stored := read(t, store, "orders/x.dump")
			if res.SHA256 != sum(stored) {
				t.Errorf("sha256 = %s, want the hash of the stored bytes %s", res.SHA256, sum(stored))
			}
			if res.Size != int64(len(stored)) || res.RawSize != int64(len(data)) {
				t.Errorf("size = %d (stored %d), raw = %d (dump %d)", res.Size, len(stored), res.RawSize, len(data))
			}
			if db.opts.Compressed != compressed {
				t.Errorf("Compressed = %v, want %v", db.opts.Compressed, compressed)
			}
			if res.Key != "orders/x.dump" || res.Duration <= 0 {
				t.Errorf("result = %+v", res)
			}
			tt.check(t, stored)
		})
	}
}

type compressorUnderTest = interface {
	Name() string
	Ext() string
	Wrap(io.Writer) (io.WriteCloser, error)
	Unwrap(io.Reader) (io.ReadCloser, error)
}

func TestEmptyDump(t *testing.T) {
	t.Parallel()

	store := localStore(t)
	res, err := Backup(context.Background(), BackupParams{DB: &fakeDB{}, Compressor: none.New(), Store: store, Key: "orders/e.dump"})
	if err != nil || res.Size != 0 || res.SHA256 != sum(nil) {
		t.Errorf("res = %+v, err = %v", res, err)
	}
}

func TestDumpFailureCommitsNothing(t *testing.T) {
	t.Parallel()

	boom := errors.New("pg_dump exited with status 1")
	for _, c := range []compressorUnderTest{none.New(), gzipc.New()} {
		t.Run(c.Name(), func(t *testing.T) {
			t.Parallel()
			store := localStore(t)
			// An older, complete object under the key must survive.
			if err := store.Put(context.Background(), "orders/x.dump", strings.NewReader("previous")); err != nil {
				t.Fatal(err)
			}
			_, err := Backup(context.Background(), BackupParams{
				DB: &fakeDB{data: payload(1 << 20), err: boom}, Compressor: c, Encryptor: xorEnc{}, Store: store, Key: "orders/x.dump"})
			if !errors.Is(err, boom) {
				t.Fatalf("err = %v, want it to wrap the dump failure", err)
			}
			if got := read(t, store, "orders/x.dump"); string(got) != "previous" {
				t.Errorf("a failed backup replaced the old object with %d bytes", len(got))
			}
			objs, _ := store.List(context.Background(), "")
			if len(objs) != 1 {
				t.Errorf("objects = %v", objs)
			}
		})
	}
}

func TestStorageFailureStopsTheDump(t *testing.T) {
	t.Parallel()

	boom := errors.New("disk full")
	db := &fakeDB{data: payload(8 << 20)}
	done := make(chan error, 1)
	go func() {
		_, err := Backup(context.Background(), BackupParams{DB: db, Compressor: none.New(), Store: failStore{limit: 100 << 10, err: boom}, Key: "orders/x.dump"})
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, boom) {
			t.Errorf("err = %v, want the storage error", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("Backup hung after storage failed")
	}
	if db.ctxErrAtWriteFail == nil {
		t.Error("the dump's write failed before its context was cancelled, so its child process would not be killed")
	}
}

// A dump that is waiting on its child (writing nothing) is only released by
// cancelling its context, not by the pipe closing.
func TestStorageFailureCancelsAnIdleDump(t *testing.T) {
	t.Parallel()

	boom := errors.New("bucket not found")
	done := make(chan error, 1)
	go func() {
		_, err := Backup(context.Background(), BackupParams{DB: &fakeDB{waitCtx: true}, Compressor: none.New(), Store: failStore{limit: 0, err: boom}, Key: "orders/x.dump"})
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, boom) {
			t.Errorf("err = %v, want the storage error as the root cause", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("an idle dump was not cancelled when storage failed")
	}
}

func TestStorageErrorBeforeReadingStopsTheDump(t *testing.T) {
	t.Parallel()

	boom := errors.New("cannot open")
	done := make(chan error, 1)
	go func() {
		_, err := Backup(context.Background(), BackupParams{DB: &fakeDB{data: payload(1 << 20)}, Compressor: none.New(), Store: failStore{limit: 0, err: boom}, Key: "orders/x.dump"})
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, boom) {
			t.Errorf("err = %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("Backup hung when storage never read")
	}
}

func TestCancellation(t *testing.T) {
	t.Parallel()

	store := localStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	db := &fakeDB{data: payload(1 << 20), waitCtx: true, started: make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		_, err := Backup(ctx, BackupParams{DB: db, Compressor: gzipc.New(), Store: store, Key: "orders/x.dump"})
		done <- err
	}()
	<-db.started
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want context.Canceled", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("Backup ignored cancellation")
	}
	if objs, _ := store.List(context.Background(), ""); len(objs) != 0 {
		t.Errorf("a cancelled backup left %v", objs)
	}
}

func TestEncryptorFailures(t *testing.T) {
	t.Parallel()

	for name, enc := range map[string]xorEnc{
		"wrap":  {wrapErr: errors.New("bad recipient")},
		"close": {closeErr: errors.New("flush failed")},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			store := localStore(t)
			_, err := Backup(context.Background(), BackupParams{DB: &fakeDB{data: payload(1000)}, Compressor: gzipc.New(), Encryptor: enc, Store: store, Key: "orders/x.dump"})
			want := enc.wrapErr
			if want == nil {
				want = enc.closeErr
			}
			if !errors.Is(err, want) {
				t.Errorf("err = %v, want %v", err, want)
			}
			if objs, _ := store.List(context.Background(), ""); len(objs) != 0 {
				t.Errorf("left %v", objs)
			}
		})
	}
}

func TestBackupValidatesInput(t *testing.T) {
	t.Parallel()

	ok := BackupParams{DB: &fakeDB{}, Compressor: none.New(), Store: localStore(t), Key: "orders/x.dump"}
	tests := map[string]func(*BackupParams){
		"no db":         func(p *BackupParams) { p.DB = nil },
		"no compressor": func(p *BackupParams) { p.Compressor = nil },
		"no storage":    func(p *BackupParams) { p.Store = nil },
		"bad key":       func(p *BackupParams) { p.Key = "../escape" },
		"empty key":     func(p *BackupParams) { p.Key = "" },
		"bad format":    func(p *BackupParams) { p.DBOptions.Format = "tar" },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := ok
			mutate(&p)
			if _, err := Backup(context.Background(), p); err == nil {
				t.Error("want an error")
			}
		})
	}
}

func TestObjectKey(t *testing.T) {
	t.Parallel()

	ts := time.Date(2026, 12, 6, 20, 30, 0, 0, time.FixedZone("x", 3600))
	tests := []struct {
		db, format string
		c          compressorUnderTest
		enc        bool
		want       string
		wantErr    bool
	}{
		{"orders-db", "custom", gzipc.New(), true, "orders-db/2026-12-06T19-30-00.000Z.dump.gz.age", false},
		{"orders-db", "", none.New(), false, "", true},
		{"orders-db", "plain", gzipc.New(), false, "orders-db/2026-12-06T19-30-00.000Z.sql.gz", false},
		{"a/b", "plain", none.New(), false, "", true},
		{"..", "plain", none.New(), false, "", true},
		{"", "plain", none.New(), false, "", true},
		{"x", "tar", none.New(), false, "", true},
	}
	for _, tt := range tests {
		got, err := ObjectKey(tt.db, ts, tt.format, tt.c, tt.enc)
		if (err != nil) != tt.wantErr || got != tt.want {
			t.Errorf("ObjectKey(%q,%q) = %q, %v; want %q (err %v)", tt.db, tt.format, got, err, tt.want, tt.wantErr)
		}
	}
}

// A driver that returns nil after cancellation must not commit a truncated dump.
func TestCancelledDumpReturningNilIsNotCommitted(t *testing.T) {
	t.Parallel()

	store := &swallowStore{} // drains and reports success, whatever the context says
	ctx, cancel := context.WithCancel(context.Background())
	db := &fakeDB{data: payload(1000), waitCtx: true, nilOnCancel: true, started: make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		_, err := Backup(ctx, BackupParams{DB: db, Compressor: none.New(), Store: store, Key: "orders/x.dump"})
		done <- err
	}()
	<-db.started
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v", err)
	}
	if len(store.deleted) != 1 {
		t.Errorf("deleted = %v, want the object removed", store.deleted)
	}
}

// swallowStore ignores the reader's error and reports success, like a buggy backend.
type swallowStore struct {
	storage.Storage
	deleted []string
	delErr  error
}

func (s *swallowStore) Put(_ context.Context, _ string, r io.Reader) error {
	_, _ = io.Copy(io.Discard, r)
	return nil
}

func (s *swallowStore) Delete(_ context.Context, key string) error {
	s.deleted = append(s.deleted, key)
	return s.delErr
}

func TestStorageThatIgnoresTheStreamErrorGetsTheObjectDeleted(t *testing.T) {
	t.Parallel()

	boom := errors.New("pg_dump exited with status 1")
	st := &swallowStore{}
	_, err := Backup(context.Background(), BackupParams{DB: &fakeDB{data: payload(1000), err: boom}, Compressor: none.New(), Store: st, Key: "orders/x.dump"})
	if !errors.Is(err, boom) {
		t.Errorf("err = %v", err)
	}
	if len(st.deleted) != 1 || st.deleted[0] != "orders/x.dump" {
		t.Errorf("deleted = %v, want the truncated object removed", st.deleted)
	}

	st = &swallowStore{delErr: errors.New("denied")}
	_, err = Backup(context.Background(), BackupParams{DB: &fakeDB{data: payload(1000), err: boom}, Compressor: none.New(), Store: st, Key: "orders/x.dump"})
	if !errors.Is(err, boom) || !strings.Contains(err.Error(), "delete \"orders/x.dump\" by hand") {
		t.Errorf("err = %v, want the manual cleanup named", err)
	}
}

// When storage fails first, the killed dump's error is only a symptom.
func TestStorageFailureReportsOnlyTheStorageError(t *testing.T) {
	t.Parallel()

	boom := errors.New("disk full")
	killed := errors.New("signal: killed")
	db := &fakeDB{waitCtx: true}
	db2 := &killedDB{fakeDB: db, err: killed}
	_, err := Backup(context.Background(), BackupParams{DB: db2, Compressor: none.New(), Store: failStore{limit: 0, err: boom}, Key: "orders/x.dump"})
	if !errors.Is(err, boom) || errors.Is(err, killed) {
		t.Errorf("err = %v, want only the storage error", err)
	}
}

type killedDB struct {
	*fakeDB
	err error
}

func (k *killedDB) Backup(ctx context.Context, o database.BackupOptions, w io.Writer) error {
	_ = k.fakeDB.Backup(ctx, o, w)
	return k.err
}

type failComp struct {
	compressorUnderTest
	wrapErr, closeErr error
}

func (f failComp) Wrap(w io.Writer) (io.WriteCloser, error) {
	if f.wrapErr != nil {
		return nil, f.wrapErr
	}
	inner, err := f.compressorUnderTest.Wrap(w)
	return closeFail{inner, f.closeErr}, err
}

type closeFail struct {
	io.WriteCloser
	err error
}

func (c closeFail) Close() error { _ = c.WriteCloser.Close(); return c.err }

func TestCompressorFailures(t *testing.T) {
	t.Parallel()

	wrapErr, closeErr := errors.New("no encoder"), errors.New("flush failed")
	for name, c := range map[string]failComp{
		"wrap":  {compressorUnderTest: gzipc.New(), wrapErr: wrapErr},
		"close": {compressorUnderTest: gzipc.New(), closeErr: closeErr},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			store := localStore(t)
			_, err := Backup(context.Background(), BackupParams{DB: &fakeDB{data: payload(1000)}, Compressor: c, Encryptor: xorEnc{}, Store: store, Key: "orders/x.dump"})
			want := wrapErr
			if name == "close" {
				want = closeErr
			}
			if !errors.Is(err, want) {
				t.Errorf("err = %v, want %v", err, want)
			}
			if objs, _ := store.List(context.Background(), ""); len(objs) != 0 {
				t.Errorf("left %v", objs)
			}
		})
	}
}

func TestObjectKeysInTheSameSecondDiffer(t *testing.T) {
	t.Parallel()

	t0 := time.Date(2026, 12, 6, 20, 30, 0, 0, time.UTC)
	a, _ := ObjectKey("db", t0, "custom", none.New(), false)
	b, _ := ObjectKey("db", t0.Add(5*time.Millisecond), "custom", none.New(), false)
	if a == b {
		t.Errorf("two runs 5 ms apart share the key %q: the second would replace the first", a)
	}
}

func sha256Hex(b []byte) string { return sum(b) }
