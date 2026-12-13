package pipeline

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/YOUR_ORG/bunker/internal/crypto"

	"github.com/YOUR_ORG/bunker/internal/compress"
	gzipc "github.com/YOUR_ORG/bunker/internal/compress/gzip"
	"github.com/YOUR_ORG/bunker/internal/compress/none"
	zstdc "github.com/YOUR_ORG/bunker/internal/compress/zstd"
	"github.com/YOUR_ORG/bunker/internal/database"
	"github.com/YOUR_ORG/bunker/internal/detect"
)

// restoreDB records what it was asked to restore.
type restoreDB struct {
	fakeDB
	called bool
	format detect.Format
	got    []byte
	opts   database.RestoreOptions
	err    error
	stopAt int // read only this many bytes, then return (0: read all)
}

func (r *restoreDB) Restore(_ context.Context, o database.RestoreOptions, in io.Reader, f detect.Format) error {
	r.called, r.format, r.opts = true, f, o
	var err error
	if r.stopAt > 0 {
		r.got = make([]byte, r.stopAt)
		var n int
		n, err = io.ReadFull(in, r.got)
		r.got = r.got[:n]
		if errors.Is(err, io.ErrUnexpectedEOF) {
			err = nil
		}
	} else {
		r.got, err = io.ReadAll(in)
	}
	if err != nil {
		return err
	}
	return r.err
}

// fakeAge is a cipher with the real age header, so detection sees an age stream.
type fakeAge struct{}

func (fakeAge) Wrap(w io.Writer) (io.WriteCloser, error) {
	if _, err := io.WriteString(w, detect.MagicAge+"\n"); err != nil {
		return nil, err
	}
	return &xorW{w: w}, nil
}

func (fakeAge) Unwrap(r io.Reader) (io.Reader, error) {
	hdr := make([]byte, len(detect.MagicAge)+1)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, err
	}
	return xorR{r}, nil
}

type xorR struct{ r io.Reader }

func (x xorR) Read(p []byte) (int, error) {
	n, err := x.r.Read(p)
	for i := 0; i < n; i++ {
		p[i] ^= 0x5a
	}
	return n, err
}

func comps() map[string]compress.Compressor {
	return map[string]compress.Compressor{"gzip": gzipc.New(), "zstd": zstdc.New()}
}

func openBytes(b []byte, opens *int) func(context.Context) (io.ReadCloser, error) {
	return func(context.Context) (io.ReadCloser, error) {
		if opens != nil {
			*opens++
		}
		return io.NopCloser(bytes.NewReader(b)), nil
	}
}

// backupBytes runs a real backup and returns the stored bytes and checksum.
func backupBytes(t *testing.T, dump []byte, c compressorUnderTest, enc Encryptor) ([]byte, string) {
	t.Helper()
	store := localStore(t)
	res, err := Backup(context.Background(), BackupParams{DB: &fakeDB{data: dump}, Compressor: c, Encryptor: enc, Store: store, Key: "orders/x.dump"})
	if err != nil {
		t.Fatal(err)
	}
	return read(t, store, "orders/x.dump"), res.SHA256
}

func TestRestoreRoundTrip(t *testing.T) {
	t.Parallel()

	custom := append([]byte("PGDMP\x01\x0e"), payload(2<<20)...)
	plain := append([]byte("-- PostgreSQL database dump\n"), payload(2<<20)...)
	tests := []struct {
		name       string
		dump       []byte
		c          compressorUnderTest
		enc        Encryptor
		wantFormat detect.Format
		wantLayers []detect.Format
	}{
		{"custom, no layers", custom, none.New(), nil, detect.PostgresCustom, nil},
		{"plain, gzip", plain, gzipc.New(), nil, detect.PlainSQL, []detect.Format{detect.Gzip}},
		{"custom, zstd", custom, zstdc.New(), nil, detect.PostgresCustom, []detect.Format{detect.Zstd}},
		{"custom, zstd, encrypted", custom, zstdc.New(), fakeAge{}, detect.PostgresCustom, []detect.Format{detect.Age, detect.Zstd}},
		{"plain, encrypted only", plain, none.New(), fakeAge{}, detect.PlainSQL, []detect.Format{detect.Age}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			stored, sha := backupBytes(t, tt.dump, tt.c, tt.enc)
			db := &restoreDB{}
			opens := 0
			var dec Decryptor
			if tt.enc != nil {
				dec = fakeAge{}
			}
			res, err := Restore(context.Background(), RestoreParams{DB: db, Open: openBytes(stored, &opens), SHA256: sha, Compressors: comps(), Decryptor: dec})
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(db.got, tt.dump) {
				t.Errorf("the database received %d bytes, want the original %d", len(db.got), len(tt.dump))
			}
			if db.format != tt.wantFormat || res.Format != tt.wantFormat {
				t.Errorf("format = %q / %q, want %q", db.format, res.Format, tt.wantFormat)
			}
			if len(res.Layers) != len(tt.wantLayers) {
				t.Fatalf("layers = %v, want %v", res.Layers, tt.wantLayers)
			}
			for i := range res.Layers {
				if res.Layers[i] != tt.wantLayers[i] {
					t.Errorf("layers = %v, want %v", res.Layers, tt.wantLayers)
				}
			}
			if !res.Verified || opens != 2 {
				t.Errorf("verified = %v, opens = %d: want a verifying pass then a restoring pass", res.Verified, opens)
			}
		})
	}
}

func TestRestoreRefusesWithoutVerification(t *testing.T) {
	t.Parallel()

	stored, sha := backupBytes(t, []byte("SELECT 1;\n-- PostgreSQL database dump complete\n"), none.New(), nil)
	flipped := bytes.Clone(stored)
	flipped[0] ^= 1

	t.Run("wrong checksum", func(t *testing.T) {
		t.Parallel()
		db := &restoreDB{}
		_, err := Restore(context.Background(), RestoreParams{DB: db, Open: openBytes(flipped, nil), SHA256: sha})
		if !errors.Is(err, ErrVerification) {
			t.Errorf("err = %v, want ErrVerification", err)
		}
		if db.called {
			t.Error("the database was touched although the checksum did not match")
		}
	})
	t.Run("uppercase checksum is fine", func(t *testing.T) {
		t.Parallel()
		db := &restoreDB{}
		if _, err := Restore(context.Background(), RestoreParams{DB: db, Open: openBytes(stored, nil), SHA256: strings.ToUpper(sha)}); err != nil || !db.called {
			t.Errorf("err = %v, called = %v", err, db.called)
		}
	})
	t.Run("no checksum", func(t *testing.T) {
		t.Parallel()
		db := &restoreDB{}
		_, err := Restore(context.Background(), RestoreParams{DB: db, Open: openBytes(stored, nil)})
		if err == nil || !strings.Contains(err.Error(), "insecure-skip-verify") || db.called {
			t.Errorf("err = %v, called = %v", err, db.called)
		}
	})
	t.Run("explicit skip", func(t *testing.T) {
		t.Parallel()
		db := &restoreDB{}
		res, err := Restore(context.Background(), RestoreParams{DB: db, Open: openBytes(flipped, nil), InsecureSkipVerify: true})
		if err != nil || !db.called || res.Verified {
			t.Errorf("err = %v, called = %v, verified = %v", err, db.called, res.Verified)
		}
	})
	t.Run("malformed checksum", func(t *testing.T) {
		t.Parallel()
		for _, bad := range []string{"abc", strings.Repeat("z", 64), sha + "00"} {
			db := &restoreDB{}
			if _, err := Restore(context.Background(), RestoreParams{DB: db, Open: openBytes(stored, nil), SHA256: bad}); err == nil || db.called {
				t.Errorf("sha %q accepted", bad)
			}
		}
	})
}

func TestRestoreLayerProblems(t *testing.T) {
	t.Parallel()

	dump := []byte("-- PostgreSQL database dump\nSELECT 1;\n-- PostgreSQL database dump complete\n")
	gz, gzSum := backupBytes(t, dump, gzipc.New(), nil)
	enc, encSum := backupBytes(t, dump, none.New(), fakeAge{})

	// gzip inside gzip: bunker never writes this.
	var twice bytes.Buffer
	zw := gzip.NewWriter(&twice)
	_, _ = zw.Write(gz)
	_ = zw.Close()

	run := func(p RestoreParams) (*restoreDB, error) {
		db := &restoreDB{}
		p.DB = db
		_, err := Restore(context.Background(), p)
		return db, err
	}
	sumOf := func(b []byte) string { return sha256Hex(b) }

	t.Run("encrypted without a decryptor", func(t *testing.T) {
		t.Parallel()
		db, err := run(RestoreParams{Open: openBytes(enc, nil), SHA256: encSum, Compressors: comps()})
		if !errors.Is(err, ErrEncrypted) || !strings.Contains(err.Error(), "identity") || db.called {
			t.Errorf("err = %v, called = %v", err, db.called)
		}
	})
	t.Run("repeated layer", func(t *testing.T) {
		t.Parallel()
		db, err := run(RestoreParams{Open: openBytes(twice.Bytes(), nil), SHA256: sumOf(twice.Bytes()), Compressors: comps()})
		if err == nil || !strings.Contains(err.Error(), "unexpected gzip layer") || db.called {
			t.Errorf("err = %v, called = %v", err, db.called)
		}
	})
	t.Run("encryption inside compression", func(t *testing.T) {
		t.Parallel()
		// compress after encrypt is the wrong order and never written by bunker
		var wrong bytes.Buffer
		zw := gzip.NewWriter(&wrong)
		_, _ = zw.Write(enc)
		_ = zw.Close()
		db, err := run(RestoreParams{Open: openBytes(wrong.Bytes(), nil), SHA256: sumOf(wrong.Bytes()), Compressors: comps(), Decryptor: fakeAge{}})
		if err == nil || !strings.Contains(err.Error(), "unexpected age layer") || db.called {
			t.Errorf("err = %v, called = %v", err, db.called)
		}
	})
	t.Run("compressor missing", func(t *testing.T) {
		t.Parallel()
		db, err := run(RestoreParams{Open: openBytes(gz, nil), SHA256: gzSum})
		if err == nil || !strings.Contains(err.Error(), "no gzip compressor") || db.called {
			t.Errorf("err = %v, called = %v", err, db.called)
		}
	})
	t.Run("empty object", func(t *testing.T) {
		t.Parallel()
		db, err := run(RestoreParams{Open: openBytes(nil, nil), SHA256: sumOf(nil)})
		if !errors.Is(err, detect.ErrEmpty) || db.called {
			t.Errorf("err = %v, called = %v", err, db.called)
		}
	})
	t.Run("truncated gzip with a matching checksum", func(t *testing.T) {
		t.Parallel()
		cut := gz[:len(gz)-10]
		_, err := run(RestoreParams{Open: openBytes(cut, nil), SHA256: sumOf(cut), Compressors: comps()})
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("err = %v, want io.ErrUnexpectedEOF", err)
		}
	})
	t.Run("damage found only after the database stopped reading", func(t *testing.T) {
		t.Parallel()
		bad := bytes.Clone(gz)
		bad[len(bad)-6] ^= 0xff // the CRC at the end
		db := &restoreDB{stopAt: 5}
		_, err := Restore(context.Background(), RestoreParams{DB: db, Open: openBytes(bad, nil), SHA256: sumOf(bad), Compressors: comps()})
		if !errors.Is(err, ErrAfterRestore) || errors.Is(err, ErrVerification) || !strings.Contains(err.Error(), "database WAS modified") || !db.called {
			t.Errorf("err = %v, called = %v: a failure after the restore must say the database changed", err, db.called)
		}
	})
	t.Run("a database error is returned", func(t *testing.T) {
		t.Parallel()
		boom := errors.New("psql failed")
		db := &restoreDB{err: boom}
		_, err := Restore(context.Background(), RestoreParams{DB: db, Open: openBytes(gz, nil), SHA256: gzSum, Compressors: comps()})
		if !errors.Is(err, boom) {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("options are checked against the detected format", func(t *testing.T) {
		t.Parallel()
		db, err := run(RestoreParams{Open: openBytes(gz, nil), SHA256: gzSum, Compressors: comps(), DBOptions: database.RestoreOptions{Jobs: 4}})
		if err == nil || db.called {
			t.Errorf("jobs>1 on a plain dump: err = %v, called = %v", err, db.called)
		}
	})
	t.Run("open failures", func(t *testing.T) {
		t.Parallel()
		boom := errors.New("no such object")
		open := func(context.Context) (io.ReadCloser, error) { return nil, boom }
		db, err := run(RestoreParams{Open: open, SHA256: gzSum})
		if !errors.Is(err, boom) || db.called {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("missing parts", func(t *testing.T) {
		t.Parallel()
		if _, err := Restore(context.Background(), RestoreParams{Open: openBytes(gz, nil), SHA256: gzSum}); err == nil {
			t.Error("no database")
		}
		if _, err := Restore(context.Background(), RestoreParams{DB: &restoreDB{}, SHA256: gzSum}); err == nil {
			t.Error("no source")
		}
	})
}

// Storage can change between the verify pass and the restore pass.
func TestRestoreDetectsAnObjectSwappedBetweenPasses(t *testing.T) {
	t.Parallel()

	dump := []byte("-- PostgreSQL database dump\nSELECT 1;\n-- PostgreSQL database dump complete\n")
	good, sha := backupBytes(t, dump, gzipc.New(), nil)
	other, _ := backupBytes(t, []byte("-- PostgreSQL database dump\nDROP TABLE users;\n-- PostgreSQL database dump complete\n"), gzipc.New(), nil)
	trailing := append(bytes.Clone(good), []byte("appended after the stream")...)

	for name, second := range map[string][]byte{"other content": other, "bytes appended after the stream": trailing} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			calls := 0
			open := func(context.Context) (io.ReadCloser, error) {
				calls++
				if calls == 1 {
					return io.NopCloser(bytes.NewReader(good)), nil
				}
				return io.NopCloser(bytes.NewReader(second)), nil
			}
			db := &restoreDB{}
			res, err := Restore(context.Background(), RestoreParams{DB: db, Open: open, SHA256: sha, Compressors: comps()})
			if err == nil {
				t.Fatal("a swapped object restored without error")
			}
			// Extra bytes are caught by the gzip reader during the restore; different
			// content only by the hash of the restore pass, after the database changed.
			if name == "other content" && (!errors.Is(err, ErrAfterRestore) || errors.Is(err, ErrVerification) || !strings.Contains(err.Error(), "database WAS modified")) {
				t.Errorf("err = %v", err)
			}
			if res.Verified {
				t.Error("a swapped object was reported as verified")
			}
		})
	}
}

func TestRestoreRefusesMixedCompressionLayers(t *testing.T) {
	t.Parallel()

	inner, _ := backupBytes(t, []byte("SELECT 1;"), gzipc.New(), nil)
	var wrapped bytes.Buffer
	zw, _ := zstdc.New().Wrap(&wrapped)
	_, _ = zw.Write(inner)
	_ = zw.Close()
	db := &restoreDB{}
	_, err := Restore(context.Background(), RestoreParams{DB: db, Open: openBytes(wrapped.Bytes(), nil), SHA256: sum(wrapped.Bytes()), Compressors: comps()})
	if err == nil || !strings.Contains(err.Error(), "unexpected gzip layer") || db.called {
		t.Errorf("err = %v, called = %v: bunker writes at most one compression layer", err, db.called)
	}
}

func TestRestoreHonoursCancellationWhileVerifying(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// A source that ignores the context and keeps producing data.
	open := func(context.Context) (io.ReadCloser, error) {
		return io.NopCloser(readerFunc(func(p []byte) (int, error) {
			cancel()
			return copy(p, "x"), nil
		})), nil
	}
	db := &restoreDB{}
	_, err := Restore(ctx, RestoreParams{DB: db, Open: open, SHA256: strings.Repeat("0", 64)})
	if !errors.Is(err, context.Canceled) || db.called {
		t.Errorf("err = %v, called = %v", err, db.called)
	}
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

func TestRestoreRefusesAnObjectThatContradictsTheManifestsEncryption(t *testing.T) {
	t.Parallel()

	dump := append([]byte("PGDMP\x01\x0e"), payload(1<<20)...)
	plainStored, plainSum := backupBytes(t, dump, none.New(), nil)
	encStored, encSum := backupBytes(t, dump, none.New(), fakeAge{})
	yes, no := true, false
	tests := []struct {
		name   string
		stored []byte
		sum    string
		expect *bool
		wantOK bool
	}{
		{"plain object, manifest says plain", plainStored, plainSum, &no, true},
		{"encrypted object, manifest says encrypted", encStored, encSum, &yes, true},
		{"plain object under an encrypted manifest", plainStored, plainSum, &yes, false},
		{"encrypted object under a plain manifest", encStored, encSum, &no, false},
		{"no manifest information", plainStored, plainSum, nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			db := &restoreDB{}
			_, err := Restore(context.Background(), RestoreParams{
				DB: db, Open: openBytes(tt.stored, nil), SHA256: tt.sum, Compressors: comps(),
				Decryptor: fakeAge{}, ExpectEncrypted: tt.expect,
			})
			if tt.wantOK && err != nil {
				t.Fatal(err)
			}
			if !tt.wantOK && (!errors.Is(err, ErrVerification) || db.called) {
				t.Fatalf("err = %v, database touched = %v: want ErrVerification and an untouched database", err, db.called)
			}
		})
	}
}

// A truncated age stream whose checksum check is skipped must still never be reported as a success.
func TestRestoreOfATruncatedAgeStreamNeverSucceeds(t *testing.T) {
	t.Parallel()

	g, err := crypto.Generate(filepath.Join(t.TempDir(), "k"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	enc, err := crypto.NewEncryptor([]string{g.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	dump := append([]byte("PGDMP\x01\x0e"), payload(300_000)...)
	stored, _ := backupBytes(t, dump, none.New(), enc)
	for _, cut := range []int{1, 40, 70_000} {
		db := &restoreDB{}
		res, err := Restore(context.Background(), RestoreParams{
			DB: db, Open: openBytes(stored[:len(stored)-cut], nil), InsecureSkipVerify: true, Compressors: comps(),
			Decryptor: crypto.NewDecryptor(g.Path),
		})
		if err == nil {
			t.Fatalf("cut %d: a truncated age stream restored successfully (%+v)", cut, res)
		}
		if db.called && !errors.Is(err, ErrAfterRestore) && !strings.Contains(err.Error(), "restoring") {
			t.Errorf("cut %d: the database was reached but the error does not say so: %v", cut, err)
		}
	}
}
