package verify

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/YOUR_ORG/bunker/internal/compress"
	gzipc "github.com/YOUR_ORG/bunker/internal/compress/gzip"
	"github.com/YOUR_ORG/bunker/internal/compress/none"
	zstdc "github.com/YOUR_ORG/bunker/internal/compress/zstd"
	"github.com/YOUR_ORG/bunker/internal/detect"
	"github.com/YOUR_ORG/bunker/internal/manifest"
	"github.com/YOUR_ORG/bunker/internal/storage"
	storagelocal "github.com/YOUR_ORG/bunker/internal/storage/local"
)

func comps() map[string]compress.Compressor {
	return map[string]compress.Compressor{"gzip": gzipc.New(), "zstd": zstdc.New()}
}

func newStore(t *testing.T) storage.Storage {
	t.Helper()
	s, err := storagelocal.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func put(t *testing.T, s storage.Storage, key string, b []byte) {
	t.Helper()
	if err := s.Put(context.Background(), key, bytes.NewReader(b)); err != nil {
		t.Fatal(err)
	}
}

func get(t *testing.T, s storage.Storage, key string) []byte {
	t.Helper()
	rc, err := s.Get(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rc.Close() }()
	b, _ := io.ReadAll(rc)
	return b
}

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// dumpFor returns a dump that looks like the format.
func dumpFor(format string, n int) []byte {
	head := "-- PostgreSQL database dump\n"
	if format == "custom" {
		head = "PGDMP\x01\x0e"
		return append([]byte(head), bytes.Repeat([]byte("row data;"), n)...)
	}
	return append(append([]byte(head), bytes.Repeat([]byte("row data;"), n)...), []byte("\n-- PostgreSQL database dump complete\n")...)
}

// backup builds a stored backup the way bunker would and returns its key.
type spec struct {
	format, compression string
	encrypted           bool
	n                   int
}

func makeBackup(t *testing.T, s storage.Storage, key string, sp spec) {
	t.Helper()
	if sp.n == 0 {
		sp.n = 20000
	}
	dump := dumpFor(sp.format, sp.n)
	var stored bytes.Buffer
	var w io.WriteCloser = nopCloser{&stored}
	c := map[string]compress.Compressor{"none": none.New(), "gzip": gzipc.New(), "zstd": zstdc.New()}[sp.compression]
	if sp.encrypted {
		stored.WriteString(detect.MagicAge + "\n")
	}
	zw, err := c.Wrap(w)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = zw.Write(dump)
	_ = zw.Close()
	m := manifest.Manifest{
		Version: manifest.Version, Tool: "bunker test", Database: manifest.Database{Name: "orders", Type: "postgres", ServerVersion: "16.4", DBName: "orders"},
		Executor: "fake", CreatedAt: time.Date(2026, 12, 6, 20, 30, 0, 0, time.UTC), Format: sp.format, Compression: sp.compression,
		ObjectKey: key, SizeBytes: int64(stored.Len()), RawSizeBytes: int64(len(dump)), SHA256: sum(stored.Bytes()),
	}
	if sp.encrypted {
		m.Encryption = &manifest.Encryption{Type: "age", Recipients: []string{"age1x"}}
	}
	put(t, s, key, stored.Bytes())
	putManifest(t, s, key, m)
}

type nopCloser struct{ io.Writer }

func (nopCloser) Close() error { return nil }

func putManifest(t *testing.T, s storage.Storage, key string, m manifest.Manifest) {
	t.Helper()
	b, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	put(t, s, manifest.Key(key), b)
}

func readM(t *testing.T, s storage.Storage, key string) manifest.Manifest {
	t.Helper()
	m, err := manifest.Parse(bytes.NewReader(get(t, s, manifest.Key(key))))
	if err != nil {
		t.Fatal(err)
	}
	return *m
}

func find(r Result, name string) Check {
	for _, c := range r.Checks {
		if c.Name == name {
			return c
		}
	}
	return Check{Name: name, Detail: "(not reported)"}
}

func verifyOne(t *testing.T, s storage.Storage, key string) Result {
	t.Helper()
	r, err := Object(context.Background(), s, key, comps())
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func wantStatuses(t *testing.T, r Result, want map[string]Status) {
	t.Helper()
	for name, st := range want {
		if c := find(r, name); c.Status != st {
			t.Errorf("check %s = %s (%s), want %s", name, c.Status, c.Detail, st)
		}
	}
}

func TestGoodBackups(t *testing.T) {
	t.Parallel()

	for _, sp := range []spec{
		{format: "custom", compression: "zstd"}, {format: "custom", compression: "gzip"}, {format: "custom", compression: "none"},
		{format: "plain", compression: "gzip"}, {format: "plain", compression: "none"}, {format: "plain", compression: "zstd"},
		{format: "plain", compression: "none", n: 1},
	} {
		t.Run(sp.format+"-"+sp.compression, func(t *testing.T) {
			t.Parallel()
			s := newStore(t)
			makeBackup(t, s, "orders/a.dump", sp)
			r := verifyOne(t, s, "orders/a.dump")
			if !r.OK() {
				t.Fatalf("a good backup failed: %+v", r.Checks)
			}
			wantStatuses(t, r, map[string]Status{
				CheckManifest: OK, CheckObject: OK, CheckSize: OK, CheckChecksum: OK, CheckLayers: OK,
				CheckFormat: OK, CheckDecompress: OK, CheckSignature: Skip,
			})
			if r.Database != "orders" {
				t.Errorf("database = %q", r.Database)
			}
			for i := 1; i < len(r.Checks); i++ { // reported in a stable order
				if order[r.Checks[i].Name] < order[r.Checks[i-1].Name] {
					t.Errorf("checks out of order: %+v", r.Checks)
				}
			}
		})
	}
}

func TestDamage(t *testing.T) {
	t.Parallel()

	const key = "orders/a.dump"
	tests := []struct {
		name   string
		spec   spec
		damage func(t *testing.T, s storage.Storage)
		want   map[string]Status
	}{
		{"flipped byte", spec{format: "custom", compression: "gzip"}, func(t *testing.T, s storage.Storage) {
			b := get(t, s, key)
			b[len(b)/2] ^= 0xff
			put(t, s, key, b)
		}, map[string]Status{CheckChecksum: Fail, CheckSize: OK}},
		{"truncated object", spec{format: "custom", compression: "zstd"}, func(t *testing.T, s storage.Storage) {
			b := get(t, s, key)
			put(t, s, key, b[:len(b)-20])
		}, map[string]Status{CheckSize: Fail, CheckChecksum: Fail, CheckDecompress: Fail}},
		{"manifest with another checksum", spec{format: "plain", compression: "none"}, func(t *testing.T, s storage.Storage) {
			m := readM(t, s, key)
			m.SHA256 = strings.Repeat("0", 64)
			putManifest(t, s, key, m)
		}, map[string]Status{CheckChecksum: Fail, CheckSize: OK, CheckDecompress: OK}},
		{"manifest with another size", spec{format: "plain", compression: "none"}, func(t *testing.T, s storage.Storage) {
			m := readM(t, s, key)
			m.SizeBytes++
			putManifest(t, s, key, m)
		}, map[string]Status{CheckSize: Fail, CheckChecksum: OK}},
		{"manifest with another raw size", spec{format: "plain", compression: "gzip"}, func(t *testing.T, s storage.Storage) {
			m := readM(t, s, key)
			m.RawSizeBytes += 5
			putManifest(t, s, key, m)
		}, map[string]Status{CheckDecompress: Fail, CheckChecksum: OK, CheckSize: OK}},
		{"says gzip, is not compressed", spec{format: "plain", compression: "none"}, func(t *testing.T, s storage.Storage) {
			m := readM(t, s, key)
			m.Compression = "gzip"
			putManifest(t, s, key, m)
		}, map[string]Status{CheckLayers: Fail}},
		{"says none, is gzip", spec{format: "plain", compression: "gzip"}, func(t *testing.T, s storage.Storage) {
			m := readM(t, s, key)
			m.Compression = "none"
			putManifest(t, s, key, m)
		}, map[string]Status{CheckLayers: Fail}},
		{"says custom, is plain SQL", spec{format: "plain", compression: "gzip"}, func(t *testing.T, s storage.Storage) {
			m := readM(t, s, key)
			m.Format = "custom"
			putManifest(t, s, key, m)
		}, map[string]Status{CheckFormat: Fail, CheckLayers: OK, CheckDecompress: OK}},
		{"says plain, is a custom archive", spec{format: "custom", compression: "none"}, func(t *testing.T, s storage.Storage) {
			m := readM(t, s, key)
			m.Format = "plain"
			putManifest(t, s, key, m)
		}, map[string]Status{CheckFormat: Fail}},
		{"says encrypted, is not", spec{format: "plain", compression: "none"}, func(t *testing.T, s storage.Storage) {
			m := readM(t, s, key)
			m.Encryption = &manifest.Encryption{Type: "age", Recipients: []string{"age1x"}}
			putManifest(t, s, key, m)
		}, map[string]Status{CheckLayers: Fail}},
		{"empty object", spec{format: "plain", compression: "none"}, func(t *testing.T, s storage.Storage) {
			put(t, s, key, nil)
		}, map[string]Status{CheckLayers: Fail, CheckSize: Fail, CheckChecksum: Fail}},
		{"no manifest", spec{format: "plain", compression: "none"}, func(t *testing.T, s storage.Storage) {
			if err := s.Delete(context.Background(), manifest.Key(key)); err != nil {
				t.Fatal(err)
			}
		}, map[string]Status{CheckManifest: Fail}},
		{"unusable manifest", spec{format: "plain", compression: "none"}, func(t *testing.T, s storage.Storage) {
			put(t, s, manifest.Key(key), []byte("{not json"))
		}, map[string]Status{CheckManifest: Fail}},
		{"manifest of another object", spec{format: "plain", compression: "none"}, func(t *testing.T, s storage.Storage) {
			m := readM(t, s, key)
			m.ObjectKey = "orders/other.dump"
			putManifest(t, s, key, m)
		}, map[string]Status{CheckManifest: Fail}},
		{"object missing", spec{format: "plain", compression: "none"}, func(t *testing.T, s storage.Storage) {
			if err := s.Delete(context.Background(), key); err != nil {
				t.Fatal(err)
			}
		}, map[string]Status{CheckManifest: OK, CheckObject: Fail}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s := newStore(t)
			makeBackup(t, s, key, tt.spec)
			tt.damage(t, s)
			r := verifyOne(t, s, key)
			if r.OK() || r.Failure() == "" {
				t.Fatalf("damage went unnoticed: %+v", r.Checks)
			}
			wantStatuses(t, r, tt.want)
		})
	}
}

// A damaged compressed stream whose size and checksum still match the
// manifest (the manifest was written after the damage) is found only by decompressing.
func TestDamageOnlyDecompressionFinds(t *testing.T) {
	t.Parallel()

	for _, comp := range []string{"gzip", "zstd"} {
		t.Run(comp, func(t *testing.T) {
			t.Parallel()
			s := newStore(t)
			const key = "orders/a.dump"
			makeBackup(t, s, key, spec{format: "custom", compression: comp})
			b := get(t, s, key)
			b[len(b)-6] ^= 0xff // the integrity trailer
			put(t, s, key, b)
			m := readM(t, s, key)
			m.SizeBytes, m.SHA256 = int64(len(b)), sum(b)
			putManifest(t, s, key, m)
			r := verifyOne(t, s, key)
			wantStatuses(t, r, map[string]Status{CheckSize: OK, CheckChecksum: OK, CheckDecompress: Fail})
			if r.OK() {
				t.Error("the damaged stream was accepted")
			}
		})
	}
}

func TestEncryptedBackupSkipsInnerChecks(t *testing.T) {
	t.Parallel()

	s := newStore(t)
	makeBackup(t, s, "orders/a.dump.age", spec{format: "custom", compression: "none", encrypted: true})
	r := verifyOne(t, s, "orders/a.dump.age")
	if !r.OK() {
		t.Fatalf("%+v", r.Checks)
	}
	wantStatuses(t, r, map[string]Status{CheckLayers: OK, CheckChecksum: OK, CheckSize: OK, CheckFormat: Skip, CheckDecompress: Skip})
	if !strings.Contains(find(r, CheckFormat).Detail, "identity") {
		t.Errorf("the skip must say why: %q", find(r, CheckFormat).Detail)
	}
}

func TestSignatureIsNeverReportedOK(t *testing.T) {
	t.Parallel()

	s := newStore(t)
	const key = "orders/a.dump"
	makeBackup(t, s, key, spec{format: "plain", compression: "none"})
	m := readM(t, s, key)
	m.Signature = base64.StdEncoding.EncodeToString(make([]byte, 64))
	putManifest(t, s, key, m)
	c := find(verifyOne(t, s, key), CheckSignature)
	if c.Status != Skip || !strings.Contains(c.Detail, "no signing key is configured") {
		t.Errorf("signature check = %+v: with no key configured a signature must be skipped, never ok", c)
	}
}

func TestSignatureCheckWithAConfiguredKey(t *testing.T) {
	t.Parallel()

	s := newStore(t)
	const key = "orders/a.dump"
	makeBackup(t, s, key, spec{format: "plain", compression: "none"})
	good := base64.StdEncoding.EncodeToString(make([]byte, 64))
	boom := errors.New("bad signature")
	check := func(m manifest.Manifest) error {
		if m.Signature == good {
			return nil
		}
		return boom
	}
	run := func(sig string) Check {
		m := readM(t, s, key)
		m.Signature = sig
		putManifest(t, s, key, m)
		r, err := Object(context.Background(), s, key, comps(), Options{Signature: check})
		if err != nil {
			t.Fatal(err)
		}
		return find(r, CheckSignature)
	}
	if c := run(good); c.Status != OK {
		t.Errorf("valid: %+v", c)
	}
	if c := run(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 64))); c.Status != Fail || !strings.Contains(c.Detail, "bad signature") {
		t.Errorf("invalid: %+v", c)
	}
	if c := run(""); c.Status != Fail || !strings.Contains(c.Detail, "not signed") {
		t.Errorf("unsigned while signing is enabled must fail: %+v", c)
	}
	// The failure makes the whole result fail, also through All.
	rs, err := All(context.Background(), s, "", comps(), Options{Signature: check})
	if err != nil || len(rs) != 1 || rs[0].OK() {
		t.Errorf("All: %+v, %v", rs, err)
	}
}

// flakyStore fails reads of one key part-way.
type flakyStore struct {
	storage.Storage
	key  string
	err  error
	once bool // fail a single read, then recover
}

func (f flakyStore) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	rc, err := f.Storage.Get(ctx, key)
	if err != nil || key != f.key {
		return rc, err
	}
	return &failAfter{ReadCloser: rc, n: 40, err: f.err, once: f.once}, nil
}

type failAfter struct {
	io.ReadCloser
	n    int
	err  error
	once bool
	hit  bool
}

func (f *failAfter) Read(p []byte) (int, error) {
	if f.n <= 0 && !f.hit {
		f.hit = true
		return 0, f.err
	}
	if f.n <= 0 && !f.once {
		return 0, f.err
	}
	if f.n <= 0 {
		return f.ReadCloser.Read(p) // recovered
	}
	if len(p) > f.n {
		p = p[:f.n]
	}
	n, err := f.ReadCloser.Read(p)
	f.n -= n
	return n, err
}

// A storage failure is not a verdict about the backup.
func TestStorageErrorsAreErrorsNotFailures(t *testing.T) {
	t.Parallel()

	for _, comp := range []string{"none", "gzip"} {
		t.Run(comp, func(t *testing.T) {
			t.Parallel()
			s := newStore(t)
			makeBackup(t, s, "orders/a.dump", spec{format: "custom", compression: comp})
			boom := errors.New("connection reset")
			_, err := Object(context.Background(), flakyStore{Storage: s, key: "orders/a.dump", err: boom}, "orders/a.dump", comps())
			if !errors.Is(err, boom) {
				t.Errorf("err = %v, want the storage error", err)
			}
		})
	}
	// A hiccup that goes away must still be an error: the half-read stream
	// would otherwise look like a damaged backup, or worse, a good one.
	for _, comp := range []string{"none", "gzip"} {
		s := newStore(t)
		makeBackup(t, s, "orders/a.dump", spec{format: "custom", compression: comp})
		boom := errors.New("connection reset")
		if _, err := Object(context.Background(), flakyStore{Storage: s, key: "orders/a.dump", err: boom, once: true}, "orders/a.dump", comps()); !errors.Is(err, boom) {
			t.Errorf("%s, transient read error: err = %v, want the storage error", comp, err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := newStore(t)
	makeBackup(t, s, "orders/a.dump", spec{format: "plain", compression: "none"})
	if _, err := Object(ctx, s, "orders/a.dump", comps()); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: err = %v", err)
	}
	if _, err := Object(context.Background(), s, "../x", comps()); err == nil {
		t.Error("an invalid key must be rejected")
	}
}

func TestAll(t *testing.T) {
	t.Parallel()

	s := newStore(t)
	makeBackup(t, s, "orders/good.dump", spec{format: "custom", compression: "gzip"})
	makeBackup(t, s, "users/good.dump", spec{format: "plain", compression: "none"})
	makeBackup(t, s, "orders/bad.dump", spec{format: "plain", compression: "none"})
	b := get(t, s, "orders/bad.dump")
	b[3] ^= 1
	put(t, s, "orders/bad.dump", b)
	put(t, s, "orders/nomanifest.dump", []byte("-- PostgreSQL database dump\nx"))
	putManifest(t, s, "orders/gone.dump", readM(t, s, "orders/good.dump")) // a manifest whose object is missing
	put(t, s, storage.ProbePrefix+"abc"+storage.ProbeSuffix, []byte("probe"))

	rs, err := All(context.Background(), s, "", comps())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, r := range rs {
		got[r.Key] = r.OK()
	}
	want := map[string]bool{
		"orders/good.dump": true, "users/good.dump": true,
		"orders/bad.dump": false, "orders/nomanifest.dump": false, "orders/gone.dump": false,
	}
	if len(got) != len(want) {
		t.Fatalf("results for %v, want %v", got, want)
	}
	for k, ok := range want {
		if got[k] != ok {
			t.Errorf("%s ok = %v, want %v", k, got[k], ok)
		}
	}
	for i := 1; i < len(rs); i++ {
		if rs[i].Key < rs[i-1].Key {
			t.Errorf("results not sorted: %v", rs)
		}
	}
	only, _ := All(context.Background(), s, "users/", comps())
	if len(only) != 1 || only[0].Key != "users/good.dump" {
		t.Errorf("prefix users/ = %+v", only)
	}
	if none, err := All(context.Background(), s, "nothing/", comps()); err != nil || len(none) != 0 {
		t.Errorf("empty prefix: %v, %v", none, err)
	}
}

// putStored stores bytes exactly as given, with a manifest that matches them.
func putStored(t *testing.T, s storage.Storage, key string, stored, dump []byte, format, compression string) {
	t.Helper()
	m := manifest.Manifest{
		Version: manifest.Version, Tool: "bunker test", Database: manifest.Database{Name: "orders", Type: "postgres", ServerVersion: "16.4", DBName: "orders"},
		Executor: "fake", CreatedAt: time.Date(2026, 12, 6, 20, 30, 0, 0, time.UTC), Format: format, Compression: compression,
		ObjectKey: key, SizeBytes: int64(len(stored)), RawSizeBytes: int64(len(dump)), SHA256: sum(stored),
	}
	put(t, s, key, stored)
	putManifest(t, s, key, m)
}

func compressed(t *testing.T, name string, parts ...[]byte) []byte {
	t.Helper()
	if name == "none" {
		return bytes.Join(parts, nil)
	}
	c := comps()[name]
	var out bytes.Buffer
	for _, p := range parts {
		w, err := c.Wrap(&out)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write(p)
		_ = w.Close()
	}
	return out.Bytes()
}

// A stream that expands far beyond the manifest must be cut off, not decompressed to the end.
func TestDecompressionBombIsStopped(t *testing.T) {
	t.Parallel()

	for _, comp := range []string{"gzip", "zstd"} {
		t.Run(comp, func(t *testing.T) {
			t.Parallel()
			s := newStore(t)
			bomb := append([]byte("PGDMP\x01"), make([]byte, 64<<20)...) // 64 MiB of zeros, a few KiB compressed
			stored := compressed(t, comp, bomb)
			putStored(t, s, "orders/bomb.dump", stored, []byte("PGDMP\x01tiny"), "custom", comp)
			start := time.Now()
			r := verifyOne(t, s, "orders/bomb.dump")
			c := find(r, CheckDecompress)
			if c.Status != Fail || !strings.Contains(c.Detail, "expands beyond") {
				t.Errorf("decompress = %+v, want it stopped at the manifest's size", c)
			}
			if d := time.Since(start); d > 5*time.Second {
				t.Errorf("took %v", d)
			}
		})
	}
}

func TestObjectLargerThanTheManifestIsCutOff(t *testing.T) {
	t.Parallel()

	s := newStore(t)
	makeBackup(t, s, "orders/a.dump", spec{format: "custom", compression: "none"})
	put(t, s, "orders/a.dump", append(get(t, s, "orders/a.dump"), bytes.Repeat([]byte("x"), 5000)...))
	c := find(verifyOne(t, s, "orders/a.dump"), CheckSize)
	if c.Status != Fail || !strings.Contains(c.Detail, "more than") {
		t.Errorf("size = %+v", c)
	}
}

func TestTrailingGarbageAfterTheStreamFails(t *testing.T) {
	t.Parallel()

	for _, comp := range []string{"gzip", "zstd"} {
		t.Run(comp, func(t *testing.T) {
			t.Parallel()
			s := newStore(t)
			dump := dumpFor("custom", 100)
			stored := append(compressed(t, comp, dump), []byte("trailing garbage that is not a frame")...)
			putStored(t, s, "orders/g.dump", stored, dump, "custom", comp) // the manifest matches the damaged bytes
			r := verifyOne(t, s, "orders/g.dump")
			if r.OK() {
				t.Errorf("garbage after the stream was accepted: %+v", r.Checks)
			}
		})
	}
}

// Concatenated frames are valid streams and must verify.
func TestMultiFrameStreamsAreGood(t *testing.T) {
	t.Parallel()

	for _, comp := range []string{"gzip", "zstd"} {
		t.Run(comp, func(t *testing.T) {
			t.Parallel()
			s := newStore(t)
			dump := dumpFor("custom", 5000)
			half := len(dump) / 2
			putStored(t, s, "orders/m.dump", compressed(t, comp, dump[:half], dump[half:]), dump, "custom", comp)
			if r := verifyOne(t, s, "orders/m.dump"); !r.OK() {
				t.Errorf("%+v", r.Checks)
			}
		})
	}
}

func TestPlainDumpWithoutTheClosingMarkerFails(t *testing.T) {
	t.Parallel()

	for _, comp := range []string{"none", "gzip"} {
		t.Run(comp, func(t *testing.T) {
			t.Parallel()
			s := newStore(t)
			cut := dumpFor("plain", 3000)
			cut = cut[:len(cut)-len("\n-- PostgreSQL database dump complete\n")-7] // killed mid-statement; the manifest is written afterwards
			putStored(t, s, "orders/p.sql", compressed(t, comp, cut), cut, "plain", comp)
			r := verifyOne(t, s, "orders/p.sql")
			if c := find(r, CheckFormat); c.Status != Fail || !strings.Contains(c.Detail, "cut off") {
				t.Errorf("format = %+v: restore refuses such a dump, so verify must too", c)
			}
		})
	}
}

// Characterisation: what verify honestly does not prove. A custom archive cut off
// after its header, with a manifest written over the cut file, verifies.
func TestKnownLimitCustomArchiveTruncationIsNotDetected(t *testing.T) {
	t.Parallel()

	s := newStore(t)
	cut := dumpFor("custom", 10)[:20]
	putStored(t, s, "orders/c.dump", cut, cut, "custom", "none")
	if r := verifyOne(t, s, "orders/c.dump"); !r.OK() {
		t.Fatalf("the documented limit changed; update the docs and this test: %+v", r.Checks)
	}
	if !strings.Contains(find(verifyOne(t, s, "orders/c.dump"), CheckFormat).Detail, "end is not checked") {
		t.Error("the OK detail must say that a custom archive's end is not checked")
	}
}

func TestMissingBackupIsNotFound(t *testing.T) {
	t.Parallel()

	s := newStore(t)
	_, err := Object(context.Background(), s, "orders/nothing.dump", comps())
	if !errors.Is(err, storage.ErrNotFound) {
		t.Errorf("err = %v, want ErrNotFound: nothing is stored there", err)
	}
	// A manifest alone is still a (failing) result, not "not found".
	putManifest(t, s, "orders/x.dump", manifest.Manifest{Version: 1, Tool: "t", CreatedAt: time.Date(2026, 12, 6, 20, 30, 0, 0, time.UTC), Database: manifest.Database{Name: "o"}, Format: "plain", Compression: "none",
		ObjectKey: "orders/x.dump", SHA256: strings.Repeat("a", 64)})
	r, err := Object(context.Background(), s, "orders/x.dump", comps())
	if err != nil || r.OK() || find(r, CheckObject).Status != Fail {
		t.Errorf("manifest only: %+v, %v", r.Checks, err)
	}
}

// failOneKey makes reads of one object fail.
type failOneKey struct {
	storage.Storage
	key string
}

func (f failOneKey) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	if key == f.key {
		return nil, errors.New("connection reset")
	}
	return f.Storage.Get(ctx, key)
}

func TestAllKeepsResultsWhenOneObjectCannotBeRead(t *testing.T) {
	t.Parallel()

	s := newStore(t)
	makeBackup(t, s, "orders/a.dump", spec{format: "plain", compression: "none"})
	makeBackup(t, s, "orders/b.dump", spec{format: "plain", compression: "none"})
	makeBackup(t, s, "orders/c.dump", spec{format: "plain", compression: "none"})
	rs, err := All(context.Background(), failOneKey{Storage: s, key: "orders/b.dump"}, "", comps())
	if err == nil || !strings.Contains(err.Error(), "connection reset") {
		t.Fatalf("err = %v", err)
	}
	if len(rs) != 3 || !rs[0].OK() || !rs[2].OK() || !rs[1].Errored || rs[1].OK() {
		t.Errorf("results = %+v: the objects that could be read must still be reported", rs)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := All(ctx, s, "", comps()); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
}

// endlessStore serves a never-ending gzip stream of zeros for one key. A guard
// that does not cut it off lets the read run until the safety timer fires.
type endlessStore struct {
	storage.Storage
	key string
}

func (e endlessStore) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	if key != e.key {
		return e.Storage.Get(ctx, key)
	}
	pr, pw := io.Pipe()
	go func() {
		zw, _ := gzipc.New().Wrap(pw)
		chunk := make([]byte, 64<<10)
		_, _ = zw.Write([]byte("PGDMP\x01"))
		for {
			if _, err := zw.Write(chunk); err != nil {
				return
			}
		}
	}()
	time.AfterFunc(8*time.Second, func() { _ = pr.CloseWithError(errors.New("safety timer: the guard did not stop the stream")) })
	return pr, nil
}

func TestEndlessStreamsAreCutOff(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		size, raw int64
		check     string
		want      string
	}{
		{"decompressed size is capped", 20000, 100, CheckDecompress, "expands beyond"},
		{"stored size is capped", 2000, 1 << 40, CheckSize, "more than"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s := newStore(t)
			const key = "orders/endless.dump"
			m := manifest.Manifest{Version: 1, Tool: "t", CreatedAt: time.Date(2026, 12, 6, 20, 30, 0, 0, time.UTC), Database: manifest.Database{Name: "orders"}, Format: "custom", Compression: "gzip",
				ObjectKey: key, SizeBytes: tt.size, RawSizeBytes: tt.raw, SHA256: strings.Repeat("a", 64)}
			putManifest(t, s, key, m)
			start := time.Now()
			r, err := Object(context.Background(), endlessStore{Storage: s, key: key}, key, comps())
			if err != nil {
				t.Fatalf("err = %v: the guard did not stop the stream", err)
			}
			if c := find(r, tt.check); c.Status != Fail || !strings.Contains(c.Detail, tt.want) {
				t.Errorf("%s = %+v", tt.check, c)
			}
			if d := time.Since(start); d > 4*time.Second {
				t.Errorf("took %v: the stream was not cut off", d)
			}
		})
	}
}
