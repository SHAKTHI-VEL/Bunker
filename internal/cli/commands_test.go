package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/YOUR_ORG/bunker/internal/compress"
	gzipc "github.com/YOUR_ORG/bunker/internal/compress/gzip"
	"github.com/YOUR_ORG/bunker/internal/compress/none"
	zstdc "github.com/YOUR_ORG/bunker/internal/compress/zstd"
	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/crypto"
	"github.com/YOUR_ORG/bunker/internal/database"
	"github.com/YOUR_ORG/bunker/internal/detect"
	"github.com/YOUR_ORG/bunker/internal/executor"
	"github.com/YOUR_ORG/bunker/internal/manifest"
	"github.com/YOUR_ORG/bunker/internal/pipeline"
	"github.com/YOUR_ORG/bunker/internal/storage"
	storagelocal "github.com/YOUR_ORG/bunker/internal/storage/local"
	"go.yaml.in/yaml/v3"
)

// ---- fakes -----------------------------------------------------------------------------

type fakeExec struct{}

func (fakeExec) Run(context.Context, []string, map[string]string, io.Reader, io.Writer) error {
	return errors.New("the fake executor runs nothing")
}
func (fakeExec) Describe() string { return "fake-exec" }

// fakeDB dumps a fixed payload and records what it is asked to restore.
type fakeDB struct {
	dump       []byte
	dumpErr    error
	versionErr error
	restored   bool
	gotFormat  detect.Format
	gotOpts    database.RestoreOptions
	gotData    []byte
	restoreErr error
	stopAfter  int // read only this many bytes, then return
	backupOpts database.BackupOptions
}

func (f *fakeDB) Name() string { return "orders" }
func (f *fakeDB) Version(context.Context) (string, error) {
	return "16.4", f.versionErr
}
func (f *fakeDB) Backup(_ context.Context, o database.BackupOptions, w io.Writer) error {
	f.backupOpts = o
	if _, err := w.Write(f.dump); err != nil {
		return err
	}
	return f.dumpErr
}
func (f *fakeDB) Restore(_ context.Context, o database.RestoreOptions, r io.Reader, fm detect.Format) error {
	f.restored, f.gotOpts, f.gotFormat = true, o, fm
	var err error
	if f.stopAfter > 0 {
		f.gotData = make([]byte, f.stopAfter)
		_, err = io.ReadFull(r, f.gotData)
	} else {
		f.gotData, err = io.ReadAll(r)
	}
	if err != nil {
		return err
	}
	return f.restoreErr
}

type env struct {
	db      *fakeDB
	root    string // storage root
	cfgPath string
	lockDir string // each env has its own, so parallel tests never share a lock
	deps    deps
	now     time.Time
}

func newEnv(t *testing.T, extraConfig string) *env {
	t.Helper()
	root := t.TempDir()
	e := &env{db: &fakeDB{dump: []byte("PGDMP-fake-dump-" + strings.Repeat("row;", 5000))}, root: root, now: time.Date(2026, 12, 6, 20, 30, 0, 0, time.UTC), lockDir: t.TempDir()}
	e.cfgPath = writeConfig(t, fmt.Sprintf(`
databases:
  orders: {type: postgres, database: orders, executor: {type: local}}
  users: {type: postgres, database: users, executor: {type: local}}
storages:
  disk: {type: local, path: %s}
  other: {type: local, path: %s}
defaults: {storage: disk, compress: gzip}
lock_dir: %s
%s
`, root, t.TempDir(), e.lockDir, extraConfig))
	e.deps = deps{
		NewExecutor: func(config.Executor) (executor.Executor, error) { return fakeExec{}, nil },
		NewDatabase: func(string, config.Database, executor.Executor) (database.Database, error) { return e.db, nil },
		NewStorage: func(_ string, c config.Storage) (storage.Storage, error) {
			return storagelocal.New(c.Path)
		},
		Compressor: func(n string) (compress.Compressor, error) {
			switch n {
			case "none":
				return none.New(), nil
			case "gzip":
				return gzipc.New(), nil
			case "zstd":
				return zstdc.New(), nil
			}
			return nil, fmt.Errorf("unknown compressor %q", n)
		},
		Compressors: func() map[string]compress.Compressor {
			return map[string]compress.Compressor{"gzip": gzipc.New(), "zstd": zstdc.New()}
		},
		Now: func() time.Time { return e.now },
	}
	return e
}

func (e *env) run(args ...string) (code int, stdout, stderr string) {
	var so, se bytes.Buffer
	code = executeWith(context.Background(), append([]string{"--config", e.cfgPath}, args...), &so, &se, e.deps)
	return code, so.String(), se.String()
}

func (e *env) backup(t *testing.T, args ...string) backupResult {
	t.Helper()
	code, out, errOut := e.run(append([]string{"backup", "-o", "json"}, args...)...)
	if code != ExitOK {
		t.Fatalf("backup exited %d: %s", code, errOut)
	}
	var r backupResult
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatalf("backup output is not JSON: %v\n%s", err, out)
	}
	return r
}

// ---- backup ----------------------------------------------------------------------------

func TestBackupWritesObjectAndManifest(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "")
	r := e.backup(t, "--db", "orders")

	if r.Key != "orders/2026-12-06T20-30-00.000Z.dump.gz" || r.ManifestKey != r.Key+".manifest.json" {
		t.Errorf("keys = %q, %q", r.Key, r.ManifestKey)
	}
	if !e.db.backupOpts.Compressed || e.db.backupOpts.Format != "custom" {
		t.Errorf("driver options = %+v", e.db.backupOpts)
	}
	data, err := os.ReadFile(filepath.Join(e.root, filepath.FromSlash(r.Key)))
	if err != nil {
		t.Fatal(err)
	}
	mb, err := os.ReadFile(filepath.Join(e.root, filepath.FromSlash(r.ManifestKey)))
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Parse(bytes.NewReader(mb))
	if err != nil {
		t.Fatal(err)
	}
	if m.SHA256 != r.SHA256 || m.SizeBytes != int64(len(data)) || m.RawSizeBytes != int64(len(e.db.dump)) || m.ObjectKey != r.Key {
		t.Errorf("manifest %+v does not describe the stored object (%d bytes) / result %+v", m, len(data), r)
	}
	if m.Database.Name != "orders" || m.Database.ServerVersion != "16.4" || m.Database.DBName != "orders" || m.Executor != "fake-exec" ||
		m.Compression != "gzip" || m.Format != "custom" || !m.CreatedAt.Equal(e.now) || m.Encryption != nil {
		t.Errorf("manifest = %+v", m)
	}
	if strings.Contains(string(mb), "PASSWORD") {
		t.Error("a manifest must hold no secrets")
	}
}

func TestBackupFlagsAndDefaults(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "")
	r := e.backup(t, "--db", "users", "--compress", "none", "--format", "plain", "--storage", "disk")
	if r.Key != "users/2026-12-06T20-30-00.000Z.sql" || r.Compression != "none" || r.Format != "plain" {
		t.Errorf("result = %+v", r)
	}
	if e.db.backupOpts.Compressed || e.db.backupOpts.Format != "plain" {
		t.Errorf("driver options = %+v", e.db.backupOpts)
	}
}

func TestBackupUsageErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		args []string
		want string
	}{
		{"no db with two configured", []string{"backup"}, "choose a db with --db"},
		{"unknown db", []string{"backup", "--db", "nope"}, `unknown db "nope"`},
		{"unknown storage", []string{"backup", "--db", "orders", "--storage", "nope"}, `unknown storage "nope"`},
		{"unknown compressor", []string{"backup", "--db", "orders", "--compress", "lz4"}, "--compress"},
		{"unknown format", []string{"backup", "--db", "orders", "--format", "tar"}, "--format"},
		{"extra argument", []string{"backup", "stray"}, "unknown command"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, "")
			code, out, errOut := e.run(tt.args...)
			if code != ExitUsage || !strings.Contains(errOut, tt.want) || out != "" {
				t.Errorf("code = %d, stdout = %q, stderr = %q; want usage error containing %q", code, out, errOut, tt.want)
			}
		})
	}
}

func TestBackupRefusesSilentDowngrades(t *testing.T) {
	t.Parallel()

	for name, extra := range map[string]string{
		"encryption with an unusable recipient": "encryption: {enabled: true, recipients: [age1abc]}",
		"signing with a missing key file":       "signing: {enabled: true, private_key_file: /nonexistent/sign.key}",
		"signing with only a public key":        "signing: {enabled: true, public_key: " + newSigningKey(t).PublicKey + "}",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, extra)
			code, _, errOut := e.run("backup", "--db", "orders")
			if code == ExitOK {
				t.Fatalf("a backup was written although the config asks for %s", name)
			}
			if !strings.Contains(errOut, "recipient 1") && !strings.Contains(errOut, "does not exist") && !strings.Contains(errOut, "can verify backups but not sign") {
				t.Errorf("stderr = %q, want the refusal explained", errOut)
			}
			if entries, _ := os.ReadDir(e.root); len(entries) != 0 {
				t.Errorf("objects were written: %v", entries)
			}
		})
	}
}

func newIdentity(t *testing.T) *crypto.Generated {
	t.Helper()
	g, err := crypto.Generate(filepath.Join(t.TempDir(), "id.key"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func TestEncryptedBackupAndRestore(t *testing.T) {
	t.Parallel()

	a, b := newIdentity(t), newIdentity(t)
	other := newIdentity(t)
	e := newEnv(t, fmt.Sprintf("encryption: {enabled: true, recipients: [%s, %s]}", a.PublicKey, b.PublicKey))
	r := e.backup(t, "--db", "orders", "--compress", "zstd")
	if !r.Encrypted || !strings.HasSuffix(r.Key, ".dump.zst.age") {
		t.Fatalf("result = %+v", r)
	}
	stored, _ := os.ReadFile(filepath.Join(e.root, filepath.FromSlash(r.Key)))
	if !bytes.HasPrefix(stored, []byte("age-encryption.org/v1")) || bytes.Contains(stored, []byte("PGDMP")) || bytes.Contains(stored, e.db.dump[:40]) {
		t.Fatal("the stored object is not an encrypted stream")
	}
	mb, _ := os.ReadFile(filepath.Join(e.root, filepath.FromSlash(r.ManifestKey)))
	for _, want := range []string{`"type": "age"`, a.PublicKey, b.PublicKey, `"compression": "zstd"`} {
		if !strings.Contains(string(mb), want) {
			t.Errorf("manifest lacks %s:\n%s", want, mb)
		}
	}
	if strings.Contains(string(mb), "AGE-SECRET-KEY") {
		t.Error("manifest contains a secret key")
	}

	// Either identity restores; the data is back byte for byte.
	for _, id := range []*crypto.Generated{a, b} {
		e.db.restored, e.db.gotData = false, nil
		if code, _, errOut := e.run("restore", "--db", "orders", "--key", r.Key, "--identity", id.Path); code != ExitOK || !bytes.Equal(e.db.gotData, e.db.dump) {
			t.Fatalf("restore with %s: code = %d, stderr = %q", id.Path, code, errOut)
		}
	}
	// The identity can come from the config instead.
	e2 := newEnv(t, fmt.Sprintf("encryption: {enabled: true, recipients: [%s], identity_file: %s}", a.PublicKey, a.Path))
	r2 := e2.backup(t, "--db", "orders")
	if code, _, errOut := e2.run("restore", "--db", "orders", "--key", r2.Key); code != ExitOK || !bytes.Equal(e2.db.gotData, e2.db.dump) {
		t.Fatalf("restore with the configured identity: code = %d, stderr = %q", code, errOut)
	}

	// No identity: refused with the fix, database untouched. Wrong identity: same.
	e.db.restored = false
	if code, _, errOut := e.run("restore", "--db", "orders", "--key", r.Key); code == ExitOK || e.db.restored || !strings.Contains(errOut, "--identity") {
		t.Errorf("no identity: code = %d, restored = %v, stderr = %q", code, e.db.restored, errOut)
	}
	if code, _, errOut := e.run("restore", "--db", "orders", "--key", r.Key, "--identity", other.Path); code == ExitOK || e.db.restored || !strings.Contains(errOut, "does not match any recipient") {
		t.Errorf("wrong identity: code = %d, restored = %v, stderr = %q", code, e.db.restored, errOut)
	}
	// A key file others can read is refused, and the database stays untouched.
	if err := os.Chmod(a.Path, 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := e.run("restore", "--db", "orders", "--key", r.Key, "--identity", a.Path); code == ExitOK || e.db.restored || !strings.Contains(errOut, "chmod 600") {
		t.Errorf("wide key file: code = %d, restored = %v, stderr = %q", code, e.db.restored, errOut)
	}
	// verify checks the outer layer and says the rest was skipped.
	if code, out, _ := e.run("verify", "-o", "json"); code != ExitOK || !strings.Contains(out, "identity") {
		t.Errorf("verify: code = %d\n%s", code, out)
	}
}

func TestEncryptedBackupDamagedAfterTheFactIsRefused(t *testing.T) {
	t.Parallel()

	a := newIdentity(t)
	e := newEnv(t, fmt.Sprintf("encryption: {enabled: true, recipients: [%s]}", a.PublicKey))
	r := e.backup(t, "--db", "orders")
	obj := filepath.Join(e.root, filepath.FromSlash(r.Key))
	data, _ := os.ReadFile(obj)
	data[len(data)-30] ^= 1
	_ = os.WriteFile(obj, data, 0o600)
	// The checksum catches it before anything else.
	if code, _, _ := e.run("restore", "--db", "orders", "--key", r.Key, "--identity", a.Path); code != ExitVerificationError || e.db.restored {
		t.Errorf("code = %d, restored = %v", code, e.db.restored)
	}
	// Even with the checksum skipped, age's authentication stops it.
	e.db.restored = false
	code, _, _ := e.run("restore", "--db", "orders", "--key", r.Key, "--identity", a.Path, "--insecure-skip-verify")
	if code == ExitOK {
		t.Error("a modified age stream was restored")
	}
}

func TestManifestEncryptionClaimMustMatchTheObject(t *testing.T) {
	t.Parallel()

	a := newIdentity(t)
	e := newEnv(t, fmt.Sprintf("encryption: {enabled: true, recipients: [%s]}", a.PublicKey))
	r := e.backup(t, "--db", "orders")
	mpath := filepath.Join(e.root, filepath.FromSlash(r.ManifestKey))
	mb, _ := os.ReadFile(mpath)
	m, err := manifest.Parse(bytes.NewReader(mb))
	if err != nil {
		t.Fatal(err)
	}
	m.Encryption = nil // the manifest now claims a plaintext backup; the object is still age
	out, _ := m.Marshal()
	_ = os.WriteFile(mpath, out, 0o600)
	code, _, errOut := e.run("restore", "--db", "orders", "--key", r.Key, "--identity", a.Path)
	if code != ExitVerificationError || e.db.restored || !strings.Contains(errOut, "encrypted=false") {
		t.Errorf("code = %d, restored = %v, stderr = %q", code, e.db.restored, errOut)
	}
}

func TestManifestRecipientsAreNormalisedAndDuplicatesRefused(t *testing.T) {
	t.Parallel()

	a := newIdentity(t)
	e := newEnv(t, "")
	r := e.backup(t, "--db", "orders", "--recipient", "  "+a.PublicKey+"  ")
	mb, _ := os.ReadFile(filepath.Join(e.root, filepath.FromSlash(r.ManifestKey)))
	if !strings.Contains(string(mb), `"`+a.PublicKey+`"`) {
		t.Errorf("manifest recipients are not the trimmed key:\n%s", mb)
	}
	before, _ := os.ReadDir(e.root)
	if code, _, errOut := e.run("backup", "--db", "orders", "--recipient", a.PublicKey, "--recipient", a.PublicKey); code != ExitUsage || !strings.Contains(errOut, "duplicate") {
		t.Errorf("duplicate: code = %d, stderr = %q", code, errOut)
	}
	after, _ := os.ReadDir(e.root)
	if len(before) != len(after) {
		t.Error("a backup was written although the recipients were refused")
	}
}

func TestBackupRecipientFlagEncryptsWithoutConfig(t *testing.T) {
	t.Parallel()

	a := newIdentity(t)
	e := newEnv(t, "")
	r := e.backup(t, "--db", "orders", "--recipient", a.PublicKey)
	if !r.Encrypted || !strings.HasSuffix(r.Key, ".age") {
		t.Fatalf("result = %+v", r)
	}
	if code, _, errOut := e.run("backup", "--db", "orders", "--recipient", "nope"); code != ExitUsage || !strings.Contains(errOut, "recipient 1") {
		t.Errorf("bad recipient: code = %d, stderr = %q", code, errOut)
	}
	plain := newEnv(t, "")
	if pr := plain.backup(t, "--db", "orders"); pr.Encrypted || strings.HasSuffix(pr.Key, ".age") {
		t.Errorf("unencrypted config produced %+v", pr)
	}
}

func TestKeygenCommand(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "")
	path := filepath.Join(t.TempDir(), "backup.key")
	code, out, errOut := e.run("keygen", "--out", path, "-o", "json")
	var r keygenResult
	if code != ExitOK || json.Unmarshal([]byte(out), &r) != nil || r.Path != path || !strings.HasPrefix(r.PublicKey, "age1") {
		t.Fatalf("code = %d, stdout = %q, stderr = %q", code, out, errOut)
	}
	if strings.Contains(out+errOut, "AGE-SECRET-KEY") {
		t.Error("the private key was printed")
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("stat = %v, %v", fi, err)
	}
	if code, _, errOut := e.run("keygen", "--out", path); code != ExitError || !strings.Contains(errOut, "never overwrites") {
		t.Errorf("second run: code = %d, stderr = %q", code, errOut)
	}
	if code, out, _ := e.run("keygen"); code != ExitUsage || out != "" {
		t.Errorf("no --out: code = %d, stdout = %q", code, out)
	}
	if code, out, _ := e.run("keygen", "--out", filepath.Join(t.TempDir(), "k2"), "-o", "table"); code != ExitOK || !strings.Contains(out, "PUBLIC KEY") {
		t.Errorf("table: code = %d\n%s", code, out)
	}
}

func TestBackupFailureWritesNothing(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "")
	e.db.dumpErr = errors.New("pg_dump exited with status 1")
	code, out, errOut := e.run("backup", "--db", "orders")
	if code != ExitError || out != "" || !strings.Contains(errOut, "pg_dump exited with status 1") {
		t.Errorf("code = %d, stdout = %q, stderr = %q", code, out, errOut)
	}
	var left []string
	_ = filepath.WalkDir(e.root, func(p string, d os.DirEntry, _ error) error {
		if !d.IsDir() {
			left = append(left, p)
		}
		return nil
	})
	if len(left) != 0 {
		t.Errorf("a failed backup left %v", left)
	}

	e.db.dumpErr, e.db.versionErr = nil, errors.New("connection refused")
	if code, _, errOut := e.run("backup", "--db", "orders"); code != ExitError || !strings.Contains(errOut, "bunker doctor --db orders") {
		t.Errorf("code = %d, stderr = %q: a version failure should point at doctor", code, errOut)
	}
}

// failingManifestStore fails Put for manifests.
type failingManifestStore struct{ storage.Storage }

func (s failingManifestStore) Put(ctx context.Context, key string, r io.Reader) error {
	if manifest.IsKey(key) {
		return errors.New("quota exceeded")
	}
	return s.Storage.Put(ctx, key, r)
}

func TestBackupRemovesTheObjectWhenTheManifestFails(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "")
	e.deps.NewStorage = func(_ string, c config.Storage) (storage.Storage, error) {
		s, err := storagelocal.New(c.Path)
		return failingManifestStore{s}, err
	}
	code, _, errOut := e.run("backup", "--db", "orders")
	if code != ExitError || !strings.Contains(errOut, "removed again") {
		t.Errorf("code = %d, stderr = %q", code, errOut)
	}
	s, _ := storagelocal.New(e.root)
	if objs, _ := s.List(context.Background(), ""); len(objs) != 0 {
		t.Errorf("a data object without a manifest was left: %v", objs)
	}
}

func TestBackupOutputFormats(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "")
	code, out, errOut := e.run("backup", "--db", "orders", "-o", "table")
	if code != ExitOK || !strings.Contains(out, "orders/2026-12-06T20-30-00.000Z.dump.gz") || !strings.Contains(out, " B ") {
		t.Errorf("table: code = %d, out = %q, err = %q", code, out, errOut)
	}
	// Logs go to stderr, never into the data on stdout.
	if strings.Contains(out, "level=") || !strings.Contains(errOut, "backing up") {
		t.Errorf("stdout = %q, stderr = %q", out, errOut)
	}
	e.now = e.now.Add(time.Second)
	code, out, _ = e.run("backup", "--db", "orders", "-o", "json")
	var m map[string]any
	if err := json.Unmarshal([]byte(out), &m); code != ExitOK || err != nil || m["created_at"] != "2026-12-06T20:30:01Z" {
		t.Errorf("json: code = %d, err = %v, out = %q", code, err, out)
	}
	if _, ok := m["size_bytes"].(float64); !ok {
		t.Errorf("json sizes are raw bytes: %v", m["size_bytes"])
	}
}

// ---- restore ---------------------------------------------------------------------------

func TestBackupThenRestoreRoundTrip(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "")
	r := e.backup(t, "--db", "orders")
	e.db.restored = false

	code, out, errOut := e.run("restore", "--db", "orders", "--key", r.Key, "--target-db", "scratch", "--clean", "-o", "json")
	if code != ExitOK {
		t.Fatalf("restore exited %d: %s", code, errOut)
	}
	if !bytes.Equal(e.db.gotData, e.db.dump) {
		t.Errorf("restored %d bytes, want the original %d", len(e.db.gotData), len(e.db.dump))
	}
	if e.db.gotFormat != detect.PostgresCustom || e.db.gotOpts.TargetDB != "scratch" || !e.db.gotOpts.Clean {
		t.Errorf("driver got format %q, opts %+v", e.db.gotFormat, e.db.gotOpts)
	}
	var res restoreResult
	if err := json.Unmarshal([]byte(out), &res); err != nil || !res.Verified || res.Format != "postgres-custom" || len(res.Layers) != 1 || res.Layers[0] != "gzip" {
		t.Errorf("result = %+v, %v", res, err)
	}
}

func TestRestoreFromFileWithSiblingManifest(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "")
	r := e.backup(t, "--db", "orders", "--compress", "zstd")
	e.db.restored = false
	file := filepath.Join(e.root, filepath.FromSlash(r.Key))

	if code, _, errOut := e.run("restore", "--db", "orders", "--file", file); code != ExitOK || !bytes.Equal(e.db.gotData, e.db.dump) {
		t.Fatalf("code = %d, stderr = %s", code, errOut)
	}

	// A copy elsewhere, without its manifest, needs --sha256 or --insecure-skip-verify.
	copyPath := filepath.Join(t.TempDir(), "copy.bin")
	b, _ := os.ReadFile(file)
	_ = os.WriteFile(copyPath, b, 0o600)
	e.db.restored = false
	code, _, errOut := e.run("restore", "--db", "orders", "--file", copyPath)
	if code != ExitVerificationError || !strings.Contains(errOut, "--sha256") || e.db.restored {
		t.Errorf("code = %d, restored = %v, stderr = %q", code, e.db.restored, errOut)
	}
	if code, _, errOut := e.run("restore", "--db", "orders", "--file", copyPath, "--sha256", r.SHA256); code != ExitOK {
		t.Errorf("with --sha256: code = %d, stderr = %q", code, errOut)
	}
	e.db.restored = false
	if code, _, errOut := e.run("restore", "--db", "orders", "--file", copyPath, "--insecure-skip-verify", "-o", "json"); code != ExitOK || !strings.Contains(errOut, "without checksum verification") {
		t.Errorf("with --insecure-skip-verify: code = %d, stderr = %q", code, errOut)
	}
	e.db.restored = false
	if code, _, _ := e.run("restore", "--db", "orders", "--file", copyPath, "--sha256", strings.Repeat("0", 64)); code != ExitVerificationError || e.db.restored {
		t.Errorf("wrong --sha256: code = %d (want %d), restored = %v", code, ExitVerificationError, e.db.restored)
	}
}

func TestRestoreRefusesTamperedBackup(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "")
	r := e.backup(t, "--db", "orders")
	e.db.restored = false
	obj := filepath.Join(e.root, filepath.FromSlash(r.Key))
	b, _ := os.ReadFile(obj)
	b[len(b)/2] ^= 0xff
	if err := os.WriteFile(obj, b, 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := e.run("restore", "--db", "orders", "--key", r.Key)
	if code != ExitVerificationError || e.db.restored || out != "" || !strings.Contains(errOut, "database was not touched") {
		t.Errorf("code = %d (want %d), restored = %v, stderr = %q", code, ExitVerificationError, e.db.restored, errOut)
	}
}

func TestRestoreNeedsAManifestUnlessSkipped(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "")
	r := e.backup(t, "--db", "orders")
	e.db.restored = false
	if err := os.Remove(filepath.Join(e.root, filepath.FromSlash(r.ManifestKey))); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := e.run("restore", "--db", "orders", "--key", r.Key)
	if code != ExitVerificationError || e.db.restored || !strings.Contains(errOut, "cannot be verified") || !strings.Contains(errOut, "--insecure-skip-verify") {
		t.Errorf("code = %d, restored = %v, stderr = %q", code, e.db.restored, errOut)
	}
	if code, _, errOut := e.run("restore", "--db", "orders", "--key", r.Key, "--insecure-skip-verify"); code != ExitOK || !e.db.restored {
		t.Errorf("code = %d, stderr = %q", code, errOut)
	}
}

func TestRestoreRefusesAManifestForAnotherObject(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "")
	a := e.backup(t, "--db", "orders")
	e.now = e.now.Add(time.Hour)
	b := e.backup(t, "--db", "orders")
	e.db.restored = false
	// B's manifest is copied over A's.
	mb, _ := os.ReadFile(filepath.Join(e.root, filepath.FromSlash(b.ManifestKey)))
	if err := os.WriteFile(filepath.Join(e.root, filepath.FromSlash(a.ManifestKey)), mb, 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := e.run("restore", "--db", "orders", "--key", a.Key)
	if code != ExitVerificationError || e.db.restored || !strings.Contains(errOut, "describes") {
		t.Errorf("code = %d, restored = %v, stderr = %q", code, e.db.restored, errOut)
	}
}

func TestRestoreUsageErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		args []string
		want string
	}{
		{"no source", []string{"restore", "--db", "orders"}, "exactly one of --key"},
		{"both sources", []string{"restore", "--db", "orders", "--key", "a/b", "--file", "x"}, "exactly one of --key"},
		{"no db", []string{"restore", "--key", "orders/x.dump"}, "--db is required"},
		{"unknown db", []string{"restore", "--db", "nope", "--key", "orders/x.dump"}, `unknown db "nope"`},
		{"bad key", []string{"restore", "--db", "orders", "--key", "../x"}, "--key"},
		{"storage with file", []string{"restore", "--db", "orders", "--file", "x", "--storage", "disk"}, "--storage goes with --key"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, "")
			code, _, errOut := e.run(tt.args...)
			if code != ExitUsage || !strings.Contains(errOut, tt.want) || e.db.restored {
				t.Errorf("code = %d, stderr = %q, want a usage error containing %q", code, errOut, tt.want)
			}
		})
	}
}

func TestRestoreOfMissingObjectsAndFiles(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "")
	if code, _, errOut := e.run("restore", "--db", "orders", "--key", "orders/nothing.dump"); code != ExitError || !strings.Contains(errOut, "bunker list") {
		t.Errorf("missing object: code = %d, stderr = %q", code, errOut)
	}
	if code, _, _ := e.run("restore", "--db", "orders", "--file", filepath.Join(t.TempDir(), "nope")); code != ExitError {
		t.Errorf("missing file: code = %d", code)
	}
	if code, _, errOut := e.run("restore", "--db", "orders", "--file", t.TempDir()); code != ExitUsage || !strings.Contains(errOut, "not a regular file") {
		t.Errorf("directory: code = %d, stderr = %q", code, errOut)
	}
	if e.db.restored {
		t.Error("the database was touched")
	}
}

// ---- list ------------------------------------------------------------------------------

func TestList(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "")
	a := e.backup(t, "--db", "orders", "--compress", "none")
	e.now = e.now.Add(time.Hour)
	b := e.backup(t, "--db", "orders", "--compress", "gzip")
	e.now = e.now.Add(time.Hour)
	c := e.backup(t, "--db", "users", "--compress", "zstd")

	s, _ := storagelocal.New(e.root)
	ctx := context.Background()
	_ = s.Put(ctx, "bunker-doctor-abc.probe", strings.NewReader("probe"))
	_ = s.Put(ctx, "orders/2026-01-01T00-00-00.000Z.dump", strings.NewReader("no manifest here"))
	_ = s.Put(ctx, "orders/bad.dump", strings.NewReader("x"))
	_ = s.Put(ctx, "orders/bad.dump.manifest.json", strings.NewReader("not json"))
	// Truncate b so its manifest no longer matches.
	_ = os.Truncate(filepath.Join(e.root, filepath.FromSlash(b.Key)), 10)

	list := func(args ...string) backupList {
		t.Helper()
		code, out, errOut := e.run(append([]string{"list", "-o", "json"}, args...)...)
		if code != ExitOK {
			t.Fatalf("list exited %d: %s", code, errOut)
		}
		var l backupList
		if err := json.Unmarshal([]byte(out), &l); err != nil {
			t.Fatalf("not JSON: %v\n%s", err, out)
		}
		return l
	}
	keys := func(l backupList) []string {
		var k []string
		for _, r := range l {
			k = append(k, r.Key)
		}
		return k
	}

	all := list()
	for _, r := range all {
		if manifest.IsKey(r.Key) || strings.HasPrefix(r.Key, "bunker-doctor-") {
			t.Errorf("%q must not be listed", r.Key)
		}
	}
	if len(all) != 5 {
		t.Errorf("listed %d: %v", len(all), keys(all))
	}
	status := map[string]string{}
	for _, r := range all {
		status[r.Key] = r.Status
	}
	want := map[string]string{
		a.Key: statusOK, b.Key: statusSizeMismatch, c.Key: statusOK,
		"orders/2026-01-01T00-00-00.000Z.dump": statusNoManifest, "orders/bad.dump": statusBadManifest,
	}
	for k, v := range want {
		if status[k] != v {
			t.Errorf("status[%s] = %q, want %q", k, status[k], v)
		}
	}
	pos := map[string]int{}
	for i, r := range all {
		pos[r.Key] = i
	}
	if pos[c.Key] >= pos[b.Key] || pos[b.Key] >= pos[a.Key] {
		t.Errorf("newest first (by manifest time): got %v", keys(all))
	}
	if only := list("--db", "users"); len(only) != 1 || only[0].Key != c.Key || only[0].Database != "users" {
		t.Errorf("--db users = %v", keys(only))
	}
	if lim := list("--limit", "2"); len(lim) != 2 {
		t.Errorf("--limit 2 = %v", keys(lim))
	}
	bySize := list("--sort", "size")
	for i := 1; i < len(bySize); i++ {
		if bySize[i].SizeBytes > bySize[i-1].SizeBytes {
			t.Errorf("not sorted by size: %v", bySize)
		}
	}
	if r := list("--db", "orders"); r[len(r)-1].Key == "" || r[0].SHA256 == "" && r[0].Status == statusOK {
		t.Errorf("rows = %+v", r)
	}

	// An empty storage lists as [] (valid for jq), not null.
	code, out, _ := e.run("list", "--storage", "other", "-o", "json")
	if code != ExitOK || strings.TrimSpace(out) != "[]" {
		t.Errorf("empty list: code = %d, out = %q", code, out)
	}
}

func TestListTableAndErrors(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "")
	e.backup(t, "--db", "orders")
	code, out, _ := e.run("list", "-o", "table")
	if code != ExitOK || !strings.Contains(out, " B ") || !strings.Contains(out, "STATUS") || !strings.Contains(out, "ok") {
		t.Errorf("table: code = %d, out = %q", code, out)
	}
	if code, out, _ := e.run("list", "-o", "csv"); code != ExitOK || !strings.HasPrefix(out, "KEY,DATABASE,") {
		t.Errorf("csv: code = %d, out = %q", code, out)
	}
	for name, args := range map[string][]string{
		"bad sort":  {"list", "--sort", "name"},
		"bad limit": {"list", "--limit", "-1"},
		"bad db":    {"list", "--db", "nope"},
		"bad store": {"list", "--storage", "nope"},
	} {
		if code, out, _ := e.run(args...); code != ExitUsage || out != "" {
			t.Errorf("%s: code = %d, out = %q", name, code, out)
		}
	}
}

func TestListYAMLAndWide(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "")
	r := e.backup(t, "--db", "orders")

	code, out, errOut := e.run("list", "-o", "yaml")
	if code != ExitOK {
		t.Fatalf("code = %d, stderr = %s", code, errOut)
	}
	var rows []map[string]any
	if err := yaml.Unmarshal([]byte(out), &rows); err != nil || len(rows) != 1 {
		t.Fatalf("not YAML: %v\n%s", err, out)
	}
	if rows[0]["key"] != r.Key || rows[0]["sha256"] != r.SHA256 || rows[0]["created_at"] != "2026-12-06T20:30:00Z" || rows[0]["status"] != "ok" {
		t.Errorf("row = %v", rows[0])
	}
	if _, ok := rows[0]["size_bytes"].(int); !ok {
		t.Errorf("size_bytes must be a raw number: %#v", rows[0]["size_bytes"])
	}

	code, out, _ = e.run("list", "-o", "wide")
	if code != ExitOK || !strings.Contains(out, "SHA256") || !strings.Contains(out, r.SHA256) || !strings.Contains(out, "2026-12-06T20:30:00Z") {
		t.Errorf("wide: code = %d\n%s", code, out)
	}
	code, out, _ = e.run("list", "-o", "table")
	if code != ExitOK || strings.Contains(out, "SHA256") {
		t.Errorf("table must stay narrow:\n%s", out)
	}
	code, out, _ = e.run("backup", "--db", "users", "-o", "wide")
	if code != ExitOK || !strings.Contains(out, "MANIFEST") || !strings.Contains(out, ".manifest.json") {
		t.Errorf("backup wide: code = %d\n%s", code, out)
	}
	// A command with no table still rejects csv with a hint, and accepts yaml.
	if code, _, errOut := e.run("config", "show", "-o", "csv"); code == ExitOK || !strings.Contains(errOut, "-o json or -o yaml") {
		t.Errorf("config show csv: code = %d, stderr = %q", code, errOut)
	}
	if code, out, _ := e.run("config", "show", "-o", "yaml"); code != ExitOK || !strings.Contains(out, "databases:") {
		t.Errorf("config show yaml: code = %d\n%s", code, out)
	}
	if code, out, _ := e.run("config", "show", "-o", "wide"); code != ExitOK || !strings.Contains(out, `"databases"`) {
		t.Errorf("config show wide falls back to json: code = %d\n%s", code, out)
	}
}

func TestVerifyCommand(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "")
	a := e.backup(t, "--db", "orders", "--compress", "gzip")
	e.now = e.now.Add(time.Hour)
	b := e.backup(t, "--db", "users", "--compress", "zstd")

	runVerify := func(args ...string) (int, []verifyResultJSON, string) {
		t.Helper()
		code, out, errOut := e.run(append([]string{"verify", "-o", "json"}, args...)...)
		var rs []verifyResultJSON
		if out != "" {
			if err := json.Unmarshal([]byte(out), &rs); err != nil {
				t.Fatalf("stdout is not a JSON array: %v\n%s", err, out)
			}
		}
		return code, rs, errOut
	}

	code, rs, errOut := runVerify()
	if code != ExitOK || len(rs) != 2 {
		t.Fatalf("code = %d, results = %v, stderr = %s", code, rs, errOut)
	}
	if len(rs[0].Checks) < 7 || rs[0].Database == "" {
		t.Errorf("a result carries every check: %+v", rs[0])
	}
	if code, rs, _ := runVerify("--db", "users"); code != ExitOK || len(rs) != 1 || rs[0].Key != b.Key {
		t.Errorf("--db users: code = %d, results = %v", code, rs)
	}
	if code, rs, _ := runVerify("--key", a.Key); code != ExitOK || len(rs) != 1 {
		t.Errorf("--key: code = %d, results = %v", code, rs)
	}

	// Tamper with one: exit 3, but the report still lists both, on stdout.
	obj := filepath.Join(e.root, filepath.FromSlash(a.Key))
	data, _ := os.ReadFile(obj)
	data[len(data)/2] ^= 0xff
	_ = os.WriteFile(obj, data, 0o600)
	code, rs, errOut = runVerify()
	if code != ExitVerificationError || len(rs) != 2 || !strings.Contains(errOut, "1 of 2 backups failed") || !strings.Contains(errOut, a.Key) {
		t.Fatalf("code = %d, results = %d, stderr = %q", code, len(rs), errOut)
	}
	for _, r := range rs {
		if (r.Key == a.Key) == r.OKFlag() {
			t.Errorf("result for %s: %+v", r.Key, r)
		}
	}
	// A good one stays good when verified alone.
	if code, _, _ := runVerify("--key", b.Key); code != ExitOK {
		t.Errorf("good backup: code = %d", code)
	}

	code, out, _ := e.run("verify", "-o", "table")
	if code != ExitVerificationError || !strings.Contains(out, "FAILED") || !strings.Contains(out, "checksum") {
		t.Errorf("table: code = %d\n%s", code, out)
	}
	code, out, _ = e.run("verify", "-o", "wide")
	if code != ExitVerificationError || !strings.Contains(out, "decompress") || !strings.Contains(out, "signature") {
		t.Errorf("wide: code = %d\n%s", code, out)
	}
}

type verifyResultJSON struct {
	Key      string `json:"key"`
	Database string `json:"database"`
	Checks   []struct {
		Name   string `json:"check"`
		Status string `json:"status"`
		Detail string `json:"detail"`
	} `json:"checks"`
}

func (r verifyResultJSON) OKFlag() bool {
	for _, c := range r.Checks {
		if c.Status == "fail" {
			return false
		}
	}
	return true
}

func TestVerifyUsageAndMissing(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "")
	for name, args := range map[string][]string{
		"key and db":  {"verify", "--key", "orders/x.dump", "--db", "orders"},
		"bad key":     {"verify", "--key", "../x"},
		"unknown db":  {"verify", "--db", "nope"},
		"unknown sto": {"verify", "--storage", "nope"},
	} {
		if code, out, _ := e.run(args...); code != ExitUsage || out != "" {
			t.Errorf("%s: code = %d, stdout = %q", name, code, out)
		}
	}
	if code, _, errOut := e.run("verify", "--key", "orders/nothing.dump"); code != ExitError || !strings.Contains(errOut, "bunker list") {
		t.Errorf("missing backup: code = %d, stderr = %q", code, errOut)
	}
	code, out, errOut := e.run("verify", "-o", "json")
	if code != ExitOK || strings.TrimSpace(out) != "[]" || !strings.Contains(errOut, "no backups found") {
		t.Errorf("empty storage: code = %d, stdout = %q, stderr = %q", code, out, errOut)
	}
}

func TestVerifyReportsReadErrorsAsErrors(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "")
	r := e.backup(t, "--db", "orders")
	real := e.deps.NewStorage
	e.deps.NewStorage = func(n string, c config.Storage) (storage.Storage, error) {
		s, err := real(n, c)
		return flakyObjectGets{Storage: s, key: r.Key}, err
	}
	code, out, errOut := e.run("verify", "-o", "json")
	if code != ExitError || !strings.Contains(errOut, "connection reset") || !strings.Contains(out, `"errored": true`) {
		t.Errorf("code = %d, stdout = %q, stderr = %q: a storage error is exit 1 (not 3), with the partial report on stdout", code, out, errOut)
	}
}

type flakyObjectGets struct {
	storage.Storage
	key string
}

func (s flakyObjectGets) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	if key == s.key {
		return nil, errors.New("connection reset")
	}
	return s.Storage.Get(ctx, key)
}

func TestVerifyStrictAndPartial(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "")
	e.backup(t, "--db", "orders")
	code, out, errOut := e.run("verify", "-o", "table")
	if code != ExitOK || !strings.Contains(out, "ok (partial)") || !strings.Contains(errOut, "--strict") {
		t.Errorf("default: code = %d\n%s\nstderr: %s", code, out, errOut)
	}
	code, _, errOut = e.run("verify", "--strict", "-o", "json")
	if code != ExitVerificationError || !strings.Contains(errOut, "failed verification") {
		t.Errorf("--strict: code = %d, stderr = %q", code, errOut)
	}
}

func TestVerifyShowsPartialResultsOnStorageError(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "")
	a := e.backup(t, "--db", "orders")
	e.now = e.now.Add(time.Hour)
	b := e.backup(t, "--db", "users")
	real := e.deps.NewStorage
	e.deps.NewStorage = func(n string, c config.Storage) (storage.Storage, error) {
		s, err := real(n, c)
		return flakyObjectGets{Storage: s, key: b.Key}, err
	}
	code, out, errOut := e.run("verify", "-o", "json")
	var rs []verifyResultJSON
	if code != ExitError || json.Unmarshal([]byte(out), &rs) != nil || len(rs) != 2 || !strings.Contains(errOut, "stopped early") {
		t.Fatalf("code = %d, stdout = %q, stderr = %q: want the partial report on stdout and exit 1", code, out, errOut)
	}
	if rs[0].Key != a.Key || !rs[0].OKFlag() || rs[1].OKFlag() {
		t.Errorf("results = %+v", rs)
	}
}

func TestExitCodeForVerification(t *testing.T) {
	t.Parallel()

	if got := exitCodeFor(fmt.Errorf("restoring: %w", errVerification())); got != ExitVerificationError {
		t.Errorf("exit code = %d, want %d", got, ExitVerificationError)
	}
}

func errVerification() error { return pipeline.ErrVerification }

func TestRestoreSha256Rules(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "")
	r := e.backup(t, "--db", "orders")
	file := filepath.Join(e.root, filepath.FromSlash(r.Key))
	e.db.restored = false

	// A hash the user supplies must never be discarded.
	if code, _, errOut := e.run("restore", "--db", "orders", "--file", file, "--sha256", r.SHA256, "--insecure-skip-verify"); code != ExitUsage || !strings.Contains(errOut, "contradict") || e.db.restored {
		t.Errorf("--sha256 with --insecure-skip-verify: code = %d, stderr = %q", code, errOut)
	}
	if code, _, errOut := e.run("restore", "--db", "orders", "--key", r.Key, "--sha256", r.SHA256); code != ExitUsage || !strings.Contains(errOut, "applies to --file") {
		t.Errorf("--sha256 with --key: code = %d, stderr = %q", code, errOut)
	}
	// An attacker-controlled sibling manifest loses against the user's own hash.
	hostile := bytes.Clone(e.db.dump)
	copyPath := filepath.Join(t.TempDir(), "evil.bin")
	_ = os.WriteFile(copyPath, hostile, 0o600)
	if code, _, _ := e.run("restore", "--db", "orders", "--file", copyPath, "--sha256", r.SHA256); code != ExitVerificationError || e.db.restored {
		t.Errorf("a file that does not match the user's --sha256 was restored (code %d)", code)
	}
}

func newSigningKey(t *testing.T) *crypto.Generated {
	t.Helper()
	g, err := crypto.GenerateSigningKey(filepath.Join(t.TempDir(), "sign.key"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// host returns another machine's view of the same storage and database: same
// files, its own config (for example a restore host that has only a public key).
func (e *env) host(t *testing.T, extra string) *env {
	t.Helper()
	h := *e
	h.cfgPath = writeConfig(t, fmt.Sprintf(`
databases:
  orders: {type: postgres, database: orders, executor: {type: local}}
  users: {type: postgres, database: users, executor: {type: local}}
storages:
  disk: {type: local, path: %s}
defaults: {storage: disk, compress: gzip}
lock_dir: %s
%s
`, e.root, t.TempDir(), extra))
	h.lockDir = ""
	return &h
}

func signingConfig(key *crypto.Generated, public bool) string {
	if public {
		return fmt.Sprintf("signing: {enabled: true, private_key_file: %s, public_key: %s}", key.Path, key.PublicKey)
	}
	return fmt.Sprintf("signing: {enabled: true, private_key_file: %s}", key.Path)
}

func TestSignedBackupRoundTrip(t *testing.T) {
	t.Parallel()

	k := newSigningKey(t)
	e := newEnv(t, signingConfig(k, true))
	r := e.backup(t, "--db", "orders")
	if !r.Signed {
		t.Fatalf("result = %+v", r)
	}
	mb, _ := os.ReadFile(filepath.Join(e.root, filepath.FromSlash(r.ManifestKey)))
	if !strings.Contains(string(mb), `"signature": "`) || strings.Contains(string(mb), "BUNKER-SIGNING-KEY") {
		t.Errorf("manifest = %s", mb)
	}
	if code, _, errOut := e.run("restore", "--db", "orders", "--key", r.Key); code != ExitOK || !bytes.Equal(e.db.gotData, e.db.dump) {
		t.Fatalf("restore on the signing host: code = %d, stderr = %q", code, errOut)
	}
	// A restore host needs only the public key.
	restoreHost := e.host(t, fmt.Sprintf("signing: {enabled: true, public_key: %s}", k.PublicKey))
	e.db.restored = false
	if code, _, errOut := restoreHost.run("restore", "--db", "orders", "--key", r.Key); code != ExitOK || !e.db.restored {
		t.Fatalf("restore with the public key only: code = %d, stderr = %q", code, errOut)
	}
	// And so does a restore from a local file with its sibling manifest.
	e.db.restored = false
	file := filepath.Join(e.root, filepath.FromSlash(r.Key))
	if code, _, errOut := restoreHost.run("restore", "--db", "orders", "--file", file); code != ExitOK || !e.db.restored {
		t.Fatalf("restore --file: code = %d, stderr = %q", code, errOut)
	}
	// verify says ok for the signature.
	code, out, _ := e.run("verify", "-o", "json")
	var rs []verifyResultJSON
	if code != ExitOK || json.Unmarshal([]byte(out), &rs) != nil || len(rs) != 1 {
		t.Fatalf("verify: code = %d\n%s", code, out)
	}
	var sig string
	for _, c := range rs[0].Checks {
		if c.Name == "signature" {
			sig = c.Status + ": " + c.Detail
		}
	}
	if !strings.HasPrefix(sig, "ok:") {
		t.Errorf("signature check = %q", sig)
	}
}

// Every way to alter or replace a signed manifest, or to restore without a good
// signature, is exit 3 and the database is never touched.
func TestSignedRestoreRefusesTamperedOrUnsignedManifests(t *testing.T) {
	t.Parallel()

	k := newSigningKey(t)
	attackerKey := newSigningKey(t)
	rewrite := func(t *testing.T, e *env, r backupResult, f func(*manifest.Manifest)) {
		t.Helper()
		path := filepath.Join(e.root, filepath.FromSlash(r.ManifestKey))
		b, _ := os.ReadFile(path)
		m, err := manifest.Parse(bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		f(m)
		out, err := m.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, out, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tests := []struct {
		name   string
		change func(t *testing.T, e *env, r backupResult)
	}{
		{"database name", func(t *testing.T, e *env, r backupResult) {
			rewrite(t, e, r, func(m *manifest.Manifest) { m.Database.Name = "users" })
		}},
		{"tool", func(t *testing.T, e *env, r backupResult) {
			rewrite(t, e, r, func(m *manifest.Manifest) { m.Tool = "other" })
		}},
		{"created_at", func(t *testing.T, e *env, r backupResult) {
			rewrite(t, e, r, func(m *manifest.Manifest) { m.CreatedAt = m.CreatedAt.Add(time.Second) })
		}},
		{"format", func(t *testing.T, e *env, r backupResult) {
			rewrite(t, e, r, func(m *manifest.Manifest) { m.Format = "plain" })
		}},
		{"raw size", func(t *testing.T, e *env, r backupResult) {
			rewrite(t, e, r, func(m *manifest.Manifest) { m.RawSizeBytes++ })
		}},
		{"compression", func(t *testing.T, e *env, r backupResult) {
			rewrite(t, e, r, func(m *manifest.Manifest) { m.Compression = "none" })
		}},
		{"replaced object and matching checksum", func(t *testing.T, e *env, r backupResult) {
			obj := filepath.Join(e.root, filepath.FromSlash(r.Key))
			evil := []byte("evil data")
			_ = os.WriteFile(obj, evil, 0o600)
			sum := sha256.Sum256(evil)
			rewrite(t, e, r, func(m *manifest.Manifest) { m.SHA256 = hex.EncodeToString(sum[:]); m.SizeBytes = int64(len(evil)) })
		}},
		{"replaced object of the same size, only the checksum updated", func(t *testing.T, e *env, r backupResult) {
			obj := filepath.Join(e.root, filepath.FromSlash(r.Key))
			orig, _ := os.ReadFile(obj)
			evil := bytes.Repeat([]byte("x"), len(orig))
			_ = os.WriteFile(obj, evil, 0o600)
			sum := sha256.Sum256(evil)
			rewrite(t, e, r, func(m *manifest.Manifest) { m.SHA256 = hex.EncodeToString(sum[:]) })
		}},
		{"signature removed", func(t *testing.T, e *env, r backupResult) {
			rewrite(t, e, r, func(m *manifest.Manifest) { m.Signature = "" })
		}},
		{"re-signed by another key", func(t *testing.T, e *env, r backupResult) {
			s, err := crypto.LoadSigner(attackerKey.Path)
			if err != nil {
				t.Fatal(err)
			}
			rewrite(t, e, r, func(m *manifest.Manifest) {
				m.Database.Name = "orders"
				msg, _ := m.SigningBytes()
				m.Signature = s.Sign(msg)
			})
		}},
		{"signature of another backup", func(t *testing.T, e *env, r backupResult) {
			e.now = e.now.Add(time.Hour)
			other := e.backup(t, "--db", "orders")
			ob, _ := os.ReadFile(filepath.Join(e.root, filepath.FromSlash(other.ManifestKey)))
			om, _ := manifest.Parse(bytes.NewReader(ob))
			rewrite(t, e, r, func(m *manifest.Manifest) { m.Signature = om.Signature })
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, signingConfig(k, true))
			r := e.backup(t, "--db", "orders")
			tt.change(t, e, r)
			e.db.restored = false
			code, _, errOut := e.run("restore", "--db", "orders", "--key", r.Key, "--allow-database-mismatch")
			if code != ExitVerificationError || e.db.restored {
				t.Fatalf("restore: code = %d (want %d), database touched = %v, stderr = %q", code, ExitVerificationError, e.db.restored, errOut)
			}
			// From a file with its sibling manifest it is the same.
			file := filepath.Join(e.root, filepath.FromSlash(r.Key))
			if code, _, _ := e.run("restore", "--db", "orders", "--file", file, "--allow-database-mismatch"); code != ExitVerificationError || e.db.restored {
				t.Errorf("--file: code = %d, database touched = %v", code, e.db.restored)
			}
			// verify reports it too, and fails the run.
			if code, out, _ := e.run("verify", "--key", r.Key, "-o", "json"); code != ExitVerificationError || !strings.Contains(out, `"signature"`) {
				t.Errorf("verify: code = %d\n%s", code, out)
			}
			// The escape hatch still works, loudly.
			if code, _, errOut := e.run("restore", "--db", "orders", "--key", r.Key, "--insecure-skip-verify", "--allow-database-mismatch"); code != ExitOK || !strings.Contains(errOut, "skips the signature check") {
				t.Errorf("--insecure-skip-verify: code = %d, stderr = %q", code, errOut)
			}
		})
	}
}

func TestSignedRestoreWithTheWrongPublicKeyIsRefused(t *testing.T) {
	t.Parallel()

	k, other := newSigningKey(t), newSigningKey(t)
	e := newEnv(t, signingConfig(k, true))
	r := e.backup(t, "--db", "orders")
	h := e.host(t, fmt.Sprintf("signing: {enabled: true, public_key: %s}", other.PublicKey))
	if code, _, errOut := h.run("restore", "--db", "orders", "--key", r.Key); code != ExitVerificationError || e.db.restored || !strings.Contains(errOut, "does not match") {
		t.Errorf("code = %d, restored = %v, stderr = %q", code, e.db.restored, errOut)
	}
}

func TestSigningEnabledRefusesUnsignedAndShaOnlyRestores(t *testing.T) {
	t.Parallel()

	k := newSigningKey(t)
	plain := newEnv(t, "")
	r := plain.backup(t, "--db", "orders") // written before signing was turned on
	h := plain.host(t, signingConfig(k, true))
	if code, _, errOut := h.run("restore", "--db", "orders", "--key", r.Key); code != ExitVerificationError || plain.db.restored || !strings.Contains(errOut, "not signed") {
		t.Errorf("unsigned backup: code = %d, restored = %v, stderr = %q", code, plain.db.restored, errOut)
	}
	file := filepath.Join(plain.root, filepath.FromSlash(r.Key))
	if code, _, errOut := h.run("restore", "--db", "orders", "--file", file, "--sha256", r.SHA256); code != ExitUsage || plain.db.restored || !strings.Contains(errOut, "--sha256 alone is refused") {
		t.Errorf("--sha256: code = %d, restored = %v, stderr = %q", code, plain.db.restored, errOut)
	}
	// Verify of the whole storage flags the unsigned backup as a failure.
	if code, out, _ := h.run("verify", "-o", "json"); code != ExitVerificationError || !strings.Contains(out, "not signed") {
		t.Errorf("verify: code = %d\n%s", code, out)
	}
	// With signing off, a signed manifest restores but says it was not checked.
	signed := newEnv(t, signingConfig(k, true))
	sr := signed.backup(t, "--db", "orders")
	off := signed.host(t, "")
	if code, _, errOut := off.run("restore", "--db", "orders", "--key", sr.Key); code != ExitOK || !strings.Contains(errOut, "signature was not checked") {
		t.Errorf("signing off: code = %d, stderr = %q", code, errOut)
	}
}

func TestBackupRefusesAMismatchedSigningKeyPair(t *testing.T) {
	t.Parallel()

	k, other := newSigningKey(t), newSigningKey(t)
	e := newEnv(t, fmt.Sprintf("signing: {enabled: true, private_key_file: %s, public_key: %s}", k.Path, other.PublicKey))
	code, _, errOut := e.run("backup", "--db", "orders")
	if code == ExitOK || !strings.Contains(errOut, "does not belong") {
		t.Errorf("code = %d, stderr = %q", code, errOut)
	}
	if entries, _ := os.ReadDir(e.root); len(entries) != 0 {
		t.Errorf("objects were written: %v", entries)
	}
}

func TestSigningKeyFileWithWidePermissionsIsRefused(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("no unix permissions")
	}
	k := newSigningKey(t)
	_ = os.Chmod(k.Path, 0o644)
	e := newEnv(t, signingConfig(k, false))
	if code, _, errOut := e.run("backup", "--db", "orders"); code == ExitOK || !strings.Contains(errOut, "chmod 600") {
		t.Errorf("code = %d, stderr = %q", code, errOut)
	}
}

func TestConfigRejectsABadSigningPublicKey(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "signing: {enabled: true, public_key: notakey}")
	if code, _, errOut := e.run("config", "validate"); code == ExitOK || !strings.Contains(errOut, "signing.public_key") {
		t.Errorf("code = %d, stderr = %q", code, errOut)
	}
}

func TestKeygenSigning(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "")
	p := filepath.Join(t.TempDir(), "sign.key")
	code, out, errOut := e.run("keygen", "--type", "signing", "--out", p, "-o", "json")
	var r keygenResult
	if code != ExitOK || json.Unmarshal([]byte(out), &r) != nil {
		t.Fatalf("code = %d, stdout = %q, stderr = %q", code, out, errOut)
	}
	sg, err := crypto.LoadSigner(p)
	if err != nil || sg.PublicKey() != r.PublicKey {
		t.Fatalf("the printed key does not match the file: %v", err)
	}
	if body, _ := os.ReadFile(p); strings.Contains(out+errOut, strings.TrimSpace(string(body[strings.Index(string(body), "BUNKER-SIGNING-KEY-1:"):]))) {
		t.Error("the private key was printed")
	}
	if code, _, errOut := e.run("keygen", "--type", "rsa", "--out", filepath.Join(t.TempDir(), "x")); code != ExitUsage || !strings.Contains(errOut, "--type") {
		t.Errorf("bad type: code = %d, stderr = %q", code, errOut)
	}
}

func TestRestoreRefusesAnotherDatabasesBackup(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "")
	users := e.backup(t, "--db", "users")
	e.db.restored = false
	code, _, errOut := e.run("restore", "--db", "orders", "--key", users.Key, "--clean")
	if code == ExitOK || e.db.restored || !strings.Contains(errOut, `"users"`) || !strings.Contains(errOut, "--allow-database-mismatch") {
		t.Errorf("code = %d, restored = %v, stderr = %q", code, e.db.restored, errOut)
	}
	if code, _, errOut := e.run("restore", "--db", "orders", "--key", users.Key, "--allow-database-mismatch"); code != ExitOK || !e.db.restored {
		t.Errorf("with the override: code = %d, stderr = %q", code, errOut)
	}
}

// A failure found after the restore ran must not exit 3 ("refused, nothing touched").
func TestRestoreFailureAfterTheDatabaseChangedIsNotExit3(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "")
	r := e.backup(t, "--db", "orders")
	e.db.restored = false
	e.db.stopAfter = 5 // the database stops reading early, as a driver may
	obj := filepath.Join(e.root, filepath.FromSlash(r.Key))
	b, _ := os.ReadFile(obj)
	// Append bytes after the compressed stream; keep the manifest's size and hash so only the
	// restore pass can notice (the object changes between the two passes).
	calls := 0
	real := e.deps.NewStorage
	e.deps.NewStorage = func(n string, c config.Storage) (storage.Storage, error) {
		s, err := real(n, c)
		return swapSecondRead{Storage: s, key: r.Key, other: append(bytes.Clone(b[:len(b)-1]), b[len(b)-1]^0xff), calls: &calls}, err
	}
	code, _, errOut := e.run("restore", "--db", "orders", "--key", r.Key)
	if !e.db.restored {
		t.Fatalf("expected the restore to have run (code %d, stderr %q)", code, errOut)
	}
	if code == ExitOK || code == ExitVerificationError || !strings.Contains(errOut, "database WAS modified") {
		t.Errorf("code = %d, stderr = %q", code, errOut)
	}
}

// swapSecondRead serves different bytes on the second Get of key.
type swapSecondRead struct {
	storage.Storage
	key   string
	other []byte
	calls *int
}

func (s swapSecondRead) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	if key == s.key {
		*s.calls++
		if *s.calls == 2 {
			return io.NopCloser(bytes.NewReader(s.other)), nil
		}
	}
	return s.Storage.Get(ctx, key)
}

// Ctrl-C after the dump is complete must not discard the finished backup.
func TestBackupKeepsACompleteDumpWhenCancelledBeforeTheManifest(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "")
	ctx, cancel := context.WithCancel(context.Background())
	real := e.deps.NewStorage
	e.deps.NewStorage = func(n string, c config.Storage) (storage.Storage, error) {
		s, err := real(n, c)
		return cancelBeforeManifest{Storage: s, cancel: cancel}, err
	}
	var so, se bytes.Buffer
	code := executeWith(ctx, []string{"--config", e.cfgPath, "backup", "--db", "orders", "-o", "json"}, &so, &se, e.deps)
	if code != ExitOK {
		t.Fatalf("code = %d, stderr = %s", code, se.String())
	}
	s, _ := storagelocal.New(e.root)
	if objs, _ := s.List(context.Background(), ""); len(objs) != 2 {
		t.Errorf("objects = %v, want the data object and its manifest", objs)
	}
}

type cancelBeforeManifest struct {
	storage.Storage
	cancel func()
}

func (s cancelBeforeManifest) Put(ctx context.Context, key string, r io.Reader) error {
	if manifest.IsKey(key) {
		s.cancel() // the signal arrives between the two writes
	}
	return s.Storage.Put(ctx, key, r)
}

func TestBackupCancelledMidDumpLeavesNothing(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "")
	ctx, cancel := context.WithCancel(context.Background())
	e.db.dumpErr = context.Canceled
	cancel()
	var so, se bytes.Buffer
	code := executeWith(ctx, []string{"--config", e.cfgPath, "backup", "--db", "orders"}, &so, &se, e.deps)
	if code == ExitOK || so.Len() != 0 {
		t.Errorf("code = %d, stdout = %q", code, so.String())
	}
	s, _ := storagelocal.New(e.root)
	if objs, _ := s.List(context.Background(), ""); len(objs) != 0 {
		t.Errorf("left %v", objs)
	}
}

// A manifest read failure is an error, not a "manifest invalid" row.
type flakyManifestGets struct{ storage.Storage }

func (s flakyManifestGets) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	if manifest.IsKey(key) {
		return nil, errors.New("connection reset")
	}
	return s.Storage.Get(ctx, key)
}

func TestListDistinguishesReadErrorsFromBadManifests(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "")
	e.backup(t, "--db", "orders")
	real := e.deps.NewStorage
	e.deps.NewStorage = func(n string, c config.Storage) (storage.Storage, error) {
		s, err := real(n, c)
		return flakyManifestGets{s}, err
	}
	code, out, errOut := e.run("list", "-o", "json")
	if code != ExitError || out != "" || !strings.Contains(errOut, "connection reset") {
		t.Errorf("code = %d, stdout = %q, stderr = %q", code, out, errOut)
	}
}

func TestSignedFileRestoreChecksTheDatabaseName(t *testing.T) {
	t.Parallel()

	k := newSigningKey(t)
	e := newEnv(t, signingConfig(k, true))
	r := e.backup(t, "--db", "users") // a validly signed backup of another database
	file := filepath.Join(e.root, filepath.FromSlash(r.Key))
	e.db.restored = false
	if code, _, errOut := e.run("restore", "--db", "orders", "--file", file); code == ExitOK || e.db.restored || !strings.Contains(errOut, "--allow-database-mismatch") {
		t.Fatalf("code = %d, restored = %v, stderr = %q", code, e.db.restored, errOut)
	}
	if code, _, _ := e.run("restore", "--db", "orders", "--file", file, "--allow-database-mismatch"); code != ExitOK {
		t.Errorf("with the flag: code = %d", code)
	}
}

func TestBackupAcceptsAPublicKeyWithWhitespace(t *testing.T) {
	t.Parallel()

	k := newSigningKey(t)
	e := newEnv(t, fmt.Sprintf("signing: {enabled: true, private_key_file: %s, public_key: \"%s \\n\"}", k.Path, k.PublicKey))
	if code, _, errOut := e.run("backup", "--db", "orders"); code != ExitOK {
		t.Errorf("code = %d, stderr = %q", code, errOut)
	}
}

// ---- prune -----------------------------------------------------------------------------

// daily makes n backups of a database, one per day ending at e.now, newest last.
func (e *env) daily(t *testing.T, db string, n int) []backupResult {
	t.Helper()
	start := e.now
	var out []backupResult
	for i := n - 1; i >= 0; i-- {
		e.now = start.Add(-time.Duration(i) * 24 * time.Hour)
		out = append(out, e.backup(t, "--db", db))
	}
	e.now = start
	return out
}

type pruneRowJSON struct {
	Key    string `json:"key"`
	Action string `json:"action"`
	Reason string `json:"reason"`
}

func (e *env) prune(t *testing.T, args ...string) (int, []pruneRowJSON, string) {
	t.Helper()
	code, out, errOut := e.run(append([]string{"prune", "-o", "json"}, args...)...)
	var rows []pruneRowJSON
	if out != "" {
		if err := json.Unmarshal([]byte(out), &rows); err != nil {
			t.Fatalf("stdout is not a JSON array: %v\n%s", err, out)
		}
	}
	return code, rows, errOut
}

func exists(e *env, key string) bool {
	_, err := os.Stat(filepath.Join(e.root, filepath.FromSlash(key)))
	return err == nil
}

func TestPruneDryRunThenDelete(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "retention: {keep_last: 3}")
	bs := e.daily(t, "orders", 6) // bs[5] newest
	other := e.daily(t, "users", 6)

	code, rows, errOut := e.prune(t, "--dry-run")
	if code != ExitOK || len(rows) != 12 {
		t.Fatalf("dry run: code = %d, rows = %d, stderr = %q", code, len(rows), errOut)
	}
	would := 0
	for _, r := range rows {
		if r.Action == actionWouldDelete {
			would++
		}
	}
	if would != 6 { // 3 old ones per database
		t.Errorf("would delete %d, want 6", would)
	}
	for _, b := range append(bs, other...) {
		if !exists(e, b.Key) || !exists(e, b.ManifestKey) {
			t.Fatalf("the dry run deleted %s", b.Key)
		}
	}

	// A real run deletes object and manifest of the three oldest of each database.
	code, rows, errOut = e.prune(t, "--db", "orders")
	if code != ExitOK {
		t.Fatalf("prune: code = %d, stderr = %q", code, errOut)
	}
	for i, b := range bs {
		gone := i < 3
		if exists(e, b.Key) == gone || exists(e, b.ManifestKey) == gone {
			t.Errorf("backup %d (%s): object exists = %v, manifest exists = %v, want gone = %v", i, b.Key, exists(e, b.Key), exists(e, b.ManifestKey), gone)
		}
	}
	for _, b := range other {
		if !exists(e, b.Key) {
			t.Errorf("--db orders deleted %s", b.Key)
		}
	}
	deleted := 0
	for _, r := range rows {
		if r.Action == actionDeleted {
			deleted++
		}
	}
	if deleted != 3 {
		t.Errorf("report says %d deleted: %+v", deleted, rows)
	}
	// Nothing left to do: a second run deletes nothing and exits 0.
	if code, rows, _ := e.prune(t, "--db", "orders"); code != ExitOK {
		t.Errorf("second run: code = %d", code)
	} else {
		for _, r := range rows {
			if r.Action != actionKeep {
				t.Errorf("second run: %+v", r)
			}
		}
	}
}

func TestPrunePolicySources(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "")
	e.daily(t, "orders", 4)
	for name, args := range map[string][]string{
		"no policy anywhere": {"prune"},
		"negative":           {"prune", "--keep-last", "-1"},
		"bad duration":       {"prune", "--keep-within", "soon"},
		"unknown db":         {"prune", "--db", "nope", "--keep-last", "1"},
	} {
		if code, out, _ := e.run(args...); code != ExitUsage || out != "" {
			t.Errorf("%s: code = %d, stdout = %q", name, code, out)
		}
	}
	if n := len(storageKeys(t, e)); n != 8 {
		t.Fatalf("a refused prune changed the storage: %d files", n)
	}
	// Flags work without any config, and keep_within counts from the (fake) clock.
	code, rows, errOut := e.prune(t, "--keep-within", "36h", "--dry-run")
	if code != ExitOK {
		t.Fatalf("code = %d, stderr = %q", code, errOut)
	}
	keep := 0
	for _, r := range rows {
		if r.Action == actionKeep {
			keep++
		}
	}
	if keep != 2 { // the newest, and the one 24h old
		t.Errorf("kept %d, want 2: %+v", keep, rows)
	}
	// The flag overrides the config.
	e2 := newEnv(t, "retention: {keep_last: 100}")
	e2.daily(t, "orders", 4)
	if _, rows, _ := e2.prune(t, "--keep-last", "1", "--dry-run"); countAction(rows, actionWouldDelete) != 3 {
		t.Errorf("the flag did not override the config: %+v", rows)
	}
}

func countAction(rows []pruneRowJSON, a string) int {
	n := 0
	for _, r := range rows {
		if r.Action == a {
			n++
		}
	}
	return n
}

func storageKeys(t *testing.T, e *env) []string {
	t.Helper()
	var keys []string
	_ = filepath.WalkDir(e.root, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			keys = append(keys, p)
		}
		return nil
	})
	return keys
}

// Backups that cannot be trusted are kept, and do not count as the "newest N".
func TestPruneNeverDeletesOrCountsBrokenBackups(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "retention: {keep_last: 2}")
	bs := e.daily(t, "orders", 7) // bs[6] newest
	// Break the three newest in different ways; bs[3..0] stay good.
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.Remove(filepath.Join(e.root, filepath.FromSlash(bs[6].ManifestKey)))) // no manifest
	must(os.WriteFile(filepath.Join(e.root, filepath.FromSlash(bs[5].ManifestKey)), []byte("{broken"), 0o600))
	obj := filepath.Join(e.root, filepath.FromSlash(bs[4].Key))
	data, err := os.ReadFile(obj)
	must(err)
	must(os.WriteFile(obj, data[:len(data)-5], 0o600)) // size mismatch
	must(os.WriteFile(filepath.Join(e.root, "orders", "stray.txt"), []byte("x"), 0o600))

	code, rows, errOut := e.prune(t)
	if code != ExitOK {
		t.Fatalf("code = %d, stderr = %q", code, errOut)
	}
	for _, i := range []int{6, 5, 4} {
		if !exists(e, bs[i].Key) {
			t.Errorf("broken backup %d was deleted", i)
		}
	}
	// keep_last 2 over the four good ones (3,2,1,0): 3 and 2 stay, 1 and 0 go. If broken
	// backups were counted, 3 and 2 would be deleted as well.
	for i, wantGone := range map[int]bool{3: false, 2: false, 1: true, 0: true} {
		if exists(e, bs[i].Key) == wantGone {
			t.Errorf("good backup %d: exists = %v, want gone = %v", i, exists(e, bs[i].Key), wantGone)
		}
	}
	if countAction(rows, actionDeleted) != 2 {
		t.Errorf("rows = %+v", rows)
	}
	if !exists(e, "orders/stray.txt") {
		t.Error("a file that is not a backup was touched")
	}
}

func TestPruneLeavesFoldersThatAreNotConfiguredDatabases(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "retention: {keep_last: 1}")
	e.daily(t, "orders", 3)
	e.daily(t, "users", 3)
	// Rename users/ to a folder that is no configured database.
	if err := os.Rename(filepath.Join(e.root, "users"), filepath.Join(e.root, "archive")); err != nil {
		t.Fatal(err)
	}
	code, rows, errOut := e.prune(t)
	if code != ExitOK || !strings.Contains(errOut, "not a configured database") {
		t.Fatalf("code = %d, stderr = %q", code, errOut)
	}
	if countAction(rows, actionDeleted) != 2 {
		t.Errorf("rows = %+v", rows)
	}
	if n, _ := filepath.Glob(filepath.Join(e.root, "archive", "*")); len(n) != 6 {
		t.Errorf("archive/ lost files: %d left", len(n))
	}
}

// failingDeletes makes Delete fail for one key and records the order of the others.
type failingDeletes struct {
	storage.Storage
	failKey string
	mu      *sync.Mutex
	order   *[]string
}

func (f failingDeletes) Delete(ctx context.Context, key string) error {
	if key == f.failKey {
		return errors.New("permission denied")
	}
	f.mu.Lock()
	*f.order = append(*f.order, key)
	f.mu.Unlock()
	return f.Storage.Delete(ctx, key)
}

func TestPruneKeepsGoingAfterAFailedDeleteAndExitsNonZero(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "retention: {keep_last: 1}")
	bs := e.daily(t, "orders", 4)
	var (
		mu    sync.Mutex
		order []string
	)
	real := e.deps.NewStorage
	e.deps.NewStorage = func(n string, c config.Storage) (storage.Storage, error) {
		s, err := real(n, c)
		return failingDeletes{Storage: s, failKey: bs[1].Key, mu: &mu, order: &order}, err
	}
	code, rows, errOut := e.prune(t)
	if code != ExitError || !strings.Contains(errOut, "1 of 3 deletions failed") {
		t.Fatalf("code = %d, stderr = %q", code, errOut)
	}
	if countAction(rows, actionFailed) != 1 || countAction(rows, actionDeleted) != 2 {
		t.Errorf("rows = %+v", rows)
	}
	if !exists(e, bs[1].Key) || !exists(e, bs[1].ManifestKey) {
		t.Error("the backup whose delete failed must stay complete (manifest too)")
	}
	if exists(e, bs[0].Key) || exists(e, bs[2].Key) {
		t.Error("the other deletions did not happen")
	}
	// Object before manifest, always.
	for i, k := range order {
		if manifest.IsKey(k) {
			if i == 0 || order[i-1] != strings.TrimSuffix(k, manifest.Suffix) {
				t.Errorf("manifest %s deleted before its object: %v", k, order)
			}
		}
	}
}

// With signing on, a manifest that is unsigned or signed by another key is not a good
// backup: forging newer manifests must not push real backups out of keep_last.
func TestPruneDoesNotCountUnsignedOrForgedBackups(t *testing.T) {
	t.Parallel()

	k := newSigningKey(t)
	e := newEnv(t, signingConfig(k, true)+"\nretention: {keep_last: 1}")
	real := e.daily(t, "orders", 3) // signed, bs[2] newest
	// An attacker with write access adds newer backups with valid-looking but unsigned manifests.
	e.now = e.now.Add(48 * time.Hour)
	forged := e.host(t, "") // a host with signing off writes unsigned backups
	f1 := forged.backup(t, "--db", "orders")
	code, rows, errOut := e.prune(t, "--dry-run")
	if code != ExitOK {
		t.Fatalf("code = %d, stderr = %q", code, errOut)
	}
	for _, r := range rows {
		if r.Key == f1.Key && r.Action != actionKeep {
			t.Errorf("the unsigned backup was scheduled for deletion: %+v", r)
		}
	}
	// keep_last 1 keeps the newest *good* one (real[2]) and deletes the two older signed ones.
	if countAction(rows, actionWouldDelete) != 2 {
		t.Errorf("rows = %+v", rows)
	}
	for _, r := range rows {
		if r.Key == real[2].Key && r.Action != actionKeep {
			t.Errorf("the newest signed backup would be deleted: %+v", r)
		}
	}
	// list says why.
	if _, out, _ := e.run("list", "-o", "json"); !strings.Contains(out, statusBadSignature) {
		t.Errorf("list does not show %q:\n%s", statusBadSignature, out)
	}
}

// With signing off, manifests are unauthenticated. A forged future-dated pair must not
// become "the newest backup" and push the real ones out.
func TestPruneDistrustsFutureDatedManifests(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "retention: {keep_last: 2}")
	bs := e.daily(t, "orders", 4)
	e.now = e.now.Add(100 * 24 * time.Hour) // a manifest written by a machine with a wrong clock, or forged
	forged := e.backup(t, "--db", "orders")
	e.now = e.now.Add(-100 * 24 * time.Hour) // the prune runs at the real time
	code, rows, errOut := e.prune(t, "--dry-run")
	if code != ExitOK {
		t.Fatalf("code = %d, stderr = %q", code, errOut)
	}
	for _, r := range rows {
		switch {
		case r.Key == forged.Key && (r.Action != actionKeep || !strings.Contains(r.Reason, "future")):
			t.Errorf("the future-dated backup: %+v", r)
		case r.Key == bs[3].Key && r.Action != actionKeep, r.Key == bs[2].Key && r.Action != actionKeep:
			t.Errorf("a real recent backup would be deleted: %+v", r)
		}
	}
	if countAction(rows, actionWouldDelete) != 2 {
		t.Errorf("rows = %+v", rows)
	}
	if _, _, errOut := e.prune(t); !strings.Contains(errOut, "signing is off") {
		t.Errorf("a real prune without signing must warn that manifests are trusted: %q", errOut)
	}
}

func TestPrunePolicyFlagsReplaceOnlyTheirOwnRule(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "retention: {keep_last: 1, keep_within: 60h}")
	e.daily(t, "orders", 5) // ages 0, 24, 48, 72, 96 hours
	// Config alone: newest 1, plus anything within 60h (0, 24, 48) => 2 deleted.
	if _, rows, _ := e.prune(t, "--dry-run"); countAction(rows, actionWouldDelete) != 2 {
		t.Fatalf("config policy: %+v", rows)
	}
	// --keep-last 4 changes only keep_last; the 60h rule still applies, and the union keeps 4.
	if _, rows, _ := e.prune(t, "--dry-run", "--keep-last", "4"); countAction(rows, actionWouldDelete) != 1 {
		t.Errorf("--keep-last: %+v", rows)
	}
	// --keep-within 30h changes only that rule; keep_last 1 from the config still applies: keeps 0 and 24.
	if _, rows, _ := e.prune(t, "--dry-run", "--keep-within", "30h"); countAction(rows, actionWouldDelete) != 3 {
		t.Errorf("--keep-within: %+v", rows)
	}
	if _, _, errOut := e.prune(t, "--dry-run", "--keep-last", "2"); !strings.Contains(errOut, "retention policy") {
		t.Errorf("the effective policy must be logged: %q", errOut)
	}
}

func TestPruneOnlyTouchesBackupsInTheDatabaseLayout(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "retention: {keep_last: 1}")
	bs := e.daily(t, "orders", 3)
	// A consistent object+manifest pair nested below orders/ is not a backup of the layout.
	nested := filepath.Join(e.root, "orders", "archive")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(nested, 0o700))
	src := filepath.Join(e.root, filepath.FromSlash(bs[0].Key))
	srcM := filepath.Join(e.root, filepath.FromSlash(bs[0].ManifestKey))
	data, _ := os.ReadFile(src)
	mdata, _ := os.ReadFile(srcM)
	nestedKey := "orders/archive/" + filepath.Base(bs[0].Key)
	m, err := manifest.Parse(bytes.NewReader(mdata))
	must(err)
	m.ObjectKey = nestedKey
	out, err := m.Marshal()
	must(err)
	must(os.WriteFile(filepath.Join(e.root, filepath.FromSlash(nestedKey)), data, 0o600))
	must(os.WriteFile(filepath.Join(e.root, filepath.FromSlash(manifest.Key(nestedKey))), out, 0o600))
	code, rows, errOut := e.prune(t)
	if code != ExitOK {
		t.Fatalf("code = %d, stderr = %q", code, errOut)
	}
	if !exists(e, nestedKey) || !exists(e, manifest.Key(nestedKey)) {
		t.Error("a backup-looking pair outside the <database>/<file> layout was deleted")
	}
	for _, r := range rows {
		if r.Key == nestedKey && (r.Action != actionKeep || !strings.Contains(r.Reason, "layout")) {
			t.Errorf("nested pair: %+v", r)
		}
	}
	if countAction(rows, actionDeleted) != 2 {
		t.Errorf("rows = %+v", rows)
	}
}

func TestPruneDoesNotCountAManifestThatNamesAnotherDatabase(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "retention: {keep_last: 1}")
	bs := e.daily(t, "orders", 3)
	users := e.daily(t, "users", 1)
	// Put users' newest backup into orders/ with its (consistent) manifest.
	ob, _ := os.ReadFile(filepath.Join(e.root, filepath.FromSlash(users[0].Key)))
	mb, _ := os.ReadFile(filepath.Join(e.root, filepath.FromSlash(users[0].ManifestKey)))
	m, _ := manifest.Parse(bytes.NewReader(mb))
	e.now = e.now.Add(time.Hour)
	key := "orders/" + filepath.Base(users[0].Key) + ".copy"
	m.ObjectKey = key
	out, _ := m.Marshal()
	if err := os.WriteFile(filepath.Join(e.root, filepath.FromSlash(key)), ob, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.root, filepath.FromSlash(manifest.Key(key))), out, 0o600); err != nil {
		t.Fatal(err)
	}
	_, rows, _ := e.prune(t, "--dry-run")
	for _, r := range rows {
		if r.Key == key && (r.Action != actionKeep || !strings.Contains(r.Reason, "names database")) {
			t.Errorf("foreign manifest: %+v", r)
		}
	}
	if countAction(rows, actionWouldDelete) != 2 || bs[2].Key == "" {
		t.Errorf("rows = %+v", rows)
	}
}

// failManifestDelete lets the object go and fails its manifest.
type failManifestDelete struct{ storage.Storage }

func (f failManifestDelete) Delete(ctx context.Context, key string) error {
	if manifest.IsKey(key) {
		return errors.New("permission denied")
	}
	return f.Storage.Delete(ctx, key)
}

func TestPruneReportsAnObjectDeletedButManifestLeft(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "retention: {keep_last: 1}")
	bs := e.daily(t, "orders", 2)
	real := e.deps.NewStorage
	e.deps.NewStorage = func(n string, c config.Storage) (storage.Storage, error) {
		s, err := real(n, c)
		return failManifestDelete{s}, err
	}
	code, rows, errOut := e.prune(t)
	if code != ExitError || countAction(rows, actionFailed) != 1 || !strings.Contains(errOut, "delete") {
		t.Fatalf("code = %d, rows = %+v, stderr = %q", code, rows, errOut)
	}
	if exists(e, bs[0].Key) || !exists(e, bs[0].ManifestKey) {
		t.Error("expected the object gone and its manifest left, as reported")
	}
	for _, r := range rows {
		if strings.Contains(r.Reason, "permission denied") {
			t.Errorf("raw storage error text reached stdout: %+v", r)
		}
	}
}

// cancelAfterFirstDelete cancels the run once one object has been deleted.
type cancelAfterFirstDelete struct {
	storage.Storage
	cancel context.CancelFunc
}

func (c cancelAfterFirstDelete) Delete(ctx context.Context, key string) error {
	err := c.Storage.Delete(ctx, key)
	if !manifest.IsKey(key) {
		c.cancel()
	}
	return err
}

func TestPruneInterruptedMidRunFinishesTheManifestAndReportsTheRest(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "retention: {keep_last: 1}")
	bs := e.daily(t, "orders", 4) // bs[3] newest; 0,1,2 to delete, oldest first? order is newest-first among deletions
	cfg, _, err := (&rootOptions{configPath: e.cfgPath}).loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	real, _ := storagelocal.New(e.root)
	d := e.deps
	d.NewStorage = func(string, config.Storage) (storage.Storage, error) {
		return cancelAfterFirstDelete{Storage: real, cancel: cancel}, nil
	}
	rep, err := runPrune(ctx, cfg, pruneFlags{}, d, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err == nil || !strings.Contains(err.Error(), "interrupted") {
		t.Fatalf("err = %v", err)
	}
	if countAction(toJSONRows(rep), actionDeleted) != 1 || countAction(toJSONRows(rep), actionSkipped) != 2 || countAction(toJSONRows(rep), actionWouldDelete) != 0 {
		t.Errorf("report = %+v", rep)
	}
	for _, r := range rep {
		if r.Action == actionDeleted && (exists(e, r.Key) || exists(e, manifest.Key(r.Key))) {
			t.Errorf("%s was reported deleted but object or manifest remains (an orphan manifest)", r.Key)
		}
	}
	_ = bs
}

func toJSONRows(r pruneReport) []pruneRowJSON {
	out := make([]pruneRowJSON, len(r))
	for i, x := range r {
		out[i] = pruneRowJSON{Key: x.Key, Action: x.Action, Reason: x.Reason}
	}
	return out
}
