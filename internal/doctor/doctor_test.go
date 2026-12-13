package doctor

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"io"
	"io/fs"
	"strings"
	"testing"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/database"
	"github.com/YOUR_ORG/bunker/internal/detect"
	"github.com/YOUR_ORG/bunker/internal/executor"
	"github.com/YOUR_ORG/bunker/internal/pgtools"
	"github.com/YOUR_ORG/bunker/internal/storage"
)

// ---- fakes -------------------------------------------------------------------

type fakeExec struct{}

func (fakeExec) Run(context.Context, []string, map[string]string, io.Reader, io.Writer) error {
	return nil
}
func (fakeExec) Describe() string { return "fake-exec" }

type fakeDB struct {
	version string
	err     error
}

func (f fakeDB) Name() string                                                  { return "db" }
func (f fakeDB) Version(context.Context) (string, error)                       { return f.version, f.err }
func (fakeDB) Backup(context.Context, database.BackupOptions, io.Writer) error { return nil }
func (fakeDB) Restore(context.Context, database.RestoreOptions, io.Reader, detect.Format) error {
	return nil
}

type fakeStore struct {
	putErr, delErr error
	commitOnErr    bool
	listKeys       bool // List reports the keys that were stored
	keys           []string
	deleted        []string
}

func (f *fakeStore) Put(_ context.Context, key string, r io.Reader) error {
	if f.putErr != nil {
		if f.commitOnErr { // the store committed it, then the connection dropped
			f.keys = append(f.keys, key)
		}
		return f.putErr
	}
	_, _ = io.Copy(io.Discard, r)
	f.keys = append(f.keys, key)
	return nil
}
func (f *fakeStore) Get(context.Context, string) (io.ReadCloser, error) {
	return nil, storage.ErrNotFound
}
func (f *fakeStore) List(context.Context, string) ([]storage.Object, error) {
	if !f.listKeys {
		return nil, nil
	}
	var out []storage.Object
	for _, k := range f.keys {
		out = append(out, storage.Object{Key: k})
	}
	return out, nil
}
func (f *fakeStore) Delete(_ context.Context, key string) error {
	if f.delErr != nil {
		return f.delErr
	}
	f.deleted = append(f.deleted, key)
	return nil
}

type fakeDocker struct {
	pingErr, targetErr error
	strays             []string
}

func (f fakeDocker) Ping(context.Context, string) error               { return f.pingErr }
func (f fakeDocker) Target(context.Context, config.Executor) error    { return f.targetErr }
func (f fakeDocker) Strays(context.Context, string) ([]string, error) { return f.strays, nil }

type fakeInfo struct {
	mode fs.FileMode
	fs.FileInfo
}

func (f fakeInfo) Mode() fs.FileMode { return f.mode }

type rig struct {
	db        fakeDB
	store     *fakeStore
	docker    fakeDocker
	toolsErr  error
	files     map[string]fs.FileMode
	env       map[string]string
	dbTypes   []string
	stTypes   []string
	recipErr  error
	recip     bool
	findMajor int
}

func newRig() *rig {
	return &rig{
		db:      fakeDB{version: "16.4"},
		store:   &fakeStore{},
		files:   map[string]fs.FileMode{},
		env:     map[string]string{"PW": "secret-value"},
		dbTypes: []string{"postgres"},
		stTypes: []string{"local"},
	}
}

func (r *rig) deps() Deps {
	d := Deps{
		NewExecutor:   func(config.Executor) (executor.Executor, error) { return fakeExec{}, nil },
		NewDatabase:   func(string, config.Database, executor.Executor) (database.Database, error) { return r.db, nil },
		NewStorage:    func(string, config.Storage) (storage.Storage, error) { return r.store, nil },
		DatabaseTypes: func() []string { return r.dbTypes },
		StorageTypes:  func() []string { return r.stTypes },
		FindTools: func(_ context.Context, major int, _ string) (*pgtools.Tools, error) {
			r.findMajor = major
			if r.toolsErr != nil {
				return nil, r.toolsErr
			}
			return &pgtools.Tools{Dir: "/opt/pg/bin", Version: "16.4", Major: 16}, nil
		},
		Docker: r.docker,
		Getenv: func(k string) string { return r.env[k] },
		Stat: func(p string) (fs.FileInfo, error) {
			m, ok := r.files[p]
			if !ok {
				return nil, fs.ErrNotExist
			}
			return fakeInfo{mode: m}, nil
		},
		GOOS: "linux",
	}
	if r.recip {
		d.ParseRecipient = func(s string) error {
			if s == "bad" {
				return r.recipErr
			}
			return nil
		}
	}
	return d
}

func cfgWith(db config.Database, st map[string]config.Storage) *config.Config {
	return &config.Config{Databases: map[string]config.Database{"orders": db}, Storages: st}
}

func localDB() config.Database {
	return config.Database{Type: "postgres", PasswordEnv: "PW", Executor: config.Executor{Type: "local"}}
}

// exitCode is the exit code carried by err, or 0 for nil.
func exitCode(err error) int {
	var fe *FailedError
	if errors.As(err, &fe) {
		return fe.ExitCode()
	}
	return 0
}

// find returns the check with the given scope and name.
func find(t *testing.T, r *Report, scope, name string) Check {
	t.Helper()
	for _, c := range r.Checks {
		if c.Scope == scope && c.Name == name {
			return c
		}
	}
	t.Fatalf("no check %s / %s in %+v", scope, name, r.Checks)
	return Check{}
}

func run(t *testing.T, cfg *config.Config, sel Selection, r *rig) *Report {
	t.Helper()
	rep, err := Run(context.Background(), cfg, sel, r.deps())
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

// ---- database ------------------------------------------------------------------

func TestHealthyLocalDatabase(t *testing.T) {
	t.Parallel()

	r := newRig()
	rep := run(t, cfgWith(localDB(), nil), Selection{}, r)
	for _, name := range []string{"password", "reachable", "client tools"} {
		if c := find(t, rep, "db:orders", name); c.Status != OK {
			t.Errorf("%s = %+v", name, c)
		}
	}
	if r.findMajor != 16 {
		t.Errorf("tools were looked up for major %d, want the server's 16", r.findMajor)
	}
	if rep.Err() != nil {
		t.Errorf("Err = %v", rep.Err())
	}
	if strings.Contains(find(t, rep, "db:orders", "password").Detail, "secret-value") {
		t.Error("the password value must never appear in the report")
	}
}

func TestUnreachableDatabaseFails(t *testing.T) {
	t.Parallel()

	r := newRig()
	r.db.err = errors.New("connection refused password=hunter2hunter2")
	rep := run(t, cfgWith(localDB(), nil), Selection{}, r)
	c := find(t, rep, "db:orders", "reachable")
	if c.Status != Fail || c.Fix == "" || strings.Contains(c.Detail, "hunter2") {
		t.Errorf("reachable = %+v", c)
	}
	if got := exitCode(rep.Err()); got != 1 {
		t.Errorf("exit code = %d, want 1", got)
	}
	if r.findMajor != 0 {
		t.Errorf("unknown server version must look up tools for major 0, got %d", r.findMajor)
	}
	if !strings.Contains(find(t, rep, "db:orders", "client tools").Detail, "not confirmed") {
		t.Error("tools row should say compatibility is unconfirmed")
	}
}

func TestMissingToolsIsExit5WithFix(t *testing.T) {
	t.Parallel()

	r := newRig()
	r.toolsErr = &pgtools.ErrMissingDependency{ServerMajor: 16}
	rep := run(t, cfgWith(localDB(), nil), Selection{}, r)
	c := find(t, rep, "db:orders", "client tools")
	if c.Status != Fail || !strings.Contains(c.Fix, "install-pg-client.sh 16") {
		t.Errorf("client tools = %+v", c)
	}
	if exitCode(rep.Err()) != 5 {
		t.Error("a missing dependency must exit 5")
	}
}

func TestDriverNotBuiltInIsSkippedNotFailed(t *testing.T) {
	t.Parallel()

	r := newRig()
	r.dbTypes = nil
	r.stTypes = nil
	rep := run(t, cfgWith(localDB(), map[string]config.Storage{"s": {Type: "s3"}}), Selection{}, r)
	if c := find(t, rep, "db:orders", "reachable"); c.Status != Skip {
		t.Errorf("reachable = %+v", c)
	}
	if c := find(t, rep, "storage:s", "writable"); c.Status != Skip {
		t.Errorf("writable = %+v", c)
	}
	if rep.Err() != nil {
		t.Errorf("skips must not fail the run: %v", rep.Err())
	}
}

func TestPasswordChecks(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		db     config.Database
		files  map[string]fs.FileMode
		env    map[string]string
		status Status
	}{
		{name: "env set", db: config.Database{PasswordEnv: "PW"}, env: map[string]string{"PW": "x"}, status: OK},
		{name: "env missing", db: config.Database{PasswordEnv: "PW"}, status: Warn},
		{name: "passfile ok", db: config.Database{Passfile: "/p"}, files: map[string]fs.FileMode{"/p": 0o600}, status: OK},
		{name: "passfile too open", db: config.Database{Passfile: "/p"}, files: map[string]fs.FileMode{"/p": 0o644}, status: Fail},
		{name: "passfile missing", db: config.Database{Passfile: "/p"}, status: Fail},
		{name: "none", db: config.Database{}, status: Skip},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := newRig()
			r.env = tt.env
			if tt.files != nil {
				r.files = tt.files
			}
			tt.db.Type = "postgres"
			tt.db.Executor = config.Executor{Type: "local"}
			rep := run(t, cfgWith(tt.db, nil), Selection{}, r)
			name := "password"
			if tt.db.Passfile != "" {
				name = "passfile"
			}
			if c := find(t, rep, "db:orders", name); c.Status != tt.status {
				t.Errorf("%+v, want %s", c, tt.status)
			}
		})
	}
}

// ---- docker ----------------------------------------------------------------------

func dockerDB(typ string) config.Database {
	return config.Database{Type: "postgres", Executor: config.Executor{Type: typ, Container: "pg"}}
}

func TestDockerExecutors(t *testing.T) {
	t.Parallel()

	t.Run("healthy sidecar with leftovers warns", func(t *testing.T) {
		t.Parallel()
		r := newRig()
		r.docker = fakeDocker{strays: []string{"bunker-sidecar-aaa", "bunker-sidecar-bbb"}}
		rep := run(t, cfgWith(dockerDB("docker-sidecar"), nil), Selection{}, r)
		if c := find(t, rep, "db:orders", "docker target"); c.Status != OK {
			t.Errorf("%+v", c)
		}
		c := find(t, rep, "db:orders", "leftover sidecars")
		if c.Status != Warn || c.Fix != "docker rm -f bunker-sidecar-aaa bunker-sidecar-bbb" {
			t.Errorf("%+v", c)
		}
		if rep.Err() != nil {
			t.Errorf("a warning must not fail the run: %v", rep.Err())
		}
	})

	t.Run("daemon down is exit 5", func(t *testing.T) {
		t.Parallel()
		r := newRig()
		r.docker = fakeDocker{pingErr: errors.New("cannot reach the Docker daemon")}
		rep := run(t, cfgWith(dockerDB("docker-exec"), nil), Selection{}, r)
		if c := find(t, rep, "db:orders", "docker"); c.Status != Fail || c.Fix == "" {
			t.Errorf("%+v", c)
		}
		if exitCode(rep.Err()) != 5 {
			t.Error("want exit 5")
		}
	})

	t.Run("target missing", func(t *testing.T) {
		t.Parallel()
		r := newRig()
		r.docker = fakeDocker{targetErr: errors.New(`docker container "pg" not found`)}
		rep := run(t, cfgWith(dockerDB("docker-exec"), nil), Selection{}, r)
		if c := find(t, rep, "db:orders", "docker target"); c.Status != Fail || !strings.Contains(c.Detail, "not found") {
			t.Errorf("%+v", c)
		}
	})

	t.Run("docker-exec does not look for local tools", func(t *testing.T) {
		t.Parallel()
		r := newRig()
		rep := run(t, cfgWith(dockerDB("docker-exec"), nil), Selection{}, r)
		for _, c := range rep.Checks {
			if c.Name == "client tools" {
				t.Errorf("unexpected row %+v", c)
			}
		}
	})
}

func TestAutoExecutor(t *testing.T) {
	t.Parallel()

	auto := config.Database{Type: "postgres", Host: "db.internal", Executor: config.Executor{Type: "auto", Container: "pg"}}
	tests := []struct {
		name       string
		toolsErr   error
		docker     fakeDocker
		toolStatus Status
		wantFail   bool
	}{
		{name: "local tools fine", toolStatus: OK},
		{name: "tools missing, docker fallback works", toolsErr: &pgtools.ErrMissingDependency{ServerMajor: 16}, toolStatus: Warn},
		{name: "neither works", toolsErr: &pgtools.ErrMissingDependency{ServerMajor: 16},
			docker: fakeDocker{pingErr: errors.New("down")}, toolStatus: Warn, wantFail: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := newRig()
			r.toolsErr, r.docker = tt.toolsErr, tt.docker
			rep := run(t, cfgWith(auto, nil), Selection{}, r)
			if c := find(t, rep, "db:orders", "client tools"); c.Status != tt.toolStatus {
				t.Errorf("client tools = %+v, want %s", c, tt.toolStatus)
			}
			err := rep.Err()
			if (err != nil) != tt.wantFail {
				t.Fatalf("Err = %v, wantFail = %v", err, tt.wantFail)
			}
			if tt.wantFail && exitCode(err) != 5 {
				t.Error("want exit 5")
			}
		})
	}
}

// With a container and no host, auto only uses the sidecar, so local tools are not checked.
func TestAutoExecutorWithoutHostChecksDocker(t *testing.T) {
	t.Parallel()
	r := newRig()
	db := config.Database{Type: "postgres", Executor: config.Executor{Type: "auto", Container: "pg"}}
	rep := run(t, cfgWith(db, nil), Selection{}, r)
	if c := find(t, rep, "db:orders", "docker target"); c.Status != OK {
		t.Errorf("%+v", c)
	}
	for _, c := range rep.Checks {
		if c.Name == "client tools" {
			t.Errorf("local tools are not used here: %+v", c)
		}
	}
}

// ---- storage -----------------------------------------------------------------------

func TestStorageWritable(t *testing.T) {
	t.Parallel()

	st := map[string]config.Storage{"nfs": {Type: "local"}}
	t.Run("probe is written and removed", func(t *testing.T) {
		t.Parallel()
		r := newRig()
		rep := run(t, cfgWith(localDB(), st), Selection{}, r)
		if c := find(t, rep, "storage:nfs", "writable"); c.Status != OK {
			t.Errorf("%+v", c)
		}
		if len(r.store.keys) != 1 || len(r.store.deleted) != 1 || r.store.keys[0] != r.store.deleted[0] {
			t.Errorf("put %v, deleted %v: the probe must be removed", r.store.keys, r.store.deleted)
		}
		if err := storage.ValidateKey(r.store.keys[0]); err != nil {
			t.Errorf("probe key is not a valid storage key: %v", err)
		}
	})
	t.Run("write fails", func(t *testing.T) {
		t.Parallel()
		r := newRig()
		r.store.putErr = errors.New("permission denied")
		rep := run(t, cfgWith(localDB(), st), Selection{}, r)
		if c := find(t, rep, "storage:nfs", "writable"); c.Status != Fail || !strings.Contains(c.Detail, "permission denied") || c.Fix == "" {
			t.Errorf("%+v", c)
		}
	})
	t.Run("delete fails names the leftover", func(t *testing.T) {
		t.Parallel()
		r := newRig()
		r.store.delErr = errors.New("forbidden")
		rep := run(t, cfgWith(localDB(), st), Selection{}, r)
		c := find(t, rep, "storage:nfs", "writable")
		if c.Status != Fail || !strings.Contains(c.Detail, r.store.keys[0]) {
			t.Errorf("%+v", c)
		}
	})
}

// ---- keys ----------------------------------------------------------------------------

func TestEncryptionAndSigning(t *testing.T) {
	t.Parallel()

	good := base64.StdEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize))
	tests := []struct {
		name  string
		cfg   func(c *config.Config)
		setup func(r *rig)
		scope string
		check string
		want  Status
	}{
		{name: "identity ok", scope: "encryption", check: "identity file", want: OK,
			cfg: func(c *config.Config) {
				c.Encryption = config.Encryption{Enabled: true, Recipients: []string{"a", "b"}, IdentityFile: "/id"}
			},
			setup: func(r *rig) { r.files["/id"] = 0o600 }},
		{name: "identity readable by group", scope: "encryption", check: "identity file", want: Fail,
			cfg: func(c *config.Config) {
				c.Encryption = config.Encryption{Enabled: true, Recipients: []string{"a", "b"}, IdentityFile: "/id"}
			},
			setup: func(r *rig) { r.files["/id"] = 0o640 }},
		{name: "identity missing", scope: "encryption", check: "identity file", want: Fail,
			cfg: func(c *config.Config) {
				c.Encryption = config.Encryption{Enabled: true, Recipients: []string{"a", "b"}, IdentityFile: "/id"}
			}},
		{name: "one recipient only", scope: "encryption", check: "break-glass", want: Warn,
			cfg: func(c *config.Config) { c.Encryption = config.Encryption{Enabled: true, Recipients: []string{"a"}} }},
		{name: "recipients skipped without age", scope: "encryption", check: "recipients", want: Skip,
			cfg: func(c *config.Config) {
				c.Encryption = config.Encryption{Enabled: true, Recipients: []string{"a", "b"}}
			}},
		{name: "bad recipient", scope: "encryption", check: "recipient 2", want: Fail,
			cfg: func(c *config.Config) {
				c.Encryption = config.Encryption{Enabled: true, Recipients: []string{"a", "bad"}}
			},
			setup: func(r *rig) { r.recip, r.recipErr = true, errors.New("malformed recipient") }},
		{name: "encryption off", scope: "encryption", check: "enabled", want: Skip, cfg: func(*config.Config) {}},
		{name: "signing key too open", scope: "signing", check: "private key", want: Fail,
			cfg:   func(c *config.Config) { c.Signing = config.Signing{Enabled: true, PrivateKeyFile: "/sk"} },
			setup: func(r *rig) { r.files["/sk"] = 0o666 }},
		{name: "public key ok", scope: "signing", check: "public key", want: OK,
			cfg: func(c *config.Config) { c.Signing = config.Signing{Enabled: true, PublicKey: good} }},
		{name: "public key wrong length", scope: "signing", check: "public key", want: Fail,
			cfg: func(c *config.Config) { c.Signing = config.Signing{Enabled: true, PublicKey: "AAAA"} }},
		{name: "signing off", scope: "signing", check: "enabled", want: Skip, cfg: func(*config.Config) {}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := newRig()
			if tt.setup != nil {
				tt.setup(r)
			}
			cfg := &config.Config{}
			tt.cfg(cfg)
			rep := run(t, cfg, Selection{}, r)
			c := find(t, rep, tt.scope, tt.check)
			if c.Status != tt.want {
				t.Errorf("%+v, want %s", c, tt.want)
			}
			if tt.want == Fail && c.Fix == "" {
				t.Error("every failing row needs a fix")
			}
			if tt.name == "identity readable by group" && c.Fix != "chmod 600 /id" {
				t.Errorf("fix = %q", c.Fix)
			}
		})
	}
}

func TestPermissionCheckIsSkippedOnWindows(t *testing.T) {
	t.Parallel()

	r := newRig()
	r.files["/id"] = 0o666
	d := r.deps()
	d.GOOS = "windows"
	rep, _ := Run(context.Background(), &config.Config{Encryption: config.Encryption{Enabled: true, Recipients: []string{"a", "b"}, IdentityFile: "/id"}}, Selection{}, d)
	if c := find(t, rep, "encryption", "identity file"); c.Status != Skip || strings.Contains(c.Detail, "owner only") {
		t.Errorf("%+v: must not claim the file is private when nothing was checked", c)
	}
}

// ---- selection and report ---------------------------------------------------------------

func TestSelection(t *testing.T) {
	t.Parallel()

	cfg := cfgWith(localDB(), map[string]config.Storage{"nfs": {Type: "local"}})
	cfg.Encryption = config.Encryption{Enabled: true, Recipients: []string{"a", "b"}}

	scopes := func(rep *Report) map[string]bool {
		m := map[string]bool{}
		for _, c := range rep.Checks {
			m[c.Scope] = true
		}
		return m
	}
	all := scopes(run(t, cfg, Selection{}, newRig()))
	if !all["db:orders"] || !all["storage:nfs"] || !all["encryption"] {
		t.Errorf("full run scopes = %v", all)
	}
	onlyDB := scopes(run(t, cfg, Selection{Database: "orders"}, newRig()))
	if !onlyDB["db:orders"] || onlyDB["storage:nfs"] || onlyDB["encryption"] {
		t.Errorf("--db scopes = %v", onlyDB)
	}
	onlySt := scopes(run(t, cfg, Selection{Storage: "nfs"}, newRig()))
	if onlySt["db:orders"] || !onlySt["storage:nfs"] {
		t.Errorf("--storage scopes = %v", onlySt)
	}
	if _, err := Run(context.Background(), cfg, Selection{Database: "nope"}, newRig().deps()); err == nil || !strings.Contains(err.Error(), "orders") {
		t.Errorf("unknown database error = %v, want it to list the configured names", err)
	}
	if _, err := Run(context.Background(), cfg, Selection{Storage: "nope"}, newRig().deps()); err == nil {
		t.Error("unknown storage should fail")
	}
}

func TestConfigFailureReport(t *testing.T) {
	t.Parallel()

	rep := ConfigFailure("/c.yaml", errors.New("databases.x.executor.type: bad\npassword=hunter2hunter2"))
	if rep.Err() == nil || rep.Count(Fail) != 1 || strings.Contains(rep.Checks[0].Detail, "hunter2") {
		t.Errorf("%+v", rep)
	}
}

func TestReportTable(t *testing.T) {
	t.Parallel()

	rep := &Report{}
	rep.add(Check{Scope: "a", Name: "b", Status: OK, Detail: "d"})
	td := rep.Table()
	if len(td.Headers) != 5 || len(td.Rows) != 1 || td.Rows[0][2] != "ok" {
		t.Errorf("%+v", td)
	}
}

func TestBarePasswordInADatabaseErrorIsMasked(t *testing.T) {
	t.Parallel()

	r := newRig()
	r.env["PW"] = "correct-horse-battery"
	r.db.err = errors.New("FATAL: login failed for correct-horse-battery on host")
	rep := run(t, cfgWith(localDB(), nil), Selection{}, r)
	for _, c := range rep.Checks {
		if strings.Contains(c.Detail, "correct-horse-battery") {
			t.Errorf("password leaked into %s/%s: %q", c.Scope, c.Name, c.Detail)
		}
	}
}

func TestFailedPutStillTriesToRemoveTheProbe(t *testing.T) {
	t.Parallel()

	st := map[string]config.Storage{"s": {Type: "local"}}
	r := newRig()
	r.store.putErr, r.store.commitOnErr = errors.New("connection reset"), true
	rep := run(t, cfgWith(localDB(), st), Selection{}, r)
	if len(r.store.deleted) != 1 || r.store.deleted[0] != r.store.keys[0] {
		t.Errorf("deleted %v, want the committed probe %v removed", r.store.deleted, r.store.keys)
	}
	if c := find(t, rep, "storage:s", "writable"); c.Status != Fail || strings.Contains(c.Detail, "left behind") {
		t.Errorf("%+v", c)
	}

	r = newRig()
	r.store.putErr, r.store.delErr = errors.New("timeout"), errors.New("forbidden")
	rep = run(t, cfgWith(localDB(), st), Selection{}, r)
	if c := find(t, rep, "storage:s", "writable"); strings.Contains(c.Detail, "left behind") {
		t.Errorf("no leftover was confirmed, so none may be claimed: %+v", c)
	}

	r = newRig()
	r.store.putErr, r.store.delErr, r.store.commitOnErr = errors.New("timeout"), errors.New("forbidden"), true
	r.store.listKeys = true
	rep = run(t, cfgWith(localDB(), st), Selection{}, r)
	if c := find(t, rep, "storage:s", "writable"); !strings.Contains(c.Detail, "left behind") {
		t.Errorf("a confirmed leftover must be named: %+v", c)
	}
}

func TestEnabledButEmptyIsNotClean(t *testing.T) {
	t.Parallel()

	r := newRig()
	r.recip = true
	rep := run(t, &config.Config{
		Encryption: config.Encryption{Enabled: true},
		Signing:    config.Signing{Enabled: true},
	}, Selection{}, r)
	if c := find(t, rep, "encryption", "recipients"); c.Status != Fail {
		t.Errorf("%+v", c)
	}
	if c := find(t, rep, "signing", "keys"); c.Status != Fail {
		t.Errorf("%+v", c)
	}
}

func TestKeyFileModes(t *testing.T) {
	t.Parallel()

	for mode, want := range map[fs.FileMode]Status{0o600: OK, 0o400: OK, 0o000: Fail, 0o200: Fail, 0o644: Fail, fs.ModeDir | 0o700: Fail} {
		r := newRig()
		r.files["/k"] = mode
		rep := run(t, &config.Config{Encryption: config.Encryption{Enabled: true, Recipients: []string{"a", "b"}, IdentityFile: "/k"}}, Selection{}, r)
		if c := find(t, rep, "encryption", "identity file"); c.Status != want {
			t.Errorf("mode %v: %+v, want %s", mode, c, want)
		}
	}
}

func TestCancelledRunStopsInsteadOfReportingEverythingFailed(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Run(ctx, cfgWith(localDB(), nil), Selection{}, newRig().deps()); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
}

func TestAutoWithMissingToolsInVersionProbeIsNotAnExit5(t *testing.T) {
	t.Parallel()

	r := newRig()
	r.db.err = &pgtools.ErrMissingDependency{ServerMajor: 16}
	auto := config.Database{Type: "postgres", Host: "db.internal", Executor: config.Executor{Type: "auto", Container: "pg"}}
	rep := run(t, cfgWith(auto, nil), Selection{}, r)
	if c := find(t, rep, "db:orders", "reachable"); c.dependency {
		t.Errorf("auto can fall back to Docker, so this row must not force exit 5: %+v", c)
	}
}

func TestUnknownServerVersionNeverSuggestsMajorZero(t *testing.T) {
	t.Parallel()

	r := newRig()
	r.db.err = errors.New("connection refused")
	r.toolsErr = &pgtools.ErrMissingDependency{} // ServerMajor 0: the version could not be queried
	rep := run(t, cfgWith(localDB(), nil), Selection{}, r)
	c := find(t, rep, "db:orders", "client tools")
	if strings.Contains(c.Detail, " 0") || strings.Contains(c.Fix, "sh 0") || !strings.Contains(c.Fix, "<major>") {
		t.Errorf("%+v", c)
	}
}
