package postgres

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/database"
	"github.com/YOUR_ORG/bunker/internal/detect"
	"github.com/YOUR_ORG/bunker/internal/executor"
)

// ---- fake executor -------------------------------------------------------------

type call struct {
	argv  []string
	env   map[string]string
	stdin string
	exec  string // which executor ran it ("base" or "bound-<major>")
}

// fake records every command. answers maps argv[0] to what it writes to
// stdout; errs maps argv[0] to the error it returns. It is ServerAware, like
// docker-sidecar and auto.
type fake struct {
	mu      *sync.Mutex
	calls   *[]call
	name    string
	version *string // what the version query answers
	dump    string
	lobs    string // what the large object query answers
	errs    map[string]error
}

func newFake() *fake {
	v := "160004"
	return &fake{mu: &sync.Mutex{}, calls: &[]call{}, name: "base", version: &v, dump: "DUMP-BYTES", lobs: "f", errs: map[string]error{}}
}

func (f *fake) record(c call) {
	f.mu.Lock()
	defer f.mu.Unlock()
	*f.calls = append(*f.calls, c)
}

// stdin is what the last run of tool was fed.
func (f *fake) stdin(tool string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := len(*f.calls) - 1; i >= 0; i-- {
		if (*f.calls)[i].argv[0] == tool {
			return (*f.calls)[i].stdin
		}
	}
	return ""
}

func (f *fake) Run(_ context.Context, argv []string, env map[string]string, stdin io.Reader, stdout io.Writer) error {
	c := call{argv: append([]string(nil), argv...), env: env, exec: f.name}
	if stdin != nil {
		b, err := io.ReadAll(stdin)
		c.stdin = string(b) // also what arrived before a failure
		if err != nil {
			f.record(c)
			return err
		}
	}
	f.record(c)
	if err := f.errs[argv[0]]; err != nil {
		return err
	}
	switch argv[0] {
	case "psql":
		if contains(argv, "--command") {
			answer := *f.version
			if strings.Contains(argv[len(argv)-1], "pg_largeobject") {
				answer = f.lobs
			}
			_, _ = io.WriteString(stdout, answer+"\n")
		}
	case "pg_dump":
		_, _ = io.WriteString(stdout, f.dump)
	}
	return nil
}

func (f *fake) Describe() string { return "fake:" + f.name }

func (f *fake) ForServerMajor(major int) executor.Executor {
	c := *f
	c.name = fmt.Sprintf("bound-%d", major)
	return &c
}

func (f *fake) all() []call {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]call(nil), *f.calls...)
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

func cfg() config.Database {
	return config.Database{Type: "postgres", Host: "db.internal", Port: 5432, Database: "orders", User: "backup",
		PasswordEnv: "ORDERS_PW", Format: "custom", Executor: config.Executor{Type: "local"}}
}

func driver(t *testing.T, c config.Database, f *fake) *Driver {
	t.Helper()
	d, err := New("orders-db", c, f)
	if err != nil {
		t.Fatal(err)
	}
	d.getenv = func(k string) string {
		if k == "ORDERS_PW" {
			return "s3cr3t-pw"
		}
		return ""
	}
	return d
}

var baseEnv = map[string]string{
	"PGDATABASE": "orders", "PGCONNECT_TIMEOUT": "10", "PGAPPNAME": "bunker",
	"PGHOST": "db.internal", "PGPORT": "5432", "PGUSER": "backup", "PGPASSWORD": "s3cr3t-pw",
}

func envWith(over map[string]string) map[string]string {
	m := map[string]string{}
	for k, v := range baseEnv {
		m[k] = v
	}
	for k, v := range over {
		if v == "" {
			delete(m, k)
		} else {
			m[k] = v
		}
	}
	return m
}

var versionArgv = []string{"psql", "--no-psqlrc", "--no-password", "--quiet", "--tuples-only", "--no-align",
	"--command", "SELECT current_setting('server_version_num')"}

// ---- Version -----------------------------------------------------------------------

func TestVersionQueryAndParsing(t *testing.T) {
	t.Parallel()

	tests := []struct {
		answer  string
		want    string
		wantErr string
	}{
		{answer: "160004", want: "16.4"},
		{answer: "170000\n", want: "17.0"},
		{answer: "140013", want: "14.13"},
		{answer: "100005", want: "10.5"},
		{answer: "90624", wantErr: "does not support"}, // PostgreSQL 9.x
		{answer: "0", wantErr: "unexpected answer"},
		{answer: "", wantErr: "unexpected answer"},
		{answer: "not a number", wantErr: "unexpected answer"},
		{answer: "ERROR: boom", wantErr: "unexpected answer"},
	}
	for _, tt := range tests {
		t.Run(tt.answer, func(t *testing.T) {
			t.Parallel()
			f := newFake()
			*f.version = tt.answer
			got, err := driver(t, cfg(), f).Version(context.Background())
			if tt.wantErr == "" {
				if err != nil || got != tt.want {
					t.Fatalf("Version = %q, %v; want %q", got, err, tt.want)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want %q", err, tt.wantErr)
			}
		})
	}
}

func TestVersionCommandIsExact(t *testing.T) {
	t.Parallel()

	f := newFake()
	if _, err := driver(t, cfg(), f).Version(context.Background()); err != nil {
		t.Fatal(err)
	}
	calls := f.all()
	if len(calls) != 1 || !reflect.DeepEqual(calls[0].argv, versionArgv) || !reflect.DeepEqual(calls[0].env, baseEnv) {
		t.Errorf("calls = %+v\nwant argv %v\nwant env %v", calls, versionArgv, baseEnv)
	}
}

func TestVersionFailureAndOversizedAnswer(t *testing.T) {
	t.Parallel()

	f := newFake()
	f.errs["psql"] = errors.New("connection refused")
	_, err := driver(t, cfg(), f).Version(context.Background())
	if err == nil || !strings.Contains(err.Error(), "connection refused") || !strings.Contains(err.Error(), "fake:bound-0") {
		t.Errorf("err = %v", err)
	}

	f = newFake()
	*f.version = strings.Repeat("9", maxVersionOutput+1)
	if _, err := driver(t, cfg(), f).Version(context.Background()); err == nil {
		t.Error("an oversized answer must fail, not be buffered")
	}
}

// ---- Backup --------------------------------------------------------------------------

func TestBackupCommands(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		cfg  func(*config.Database)
		opts database.BackupOptions
		want []string
	}{
		{name: "custom from config", opts: database.BackupOptions{},
			want: []string{"pg_dump", "--no-password", "--format=custom"}},
		{name: "custom, bunker compresses", opts: database.BackupOptions{Compressed: true},
			want: []string{"pg_dump", "--no-password", "--format=custom", "--compress=0"}},
		{name: "plain by option", opts: database.BackupOptions{Format: "plain"},
			want: []string{"pg_dump", "--no-password", "--format=plain"}},
		{name: "plain ignores compressed", opts: database.BackupOptions{Format: "plain", Compressed: true},
			want: []string{"pg_dump", "--no-password", "--format=plain"}},
		{name: "plain from config", cfg: func(c *config.Database) { c.Format = "plain" }, opts: database.BackupOptions{},
			want: []string{"pg_dump", "--no-password", "--format=plain"}},
		{name: "no format anywhere defaults to custom", cfg: func(c *config.Database) { c.Format = "" }, opts: database.BackupOptions{},
			want: []string{"pg_dump", "--no-password", "--format=custom"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := cfg()
			if tt.cfg != nil {
				tt.cfg(&c)
			}
			f := newFake()
			var out bytes.Buffer
			if err := driver(t, c, f).Backup(context.Background(), tt.opts, &out); err != nil {
				t.Fatal(err)
			}
			if out.String() != "DUMP-BYTES" {
				t.Errorf("output = %q", out.String())
			}
			calls := f.all()
			want := 2 // a version probe then the dump
			if contains(tt.want, "--format=plain") {
				want = 3 // and the look for large objects
			}
			if len(calls) != want {
				t.Fatalf("calls = %+v, want %d", calls, want)
			}
			if dump := calls[want-1]; !reflect.DeepEqual(dump.argv, tt.want) || !reflect.DeepEqual(dump.env, baseEnv) {
				t.Errorf("argv = %v\nenv = %v\nwant argv %v", dump.argv, dump.env, tt.want)
			}
		})
	}
}

func TestBackupRunsOnAnExecutorBoundToTheServerMajor(t *testing.T) {
	t.Parallel()

	f := newFake()
	if err := driver(t, cfg(), f).Backup(context.Background(), database.BackupOptions{}, io.Discard); err != nil {
		t.Fatal(err)
	}
	calls := f.all()
	if calls[0].exec != "bound-0" {
		t.Errorf("the version probe ran on %q: the major is unknown, so it must use a fresh unbound copy (nothing cached across calls)", calls[0].exec)
	}
	if calls[1].exec != "bound-16" {
		t.Errorf("the dump ran on %q, want the executor bound to the server major", calls[1].exec)
	}
}

func TestServerUpgradeIsNoticedOnTheNextBackup(t *testing.T) {
	t.Parallel()

	f := newFake()
	d := driver(t, cfg(), f)
	*f.version = "150010"
	if err := d.Backup(context.Background(), database.BackupOptions{}, io.Discard); err != nil {
		t.Fatal(err)
	}
	*f.version = "170001"
	if err := d.Backup(context.Background(), database.BackupOptions{}, io.Discard); err != nil {
		t.Fatal(err)
	}
	c := f.all()
	if c[1].exec != "bound-15" || c[3].exec != "bound-17" {
		t.Errorf("dumps ran on %q then %q, want 15 then 17: a daemon must not cache the version", c[1].exec, c[3].exec)
	}
}

func TestBackupErrors(t *testing.T) {
	t.Parallel()

	t.Run("dump failure is returned with context", func(t *testing.T) {
		t.Parallel()
		f := newFake()
		f.errs["pg_dump"] = errors.New("exit status 1")
		err := driver(t, cfg(), f).Backup(context.Background(), database.BackupOptions{}, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "exit status 1") || !strings.Contains(err.Error(), "orders-db") {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("a failed version probe means no dump", func(t *testing.T) {
		t.Parallel()
		f := newFake()
		f.errs["psql"] = errors.New("no route to host")
		if err := driver(t, cfg(), f).Backup(context.Background(), database.BackupOptions{}, io.Discard); err == nil {
			t.Fatal("want an error")
		}
		for _, c := range f.all() {
			if c.argv[0] == "pg_dump" {
				t.Error("pg_dump must not run when the server cannot be reached")
			}
		}
	})
	t.Run("bad format", func(t *testing.T) {
		t.Parallel()
		f := newFake()
		if err := driver(t, cfg(), f).Backup(context.Background(), database.BackupOptions{Format: "tar"}, io.Discard); err == nil || len(f.all()) != 0 {
			t.Errorf("err = %v, calls = %d", err, len(f.all()))
		}
	})
	t.Run("bad format in config", func(t *testing.T) {
		t.Parallel()
		c := cfg()
		c.Format = "directory"
		if err := driver(t, c, newFake()).Backup(context.Background(), database.BackupOptions{}, io.Discard); err == nil {
			t.Error("want an error")
		}
	})
	t.Run("nil writer", func(t *testing.T) {
		t.Parallel()
		if err := driver(t, cfg(), newFake()).Backup(context.Background(), database.BackupOptions{}, nil); err == nil {
			t.Error("want an error")
		}
	})
	t.Run("cancelled context reaches the executor", func(t *testing.T) {
		t.Parallel()
		f := newFake()
		f.errs["psql"] = context.Canceled
		err := driver(t, cfg(), f).Backup(context.Background(), database.BackupOptions{}, io.Discard)
		if !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want it to wrap context.Canceled", err)
		}
	})
}

// ---- Restore ---------------------------------------------------------------------------

func TestRestoreCommands(t *testing.T) {
	t.Parallel()

	const plainDump = "CREATE TABLE a (x int);\n-- PostgreSQL database dump complete\n"
	tests := []struct {
		name    string
		f       detect.Format
		opts    database.RestoreOptions
		dump    string
		want    []string
		wantEnv map[string]string
	}{
		{name: "custom is one transaction", f: detect.PostgresCustom,
			want:    []string{"pg_restore", "--no-password", "--exit-on-error", "--single-transaction", "--dbname=orders"},
			wantEnv: envWith(nil)},
		{name: "custom into another database", f: detect.PostgresCustom, opts: database.RestoreOptions{TargetDB: "orders_copy"},
			want:    []string{"pg_restore", "--no-password", "--exit-on-error", "--single-transaction", "--dbname=orders_copy"},
			wantEnv: envWith(map[string]string{"PGDATABASE": "orders_copy"})},
		{name: "custom clean", f: detect.PostgresCustom, opts: database.RestoreOptions{Clean: true},
			want:    []string{"pg_restore", "--no-password", "--exit-on-error", "--single-transaction", "--clean", "--if-exists", "--dbname=orders"},
			wantEnv: envWith(nil)},
		{name: "custom create connects to the maintenance database", f: detect.PostgresCustom, opts: database.RestoreOptions{Create: true},
			want:    []string{"pg_restore", "--no-password", "--exit-on-error", "--create", "--dbname=postgres"},
			wantEnv: envWith(map[string]string{"PGDATABASE": "postgres"})},
		{name: "one job is fine", f: detect.PostgresCustom, opts: database.RestoreOptions{Jobs: 1},
			want:    []string{"pg_restore", "--no-password", "--exit-on-error", "--single-transaction", "--dbname=orders"},
			wantEnv: envWith(nil)},
		{name: "plain is always one transaction", f: detect.PlainSQL, dump: plainDump,
			want:    []string{"psql", "--no-psqlrc", "--no-password", "--quiet", "--set=ON_ERROR_STOP=1", "--file=-"},
			wantEnv: envWith(nil)},
		{name: "plain into another database", f: detect.PlainSQL, dump: plainDump, opts: database.RestoreOptions{SingleTransaction: true, TargetDB: "scratch"},
			want:    []string{"psql", "--no-psqlrc", "--no-password", "--quiet", "--set=ON_ERROR_STOP=1", "--file=-"},
			wantEnv: envWith(map[string]string{"PGDATABASE": "scratch"})},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dump := tt.dump
			if dump == "" {
				dump = "THE-DUMP"
			}
			f := newFake()
			if err := driver(t, cfg(), f).Restore(context.Background(), tt.opts, strings.NewReader(dump), tt.f); err != nil {
				t.Fatal(err)
			}
			calls := f.all()
			if len(calls) != 2 {
				t.Fatalf("calls = %+v", calls)
			}
			c := calls[1]
			if !reflect.DeepEqual(c.argv, tt.want) {
				t.Errorf("argv = %v\nwant   %v", c.argv, tt.want)
			}
			if !reflect.DeepEqual(c.env, tt.wantEnv) {
				t.Errorf("env = %v\nwant  %v", c.env, tt.wantEnv)
			}
			want := dump
			if tt.f == detect.PlainSQL {
				want = "BEGIN;\n" + dump + "\nCOMMIT;\n"
			}
			if c.stdin != want {
				t.Errorf("stdin = %q: the dump must reach the tool unchanged", c.stdin)
			}
			if c.exec != "bound-16" {
				t.Errorf("ran on %q, want the executor bound to the server major", c.exec)
			}
			// The version probe must connect to the database the restore uses:
			// the target may be the only one that exists on a fresh cluster.
			if got, want := calls[0].env["PGDATABASE"], tt.wantEnv["PGDATABASE"]; got != want {
				t.Errorf("version probe connected to %q, want %q", got, want)
			}
		})
	}
}

func TestRestoreRefusals(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		f    detect.Format
		opts database.RestoreOptions
		want string
	}{
		{name: "parallel restore cannot stream", f: detect.PostgresCustom, opts: database.RestoreOptions{Jobs: 4}, want: "seekable"},
		{name: "jobs on plain", f: detect.PlainSQL, opts: database.RestoreOptions{Jobs: 2}, want: "custom format"},
		{name: "create with a target database", f: detect.PostgresCustom, opts: database.RestoreOptions{Create: true, TargetDB: "x"}, want: "cannot be combined"},
		{name: "clean on plain", f: detect.PlainSQL, opts: database.RestoreOptions{Clean: true}, want: "only apply to the custom format"},
		{name: "create on plain", f: detect.PlainSQL, opts: database.RestoreOptions{Create: true}, want: "only apply to the custom format"},
		{name: "clean with create could drop the wrong database", f: detect.PostgresCustom, opts: database.RestoreOptions{Clean: true, Create: true}, want: "cannot check while streaming"},
		{name: "single transaction on custom", f: detect.PostgresCustom, opts: database.RestoreOptions{SingleTransaction: true}, want: "plain format"},
		{name: "still encrypted", f: detect.Age, want: "decrypt and decompress"},
		{name: "still compressed", f: detect.Gzip, want: "decrypt and decompress"},
		{name: "target looks like a flag", f: detect.PlainSQL, opts: database.RestoreOptions{TargetDB: "--clean"}, want: "must not start with '-'"},
		{name: "target is a connection string", f: detect.PostgresCustom, opts: database.RestoreOptions{TargetDB: "x host=evil"}, want: "connection string"},
		{name: "target is a URI", f: detect.PostgresCustom, opts: database.RestoreOptions{TargetDB: "postgres://evil/x"}, want: "not a connection URI"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := newFake()
			err := driver(t, cfg(), f).Restore(context.Background(), tt.opts, strings.NewReader("x"), tt.f)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want %q", err, tt.want)
			}
			if len(f.all()) != 0 {
				t.Errorf("a refused restore must not run anything, ran %+v", f.all())
			}
		})
	}
}

func TestRestoreErrors(t *testing.T) {
	t.Parallel()

	t.Run("tool failure is returned", func(t *testing.T) {
		t.Parallel()
		f := newFake()
		f.errs["pg_restore"] = errors.New("exit status 1")
		err := driver(t, cfg(), f).Restore(context.Background(), database.RestoreOptions{}, strings.NewReader("x"), detect.PostgresCustom)
		if err == nil || !strings.Contains(err.Error(), "exit status 1") || !strings.Contains(err.Error(), `"orders"`) {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("a plain dump cut off before pg_dump's trailer never reaches a clean end", func(t *testing.T) {
		t.Parallel()
		f := newFake()
		cut := "CREATE TABLE a (x int);\nINSERT INTO a VALUES (1);\n"
		err := driver(t, cfg(), f).Restore(context.Background(), database.RestoreOptions{}, strings.NewReader(cut), detect.PlainSQL)
		if err == nil || !strings.Contains(err.Error(), "completion marker") {
			t.Errorf("err = %v, want the truncation error", err)
		}
	})
	// psql commits only what it is told to: COMMIT follows a complete dump, and nothing else.
	t.Run("a plain restore is wrapped in a transaction that only a whole dump commits", func(t *testing.T) {
		t.Parallel()
		const plainDump = "CREATE TABLE a (x int);\n-- PostgreSQL database dump complete\n"
		f := newFake()
		if err := driver(t, cfg(), f).Restore(context.Background(), database.RestoreOptions{}, strings.NewReader(plainDump), detect.PlainSQL); err != nil {
			t.Fatal(err)
		}
		if got := f.stdin("psql"); got != "BEGIN;\n"+plainDump+"\nCOMMIT;\n" {
			t.Errorf("psql read %q", got)
		}
		for name, r := range map[string]io.Reader{
			"cut off":    strings.NewReader("CREATE TABLE a (x int);\n"),
			"read error": io.MultiReader(strings.NewReader(plainDump), &errReader{errors.New("boom")}),
		} {
			f := newFake()
			if err := driver(t, cfg(), f).Restore(context.Background(), database.RestoreOptions{}, r, detect.PlainSQL); err == nil {
				t.Errorf("%s: no error", name)
			}
			if got := f.stdin("psql"); strings.Contains(got, "COMMIT;") {
				t.Errorf("%s: COMMIT was sent", name)
			}
		}
	})
	t.Run("nil reader", func(t *testing.T) {
		t.Parallel()
		if err := driver(t, cfg(), newFake()).Restore(context.Background(), database.RestoreOptions{}, nil, detect.PlainSQL); err == nil {
			t.Error("want an error")
		}
	})
}

type errReader struct{ err error }

func (e *errReader) Read([]byte) (int, error) { return 0, e.err }

// ---- environment and secrets -------------------------------------------------------------

func TestPasswordsNeverReachArgv(t *testing.T) {
	t.Parallel()

	f := newFake()
	d := driver(t, cfg(), f)
	ctx := context.Background()
	_ = d.Backup(ctx, database.BackupOptions{}, io.Discard)
	_ = d.Restore(ctx, database.RestoreOptions{}, strings.NewReader("x"), detect.PostgresCustom)
	_ = d.Restore(ctx, database.RestoreOptions{}, strings.NewReader("SELECT 1;\n-- PostgreSQL database dump complete\n"), detect.PlainSQL)
	if len(f.all()) < 6 {
		t.Fatalf("only %d calls ran", len(f.all()))
	}
	for _, c := range f.all() {
		for _, a := range c.argv {
			for _, secret := range []string{"s3cr3t-pw", "db.internal", "backup"} {
				if strings.Contains(a, secret) {
					t.Errorf("argv %v holds %q: connection settings and passwords belong in the environment", c.argv, secret)
				}
			}
		}
		if c.env["PGPASSWORD"] != "s3cr3t-pw" {
			t.Errorf("PGPASSWORD missing from env of %v", c.argv)
		}
	}
}

func TestEnvironmentVariants(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		cfg     func(*config.Database)
		want    map[string]string
		wantErr string
	}{
		{name: "passfile instead of a password", cfg: func(c *config.Database) { c.PasswordEnv, c.Passfile = "", "/home/me/.pgpass" },
			want: envWith(map[string]string{"PGPASSWORD": "", "PGPASSFILE": "/home/me/.pgpass"})},
		{name: "no password at all (trust or peer)", cfg: func(c *config.Database) { c.PasswordEnv = "" },
			want: envWith(map[string]string{"PGPASSWORD": ""})},
		{name: "password variable not set", cfg: func(c *config.Database) { c.PasswordEnv = "UNSET_VAR" }, wantErr: "UNSET_VAR"},
		{name: "no host with a local executor uses the default socket", cfg: func(c *config.Database) { c.Host = "" },
			want: envWith(map[string]string{"PGHOST": ""})},
		{name: "no host in a sidecar means the shared network's loopback", cfg: func(c *config.Database) {
			c.Host, c.Executor = "", config.Executor{Type: "docker-sidecar", Container: "pg"}
		}, want: envWith(map[string]string{"PGHOST": "127.0.0.1"})},
		{name: "no host with auto means loopback too", cfg: func(c *config.Database) {
			c.Host, c.Executor = "", config.Executor{Type: "auto", Container: "pg"}
		}, want: envWith(map[string]string{"PGHOST": "127.0.0.1"})},
		{name: "no host with docker-exec uses the container's socket", cfg: func(c *config.Database) {
			c.Host, c.Executor = "", config.Executor{Type: "docker-exec", Container: "pg"}
		}, want: envWith(map[string]string{"PGHOST": ""})},
		{name: "no port, no user", cfg: func(c *config.Database) { c.Port, c.User = 0, "" },
			want: envWith(map[string]string{"PGPORT": "", "PGUSER": ""})},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := cfg()
			tt.cfg(&c)
			f := newFake()
			err := driver(t, c, f).Backup(context.Background(), database.BackupOptions{}, io.Discard)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) || len(f.all()) != 0 {
					t.Errorf("err = %v, calls = %d", err, len(f.all()))
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := f.all()[1].env; !reflect.DeepEqual(got, tt.want) {
				t.Errorf("env = %v\nwant  %v", got, tt.want)
			}
		})
	}
}

func TestNewRejectsHostileDatabaseNames(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"", "-x", "a=b", "postgres://h/d", "postgresql://h/d", "a\nb"} {
		c := cfg()
		c.Database = name
		if _, err := New("x", c, newFake()); err == nil {
			t.Errorf("database name %q should be rejected", name)
		}
	}
	if _, err := New("x", cfg(), nil); err == nil {
		t.Error("a nil executor should be rejected")
	}
}

func TestFactoryAndName(t *testing.T) {
	t.Parallel()

	db, err := Factory("orders-db", cfg(), newFake())
	if err != nil || db.Name() != "orders-db" {
		t.Errorf("db = %v, err = %v", db, err)
	}
}

func TestFormatVersion(t *testing.T) {
	t.Parallel()

	for num, want := range map[int]string{160004: "16.4", 170000: "17.0", 100005: "10.5", 90624: "9.6.24", 90105: "9.1.5"} {
		if got := formatVersion(num); got != want {
			t.Errorf("formatVersion(%d) = %q, want %q", num, got, want)
		}
	}
}

func TestTrailerReader(t *testing.T) {
	t.Parallel()

	const marker = "-- PostgreSQL database dump complete"
	tests := []struct {
		name string
		in   string
		ok   bool
	}{
		{name: "complete", in: "SELECT 1;\n" + marker + "\n\n", ok: true},
		{name: "newer pg_dump adds lines after the marker", in: "\\restrict k\nSELECT 1;\n" + marker + "\n\n\\unrestrict k\n", ok: true},
		{name: "cut inside the marker", in: "SELECT 1;\n" + marker[:20], ok: false},
		{name: "no marker", in: "SELECT 1;\n", ok: false},
		{name: "empty", in: "", ok: false},
		{name: "marker far from the end", in: marker + "\n" + strings.Repeat("x", 3*4096), ok: false},
		{name: "large dump with marker at the end", in: strings.Repeat("INSERT INTO t VALUES (1);\n", 20000) + marker + "\n", ok: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			// One byte at a time, so the marker straddles every chunk boundary.
			got, err := io.ReadAll(database.RequireTrailer(oneByteReader{strings.NewReader(tt.in)}, completeMarker, errTruncatedPlain))
			if tt.ok {
				if err != nil || string(got) != tt.in {
					t.Errorf("err = %v, data intact = %v", err, string(got) == tt.in)
				}
				return
			}
			if !errors.Is(err, errTruncatedPlain) {
				t.Errorf("err = %v, want errTruncatedPlain", err)
			}
		})
	}

	boom := errors.New("storage went away")
	_, err := io.ReadAll(database.RequireTrailer(io.MultiReader(strings.NewReader("abc"), &errReader{boom}), completeMarker, errTruncatedPlain))
	if !errors.Is(err, boom) {
		t.Errorf("a read error must pass through unchanged, got %v", err)
	}
}

type oneByteReader struct{ r io.Reader }

func (o oneByteReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return o.r.Read(p[:1])
}

func TestRestoreErrorNeverNamesTheWrongDatabaseForCreate(t *testing.T) {
	t.Parallel()

	f := newFake()
	f.errs["pg_restore"] = errors.New("exit status 1")
	err := driver(t, cfg(), f).Restore(context.Background(), database.RestoreOptions{Create: true}, strings.NewReader("x"), detect.PostgresCustom)
	if err == nil || strings.Contains(err.Error(), `"orders"`) || !strings.Contains(err.Error(), "stored in the archive") {
		t.Errorf("err = %v: with create the target comes from the archive, not the config", err)
	}
}

func TestPlainDumpOfLargeObjectsIsRefused(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		format, lobs string
		ok           bool
	}{
		{database.FormatPlain, "f", true},
		{database.FormatPlain, "t", false},
		{database.FormatPlain, "", false}, // no answer is not "none"
		{database.FormatCustom, "t", true},
	} {
		f := newFake()
		f.lobs = tt.lobs
		var out bytes.Buffer
		err := driver(t, cfg(), f).Backup(context.Background(), database.BackupOptions{Format: tt.format}, &out)
		if tt.ok != (err == nil) || !tt.ok && (out.Len() != 0 || !strings.Contains(err.Error(), "format custom")) {
			t.Errorf("%s, lobs %q: %v (%d bytes)", tt.format, tt.lobs, err, out.Len())
		}
	}
}
