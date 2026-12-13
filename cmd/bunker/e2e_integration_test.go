//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/YOUR_ORG/bunker/internal/cli"
	"github.com/YOUR_ORG/bunker/internal/pgtest"
	"github.com/YOUR_ORG/bunker/internal/pgtools"
)

// End-to-end tests: the real bunker commands (backup, list, restore) against real
// PostgreSQL servers, versions 14-17, through each executor. BUNKER_TEST_PG_VERSIONS
// (comma separated) narrows the matrix, for example BUNKER_TEST_PG_VERSIONS=16.

func init() {
	// The local executor reads the password from this variable (password_env).
	_ = os.Setenv("BUNKER_IT_PW", pgtest.Password)
}

func versions() []string {
	if v := os.Getenv("BUNKER_TEST_PG_VERSIONS"); v != "" {
		return strings.Split(v, ",")
	}
	return pgtest.Versions
}

const seedSQL = `
create schema app;
create table app.items(id int primary key, name text not null, payload bytea, note text);
insert into app.items select i, 'item-' || i, decode(md5(i::text), 'hex'), 'héllo ✓ ' || i from generate_series(1, 20000) i;
create index items_name on app.items(name);
create view app.recent as select id, name from app.items where id > 19990;
create sequence app.seq;
select setval('app.seq', 4242);
create table app.empty();
`

// fingerprint summarises everything the seed created: row contents (including
// binary and non-ASCII data), the view, the sequence position and the row count.
func fingerprint(t *testing.T, s pgtest.Server, db string) string {
	t.Helper()
	return pgtest.SQL(t, s, db, `
select md5(string_agg(id::text || '|' || name || '|' || encode(payload, 'hex') || '|' || note, ',' order by id))
  || '/views=' || (select count(*) from pg_views where schemaname = 'app')
  || '/seq=' || (select last_value from app.seq)
  || '/rows=' || count(*)
  || '/empty=' || (select count(*) from pg_tables where schemaname = 'app' and tablename = 'empty')
from app.items`)
}

// executorCase is one way for bunker to reach the server.
type executorCase struct {
	name string
	// databaseYAML returns the config lines for database db, or skips the test.
	databaseYAML func(t *testing.T, s pgtest.Server, db string) string
}

func executors() []executorCase {
	return []executorCase{
		{"docker-exec", func(t *testing.T, s pgtest.Server, db string) string {
			return fmt.Sprintf(`
    type: postgres
    database: %s
    user: postgres
    executor: {type: docker-exec, container: %s}`, db, s.ID)
		}},
		{"local", func(t *testing.T, s pgtest.Server, db string) string {
			var major int
			_, _ = fmt.Sscan(s.Version, &major)
			if _, err := pgtools.Find(context.Background(), major, ""); err != nil {
				t.Skipf("no PostgreSQL %d client tools on this host (bunker never installs them; run scripts/install-pg-client.sh %d): %v", major, major, err)
			}
			return fmt.Sprintf(`
    type: postgres
    host: %s
    port: %s
    database: %s
    user: postgres
    password_env: BUNKER_IT_PW
    executor: {type: local}`, s.Host, s.Port, db)
		}},
	}
}

func TestEndToEnd(t *testing.T) {
	t.Parallel()
	for _, v := range versions() {
		t.Run("postgres-"+v, func(t *testing.T) {
			t.Parallel()
			s := pgtest.Start(t, v)
			for _, ex := range executors() {
				t.Run(ex.name, func(t *testing.T) {
					t.Parallel()
					scenario(t, s, ex)
				})
			}
		})
	}
}

type env struct {
	t   *testing.T
	cfg string
	dir string // storage root
}

func (e *env) bunker(args ...string) (int, string, string) {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	return run(ctx, e.cfg, args...)
}

func (e *env) ok(args ...string) map[string]any {
	e.t.Helper()
	code, out, errOut := e.bunker(append(args, "-o", "json")...)
	if code != cli.ExitOK {
		e.t.Fatalf("bunker %s exited %d:\n%s", strings.Join(args, " "), code, errOut)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		e.t.Fatalf("bunker %s: stdout is not a JSON object: %v\n%s", strings.Join(args, " "), err, out)
	}
	return m
}

func scenario(t *testing.T, s pgtest.Server, ex executorCase) {
	db := "it_" + strings.ReplaceAll(ex.name, "-", "_")
	yaml := ex.databaseYAML(t, s, db)
	pgtest.SQL(t, s, "postgres", "create database "+db)
	pgtest.SQL(t, s, db, seedSQL)
	want := fingerprint(t, s, db)
	if !strings.Contains(want, "/views=1/seq=4242/rows=20000/empty=1") {
		t.Fatalf("the seed did not produce the expected data, so comparisons would prove nothing: %s", want)
	}

	dir := t.TempDir()
	e := &env{t: t, dir: dir, cfg: writeFile(t, "config.yaml", fmt.Sprintf(`
databases:
  src:%s
storages:
  disk: {type: local, path: %s}
defaults: {storage: disk, compress: zstd}
`, yaml, dir))}

	// Custom format with zstd, then the same data with plain SQL and gzip.
	custom := e.ok("backup", "--db", "src", "--format", "custom", "--compress", "zstd")
	plain := e.ok("backup", "--db", "src", "--format", "plain", "--compress", "gzip")
	customKey, plainKey := custom["key"].(string), plain["key"].(string)
	if !strings.HasSuffix(customKey, ".dump.zst") || !strings.HasSuffix(plainKey, ".sql.gz") {
		t.Errorf("keys = %q, %q", customKey, plainKey)
	}

	// list: both backups are there with a consistent manifest.
	code, out, errOut := e.bunker("list", "-o", "json")
	var rows []map[string]any
	if code != cli.ExitOK || json.Unmarshal([]byte(out), &rows) != nil || len(rows) != 2 {
		t.Fatalf("list: code %d, stderr %s, stdout %s", code, errOut, out)
	}
	for _, r := range rows {
		if r["status"] != "ok" || r["database"] != "src" {
			t.Errorf("list row = %v", r)
		}
	}

	// verify: real pg_dump output passes every check (format by magic bytes, clean
	// decompression, exact raw size) with no database involved.
	code, out, errOut = e.bunker("verify", "-o", "json")
	var verified []struct {
		Key    string `json:"key"`
		Checks []struct {
			Name   string `json:"check"`
			Status string `json:"status"`
		} `json:"checks"`
	}
	if code != cli.ExitOK || json.Unmarshal([]byte(out), &verified) != nil || len(verified) != 2 {
		t.Fatalf("verify: code %d, stderr %s, stdout %s", code, errOut, out)
	}
	for _, v := range verified {
		passed := map[string]string{}
		for _, c := range v.Checks {
			passed[c.Name] = c.Status
		}
		for _, name := range []string{"manifest", "object", "size", "checksum", "layers", "format", "decompress"} {
			if passed[name] != "ok" {
				t.Errorf("%s: check %s = %q", v.Key, name, passed[name])
			}
		}
	}

	t.Run("custom restore over the original with --clean", func(t *testing.T) {
		pgtest.SQL(t, s, db, "drop schema app cascade")
		r := e.ok("restore", "--db", "src", "--key", customKey, "--clean")
		if r["verified"] != true || r["format"] != "postgres-custom" {
			t.Errorf("result = %v", r)
		}
		if got := fingerprint(t, s, db); got != want {
			t.Errorf("fingerprint after restore = %s, want %s", got, want)
		}
	})

	t.Run("custom restore into another database", func(t *testing.T) {
		target := db + "_copy"
		pgtest.SQL(t, s, "postgres", "create database "+target)
		e.ok("restore", "--db", "src", "--key", customKey, "--target-db", target)
		if got := fingerprint(t, s, target); got != want {
			t.Errorf("fingerprint of the copy = %s, want %s", got, want)
		}
		if got := fingerprint(t, s, db); got != want {
			t.Errorf("the source changed: %s", got)
		}
	})

	t.Run("plain gzip restore into another database", func(t *testing.T) {
		target := db + "_plain"
		pgtest.SQL(t, s, "postgres", "create database "+target)
		r := e.ok("restore", "--db", "src", "--key", plainKey, "--target-db", target)
		if r["format"] != "plain-sql" {
			t.Errorf("result = %v", r)
		}
		if got := fingerprint(t, s, target); got != want {
			t.Errorf("fingerprint of the plain copy = %s, want %s", got, want)
		}
	})

	t.Run("restore from a local file", func(t *testing.T) {
		target := db + "_file"
		pgtest.SQL(t, s, "postgres", "create database "+target)
		e.ok("restore", "--db", "src", "--file", filepath.Join(dir, filepath.FromSlash(customKey)), "--target-db", target)
		if got := fingerprint(t, s, target); got != want {
			t.Errorf("fingerprint = %s, want %s", got, want)
		}
	})

	t.Run("an encrypted backup restores with the identity and not without", func(t *testing.T) {
		idFile := filepath.Join(t.TempDir(), "backup.key")
		kg := e.ok("keygen", "--out", idFile)
		enc := e.ok("backup", "--db", "src", "--format", "custom", "--compress", "zstd", "--recipient", kg["public_key"].(string))
		encKey := enc["key"].(string)
		if enc["encrypted"] != true || !strings.HasSuffix(encKey, ".dump.zst.age") {
			t.Fatalf("result = %v", enc)
		}
		if raw, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(encKey))); err != nil || !bytes.HasPrefix(raw, []byte("age-encryption.org/v1")) || bytes.Contains(raw, []byte("PGDMP")) {
			t.Fatalf("the stored object is not an age stream (err %v)", err)
		}
		target := db + "_enc"
		pgtest.SQL(t, s, "postgres", "create database "+target)
		if code, _, errOut := e.bunker("restore", "--db", "src", "--key", encKey, "--target-db", target); code == cli.ExitOK || !strings.Contains(errOut, "--identity") {
			t.Fatalf("restore without the identity: code %d, stderr %s", code, errOut)
		}
		r := e.ok("restore", "--db", "src", "--key", encKey, "--target-db", target, "--identity", idFile)
		if r["verified"] != true {
			t.Errorf("result = %v", r)
		}
		if got := fingerprint(t, s, target); got != want {
			t.Errorf("fingerprint of the decrypted restore = %s, want %s", got, want)
		}
		if code, _, errOut := e.bunker("verify", "--key", encKey); code != cli.ExitOK {
			t.Errorf("verify of the encrypted backup: code %d, stderr %s", code, errOut)
		}
	})

	t.Run("a tampered backup exits 3 and leaves the database alone", func(t *testing.T) {
		pgtest.SQL(t, s, db, "insert into app.items values (99999, 'marker', null, 'after the backup')")
		marked := fingerprint(t, s, db)
		obj := filepath.Join(dir, filepath.FromSlash(customKey))
		b, err := os.ReadFile(obj)
		if err != nil {
			t.Fatal(err)
		}
		b[len(b)/2] ^= 0xff
		if err := os.WriteFile(obj, b, 0o600); err != nil {
			t.Fatal(err)
		}
		code, stdout, stderr := e.bunker("restore", "--db", "src", "--key", customKey, "--clean")
		if code != cli.ExitVerificationError || stdout != "" || !strings.Contains(stderr, "database was not touched") {
			t.Errorf("code = %d, stdout = %q, stderr = %q", code, stdout, stderr)
		}
		if got := fingerprint(t, s, db); got != marked {
			t.Errorf("the database changed although verification failed: %s", got)
		}
		code, _, _ = e.bunker("list", "-o", "json")
		if code != cli.ExitOK {
			t.Errorf("list code = %d", code)
		}
		if code, _, stderr := e.bunker("verify", "--key", customKey); code != cli.ExitVerificationError || !strings.Contains(stderr, customKey) {
			t.Errorf("verify of the tampered backup: code = %d, stderr = %q", code, stderr)
		}
		if code, _, _ := e.bunker("verify", "--key", plainKey); code != cli.ExitOK {
			t.Errorf("verify of the untouched backup: code = %d", code)
		}
	})
}

// partialHasData reports whether an in-progress object with data exists under dir.
func partialHasData(dir string) bool {
	found := false
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, _ error) error {
		if d != nil && !d.IsDir() && strings.HasSuffix(d.Name(), ".partial") {
			if fi, err := d.Info(); err == nil && fi.Size() > 0 {
				found = true
			}
		}
		return nil
	})
	return found
}

// Ctrl-C in the middle of a dump must stop pg_dump and leave no object behind
// (CLAUDE.md rule 11). Run once, on the newest version.
func TestCancelStopsPgDumpAndLeavesNothing(t *testing.T) {
	t.Parallel()

	vs := versions()
	s := pgtest.Start(t, vs[len(vs)-1])
	pgtest.SQL(t, s, "orders", `create table big as
		select i, md5(i::text) || md5((i * 7)::text) || md5((i * 13)::text) as pad from generate_series(1, 1500000) i`)
	dir := t.TempDir()
	cfg := writeFile(t, "config.yaml", fmt.Sprintf(`
databases:
  src:
    type: postgres
    database: orders
    user: postgres
    executor: {type: docker-exec, container: %s}
storages:
  disk: {type: local, path: %s}
defaults: {storage: disk, compress: zstd}
`, s.ID, dir))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type result struct {
		code   int
		stderr string
	}
	done := make(chan result, 1)
	go func() {
		code, _, stderr := run(ctx, cfg, "backup", "--db", "src")
		done <- result{code, stderr}
	}()

	pgDumpBackends := func() string {
		return pgtest.SQL(t, s, "postgres", "select count(*) from pg_stat_activity where application_name = 'pg_dump'")
	}
	// Cancel as soon as the first bytes of the object reach storage: the dump is
	// then provably in the middle of its stream.
	deadline := time.Now().Add(120 * time.Second)
	for !partialHasData(dir) {
		select {
		case r := <-done:
			t.Fatalf("the backup ended (code %d) before it could be cancelled: make the table bigger\n%s", r.code, r.stderr)
		case <-time.After(2 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatal("no data reached storage")
		}
	}
	cancel() // what Ctrl-C does through signal.NotifyContext in main

	select {
	case r := <-done:
		if r.code == cli.ExitOK {
			t.Errorf("a cancelled backup exited 0:\n%s", r.stderr)
		}
	case <-time.After(60 * time.Second):
		t.Fatal("bunker did not stop after cancellation")
	}
	// The child must be gone, not left running in the container.
	gone := false
	for i := 0; i < 100 && !gone; i++ {
		gone = pgDumpBackends() == "0"
		if !gone {
			time.Sleep(100 * time.Millisecond)
		}
	}
	if !gone {
		t.Error("pg_dump is still running in the container after cancellation")
	}
	var left []string
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, _ error) error {
		if !d.IsDir() {
			left = append(left, p)
		}
		return nil
	})
	if len(left) != 0 {
		t.Errorf("a cancelled backup left %v", left)
	}
}

// The daemon against a real server: scheduled backups land with manifests, retention
// trims them after each run, and a stop in the middle of a dump leaves nothing behind.
func TestDaemonAgainstRealPostgres(t *testing.T) {
	t.Parallel()

	vs := versions()
	s := pgtest.Start(t, vs[len(vs)-1])
	pgtest.SQL(t, s, "orders", `create table big as
		select i, md5(i::text) || md5((i * 7)::text) || md5((i * 13)::text) as pad from generate_series(1, 20000) i`)
	dir := t.TempDir()
	cfg := writeFile(t, "config.yaml", fmt.Sprintf(`
databases:
  src:
    type: postgres
    database: orders
    user: postgres
    executor: {type: docker-exec, container: %s}
storages:
  disk: {type: local, path: %s}
defaults: {storage: disk, compress: zstd}
retention: {keep_last: 1}
schedules:
  - {name: orders-often, cron: "@every 1s", database: src}
`, s.ID, dir))

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	code, stdout, stderr := run(ctx, cfg, "daemon")
	if code != cli.ExitOK || stdout != "" {
		t.Fatalf("daemon exit = %d, stdout = %q\n%s", code, stdout, stderr)
	}
	if strings.Count(stderr, "backup complete") < 2 || !strings.Contains(stderr, "retention applied") {
		t.Fatalf("expected at least two scheduled backups with retention:\n%s", stderr)
	}
	code, out, errOut := run(context.Background(), cfg, "list", "-o", "json")
	var rows []map[string]any
	if code != cli.ExitOK || json.Unmarshal([]byte(out), &rows) != nil {
		t.Fatalf("list exit = %d: %s", code, errOut)
	}
	ok := 0
	for _, r := range rows {
		if r["status"] == "ok" {
			ok++
		}
	}
	if ok != 1 {
		t.Errorf("%d good backups remain, want 1 (keep_last: 1): %v", ok, rows)
	}
	if code, _, errOut := run(context.Background(), cfg, "verify", "--db", "src"); code != cli.ExitOK {
		t.Errorf("verify exit = %d:\n%s", code, errOut)
	}
}

// Stopping the daemon during a dump kills pg_dump and leaves no object (rule 11).
func TestDaemonStopMidDumpLeavesNothing(t *testing.T) {
	t.Parallel()

	vs := versions()
	s := pgtest.Start(t, vs[len(vs)-1])
	pgtest.SQL(t, s, "orders", `create table big as
		select i, md5(i::text) || md5((i * 7)::text) || md5((i * 13)::text) as pad from generate_series(1, 1500000) i`)
	dir := t.TempDir()
	cfg := writeFile(t, "config.yaml", fmt.Sprintf(`
databases:
  src:
    type: postgres
    database: orders
    user: postgres
    executor: {type: docker-exec, container: %s}
storages:
  disk: {type: local, path: %s}
defaults: {storage: disk, compress: zstd}
schedules:
  - {name: orders-often, cron: "@every 1s", database: src}
`, s.ID, dir))

	// Long enough for the first tick and part of the dump, far too short to finish it.
	ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancel()
	code, _, stderr := run(ctx, cfg, "daemon")
	if code != cli.ExitOK {
		t.Fatalf("daemon exit = %d\n%s", code, stderr)
	}
	if !strings.Contains(stderr, "scheduled run starting") {
		t.Fatalf("the backup never started, so the test proves nothing:\n%s", stderr)
	}
	var left []string
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			left = append(left, p)
		}
		return nil
	})
	if len(left) != 0 {
		t.Errorf("files left behind after the stop: %v", left)
	}
}

// While the daemon is dumping, a manual `bunker backup` of the same database exits 4
// and writes nothing; once the daemon is gone the same command succeeds.
func TestManualBackupExitsFourWhileDaemonDumps(t *testing.T) {
	t.Parallel()

	vs := versions()
	s := pgtest.Start(t, vs[len(vs)-1])
	pgtest.SQL(t, s, "orders", `create table big as
		select i, md5(i::text) || md5((i * 7)::text) || md5((i * 13)::text) as pad from generate_series(1, 1500000) i`)
	dir := t.TempDir()
	cfg := writeFile(t, "config.yaml", fmt.Sprintf(`
databases:
  src:
    type: postgres
    database: orders
    user: postgres
    executor: {type: docker-exec, container: %s}
storages:
  disk: {type: local, path: %s}
defaults: {storage: disk, compress: zstd}
schedules:
  - {name: orders-often, cron: "@every 1s", database: src}
`, s.ID, dir))

	dctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _, _, _ = run(dctx, cfg, "daemon") }()

	deadline := time.Now().Add(20 * time.Second)
	sawFour := false
	for time.Now().Before(deadline) && !sawFour {
		time.Sleep(300 * time.Millisecond)
		code, stdout, stderr := run(context.Background(), cfg, "backup", "--db", "src", "-o", "json")
		switch code {
		case cli.ExitLockHeld:
			sawFour = true
			if stdout != "" || !strings.Contains(stderr, "holds the lock") {
				t.Errorf("a refused backup printed stdout %q / stderr %q", stdout, stderr)
			}
		case cli.ExitOK:
			// The manual run got in between two daemon ticks; its lock now blocks the
			// daemon's tick instead. Keep trying until the daemon's dump is the one running.
		default:
			t.Fatalf("manual backup exit = %d\n%s", code, stderr)
		}
	}
	cancel()
	<-done
	if !sawFour {
		t.Error("no manual backup was ever refused while the daemon was dumping")
	}
	if code, _, stderr := run(context.Background(), cfg, "backup", "--db", "src"); code != cli.ExitOK {
		t.Errorf("backup after the daemon stopped: exit = %d\n%s", code, stderr)
	}
}
