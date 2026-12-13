//go:build integration

package postgres_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/database"
	"github.com/YOUR_ORG/bunker/internal/database/postgres"
	"github.com/YOUR_ORG/bunker/internal/detect"
	"github.com/YOUR_ORG/bunker/internal/executor"
	"github.com/YOUR_ORG/bunker/internal/executor/auto"
	"github.com/YOUR_ORG/bunker/internal/executor/dockerexec"
	"github.com/YOUR_ORG/bunker/internal/executor/dockersidecar"
	"github.com/YOUR_ORG/bunker/internal/executor/local"
	"github.com/YOUR_ORG/bunker/internal/pgtest"
	"github.com/YOUR_ORG/bunker/internal/pgtools"
)

// Real PostgreSQL in a container (testcontainers-go), driven through every
// executor. The server version is 16 unless BUNKER_TEST_PG_VERSION says
// otherwise; the full 14-17 matrix is a separate roadmap item.

const password = pgtest.Password

func pgVersion() string {
	if v := os.Getenv("BUNKER_TEST_PG_VERSION"); v != "" {
		return v
	}
	return "16"
}

type server struct {
	id   string // container ID
	host string
	port string
}

func startServer(t *testing.T) server {
	t.Helper()
	s := pgtest.Start(t, pgVersion())
	return server{id: s.ID, host: s.Host, port: s.Port}
}

// target is one way of reaching the server.
type target struct {
	name string
	// make returns the database config and executor, or skips.
	make func(t *testing.T, s server) (config.Database, executor.Executor)
}

func targets() []target {
	return []target{
		{"docker-exec", func(t *testing.T, s server) (config.Database, executor.Executor) {
			cfg := config.Executor{Type: "docker-exec", Container: s.id}
			e, err := dockerexec.New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			// No host: the tools talk to the container's own socket (trust auth).
			return config.Database{Type: "postgres", Database: "orders", User: "postgres", Format: "custom", Executor: cfg}, e
		}},
		{"docker-sidecar", func(t *testing.T, s server) (config.Database, executor.Executor) {
			cfg := config.Executor{Type: "docker-sidecar", Container: s.id}
			e, err := dockersidecar.New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			// No host: the sidecar shares the container's network, so 127.0.0.1.
			return config.Database{Type: "postgres", Database: "orders", User: "postgres", Port: 5432,
				PasswordEnv: "BUNKER_IT_PW", Format: "custom", Executor: cfg}, e
		}},
		{"local", func(t *testing.T, s server) (config.Database, executor.Executor) {
			if _, err := pgtools.Find(context.Background(), 0, ""); err != nil {
				t.Skipf("no PostgreSQL client tools on this host (install with scripts/install-pg-client.sh): %v", err)
			}
			cfg := config.Executor{Type: "local"}
			e, err := auto.New(cfg, auto.Deps{Local: local.New(), Name: "local"})
			if err != nil {
				t.Fatal(err)
			}
			var port int
			if _, err := fmt.Sscan(s.port, &port); err != nil {
				t.Fatal(err)
			}
			return config.Database{Type: "postgres", Host: s.host, Port: port, Database: "orders", User: "postgres",
				PasswordEnv: "BUNKER_IT_PW", Format: "custom", Executor: cfg}, e
		}},
	}
}

// sql runs a statement against db inside the server container.
func sql(t *testing.T, s server, db, stmt string) string {
	t.Helper()
	return pgtest.SQL(t, pgtest.Server{ID: s.id, Host: s.host, Port: s.port}, db, stmt)
}

const checksum = "SELECT count(*) || ':' || sum(id) || ':' || min(note) || ':' || max(note) FROM items"

func seed(t *testing.T, s server) string {
	t.Helper()
	sql(t, s, "orders", "CREATE TABLE items (id int PRIMARY KEY, note text)")
	sql(t, s, "orders", "INSERT INTO items SELECT g, 'note ' || g FROM generate_series(1, 5000) g")
	return sql(t, s, "orders", checksum)
}

func TestRoundTrip(t *testing.T) {
	s := startServer(t)
	want := seed(t, s)
	t.Setenv("BUNKER_IT_PW", password)

	for _, tg := range targets() {
		t.Run(tg.name, func(t *testing.T) {
			cfg, exec := tg.make(t, s)
			db, err := postgres.New("orders-db", cfg, exec)
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()

			v, err := db.Version(ctx)
			if err != nil || !strings.HasPrefix(v, pgVersion()+".") {
				t.Fatalf("Version = %q, %v; want %s.x", v, err, pgVersion())
			}

			for _, format := range []string{"custom", "plain"} {
				for _, gz := range []bool{false, true} {
					name := fmt.Sprintf("%s/gzip=%v", format, gz)
					t.Run(name, func(t *testing.T) {
						var dump bytes.Buffer
						var w io.Writer = &dump
						var zw *gzip.Writer
						if gz {
							zw = gzip.NewWriter(&dump)
							w = zw
						}
						opts := database.BackupOptions{Format: format, Compressed: gz}
						if err := db.Backup(ctx, opts, w); err != nil {
							t.Fatalf("Backup: %v", err)
						}
						if zw != nil {
							if err := zw.Close(); err != nil {
								t.Fatal(err)
							}
						}

						var r io.Reader = &dump
						if gz {
							zr, err := gzip.NewReader(&dump)
							if err != nil {
								t.Fatal(err)
							}
							r = zr
						}
						br := bytes.NewBuffer(nil)
						if _, err := io.Copy(br, r); err != nil {
							t.Fatal(err)
						}
						f := detect.PlainSQL
						if format == "custom" {
							f = detect.PostgresCustom
							if !strings.HasPrefix(br.String(), detect.MagicPostgresCustom) {
								t.Fatalf("custom dump does not start with %q", detect.MagicPostgresCustom)
							}
						} else if strings.HasPrefix(br.String(), detect.MagicPostgresCustom) {
							t.Fatal("plain dump looks like a custom archive")
						}

						dst := strings.NewReplacer("/", "_", "=", "_").Replace("dst_" + tg.name + "_" + name)
						dst = strings.ReplaceAll(dst, "-", "_")
						sql(t, s, "postgres", `CREATE DATABASE "`+dst+`"`)
						if err := db.Restore(ctx, database.RestoreOptions{TargetDB: dst}, br, f); err != nil {
							t.Fatalf("Restore: %v", err)
						}
						if got := sql(t, s, dst, checksum); got != want {
							t.Errorf("restored data = %s, want %s", got, want)
						}
					})
				}
			}
		})
	}
}

// --create restores the database named in the archive. --clean with it is
// refused (it would drop whatever database the archive names), so the way to
// replace a database is to drop it, then restore with --create.
func TestRestoreCreate(t *testing.T) {
	s := startServer(t)
	want := seed(t, s)
	t.Setenv("BUNKER_IT_PW", password)
	cfg, exec := targets()[0].make(t, s)
	db, err := postgres.New("orders-db", cfg, exec)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	var dump bytes.Buffer
	if err := db.Backup(ctx, database.BackupOptions{Format: "custom"}, &dump); err != nil {
		t.Fatal(err)
	}
	// Creating over an existing database fails and changes nothing.
	sql(t, s, "orders", "DELETE FROM items WHERE id > 10")
	if err := db.Restore(ctx, database.RestoreOptions{Create: true}, bytes.NewReader(dump.Bytes()), detect.PostgresCustom); err == nil {
		t.Error("--create over an existing database should fail")
	}
	if got := sql(t, s, "orders", "SELECT count(*) FROM items"); got != "10" {
		t.Errorf("the failed restore changed the database: %s rows", got)
	}
	if err := db.Restore(ctx, database.RestoreOptions{Clean: true, Create: true}, bytes.NewReader(dump.Bytes()), detect.PostgresCustom); err == nil {
		t.Error("--clean with --create must be refused")
	}

	sql(t, s, "postgres", "DROP DATABASE orders")
	// On a fresh cluster the configured database does not exist yet: the
	// version probe must connect to the maintenance database.
	if err := db.Restore(ctx, database.RestoreOptions{Create: true}, &dump, detect.PostgresCustom); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if got := sql(t, s, "orders", checksum); got != want {
		t.Errorf("data after --create = %s, want %s", got, want)
	}
}

// A damaged or truncated dump must fail the restore, never look successful.
func TestBrokenDumpsFail(t *testing.T) {
	s := startServer(t)
	seed(t, s)
	t.Setenv("BUNKER_IT_PW", password)
	cfg, exec := targets()[0].make(t, s)
	db, err := postgres.New("orders-db", cfg, exec)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	var custom bytes.Buffer
	if err := db.Backup(ctx, database.BackupOptions{Format: "custom"}, &custom); err != nil {
		t.Fatal(err)
	}

	t.Run("truncated custom archive", func(t *testing.T) {
		sql(t, s, "postgres", "CREATE DATABASE trunc")
		cut := custom.Bytes()[:custom.Len()/2]
		if err := db.Restore(ctx, database.RestoreOptions{TargetDB: "trunc"}, bytes.NewReader(cut), detect.PostgresCustom); err == nil {
			t.Error("a truncated archive restored without error")
		}
	})
	t.Run("plain SQL with an error stops", func(t *testing.T) {
		sql(t, s, "postgres", "CREATE DATABASE broken")
		bad := "CREATE TABLE a (x int);\nTHIS IS NOT SQL;\nCREATE TABLE b (x int);\n"
		if err := db.Restore(ctx, database.RestoreOptions{TargetDB: "broken"}, strings.NewReader(bad), detect.PlainSQL); err == nil {
			t.Error("a failing statement did not fail the restore")
		}
		if got := sql(t, s, "broken", "SELECT count(*) FROM pg_tables WHERE tablename = 'b'"); got != "0" {
			t.Errorf("statements after the error still ran (b exists: %s)", got)
		}
	})
	t.Run("truncated plain dump rolls back", func(t *testing.T) {
		var plain bytes.Buffer
		if err := db.Backup(ctx, database.BackupOptions{Format: "plain"}, &plain); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(plain.String(), "-- PostgreSQL database dump complete") {
			t.Fatal("this pg_dump does not write the completion marker the driver relies on")
		}
		sql(t, s, "postgres", "CREATE DATABASE plaincut")
		cut := plain.Bytes()[:plain.Len()-200] // clean end of stream, but before the trailer
		if err := db.Restore(ctx, database.RestoreOptions{TargetDB: "plaincut"}, bytes.NewReader(cut), detect.PlainSQL); err == nil {
			t.Error("a plain dump without its trailer restored without error")
		}
		if got := sql(t, s, "plaincut", "SELECT count(*) FROM pg_tables WHERE tablename = 'items'"); got != "0" {
			t.Errorf("the failed restore left tables behind (items: %s): it must be all or nothing", got)
		}
	})
	// Cancelling closes the command's input, which psql reads as the normal end of
	// the script: it must still not commit what it got so far.
	t.Run("cancelled or failing plain restore commits nothing", func(t *testing.T) {
		const half = "CREATE TABLE half (x int);\nINSERT INTO half VALUES (1);\n"
		for name, fail := range map[string]bool{"cancelled": false, "failed_input": true} {
			sql(t, s, "postgres", "CREATE DATABASE "+name)
			cctx, cancel := context.WithCancel(ctx)
			defer cancel()
			pr, pw := io.Pipe()
			go func() {
				_, _ = io.WriteString(pw, half)
				time.Sleep(3 * time.Second) // let psql run what it has
				if fail {
					_ = pw.CloseWithError(errors.New("storage read failed"))
					return
				}
				cancel()
				_ = pw.CloseWithError(context.Canceled)
			}()
			if err := db.Restore(cctx, database.RestoreOptions{TargetDB: name}, pr, detect.PlainSQL); err == nil {
				t.Errorf("%s: no error", name)
			}
			time.Sleep(2 * time.Second)
			if got := sql(t, s, name, "SELECT count(*) FROM pg_tables WHERE tablename = 'half'"); got != "0" {
				t.Errorf("%s: the partial restore was committed", name)
			}
		}
	})
	t.Run("a failed custom restore is all or nothing", func(t *testing.T) {
		sql(t, s, "postgres", "CREATE DATABASE allornothing")
		sql(t, s, "allornothing", "CREATE TABLE keep (x int); INSERT INTO keep VALUES (1)")
		// Restoring over existing objects with --clean must not leave the
		// database half dropped when the archive is damaged.
		cut := custom.Bytes()[:custom.Len()*3/4]
		_ = db.Restore(ctx, database.RestoreOptions{TargetDB: "allornothing", Clean: true}, bytes.NewReader(cut), detect.PostgresCustom)
		if got := sql(t, s, "allornothing", "SELECT count(*) FROM keep"); got != "1" {
			t.Errorf("a failed --clean restore changed existing data: %s", got)
		}
	})
	t.Run("read error mid-stream", func(t *testing.T) {
		sql(t, s, "postgres", "CREATE DATABASE midstream")
		r := io.MultiReader(bytes.NewReader(custom.Bytes()[:200]), failingReader{})
		if err := db.Restore(ctx, database.RestoreOptions{TargetDB: "midstream"}, r, detect.PostgresCustom); err == nil {
			t.Error("a stream that failed mid-way restored without error")
		}
	})
	t.Run("failed login does not leak the password", func(t *testing.T) {
		// The official image trusts 127.0.0.1, so a wrong password would be
		// accepted; a role that does not exist is refused whatever the password.
		cfg, exec := targets()[1].make(t, s)
		cfg.User = "no_such_role"
		bad, err := postgres.New("orders-db", cfg, exec)
		if err != nil {
			t.Fatal(err)
		}
		err = bad.Backup(ctx, database.BackupOptions{}, io.Discard)
		if err == nil {
			t.Fatal("backup as a nonexistent role succeeded")
		}
		if !strings.Contains(err.Error(), "no_such_role") || strings.Contains(err.Error(), password) {
			t.Errorf("want an error naming the role and not the password, got: %v", err)
		}
	})
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, fmt.Errorf("storage went away") }
