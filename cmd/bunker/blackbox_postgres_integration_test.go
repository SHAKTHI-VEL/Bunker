//go:build integration

package main

// Every feature through the binary against PostgreSQL 16, with local, S3
// (SeaweedFS) and SFTP (OpenSSH) storage.

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/YOUR_ORG/bunker/internal/pgtest"
)

type pgEnv struct {
	s        pgtest.Server
	s3url    string
	s3       *awss3.Client
	sftp     bbServer
	hosts    string // known_hosts line
	database string // YAML for the usual database entries
	storages string
}

func (e *pgEnv) sql(t *testing.T, db, q string) string { t.Helper(); return pgtest.SQL(t, e.s, db, q) }

// yaml is a config with databases orders (source "orders"), stores disk, s3 and
// sftp, and whatever extra is given.
func (e *pgEnv) yaml(extra string) string { return e.database + e.storages + extra }

func (e *pgEnv) new(t *testing.T, extra string) *bb {
	t.Helper()
	b := bbNew(t, e.yaml(extra))
	if err := os.WriteFile(filepath.Join(b.dir, "known_hosts"), []byte(e.hosts), 0o600); err != nil {
		t.Fatal(err)
	}
	return b
}

// freshDB creates an empty database that is dropped when the test ends.
func (e *pgEnv) freshDB(t *testing.T, name string) string {
	t.Helper()
	e.sql(t, "postgres", `create database "`+name+`"`)
	t.Cleanup(func() { _, _ = pgtest.TrySQL(e.s, "postgres", `drop database if exists "`+name+`" with (force)`) })
	return name
}

const bbDB = `    %s: {type: postgres, database: "%s", user: postgres, executor: {type: docker-exec, container: %s}}
`

func startPG(t *testing.T) *pgEnv {
	t.Helper()
	e := &pgEnv{s: pgtest.Start(t, "16")}
	e.s3url, e.s3, _ = bbS3(t)
	e.sftp, e.hosts = bbSFTP(t)
	e.database = "databases:\n" + fmt.Sprintf(bbDB, "orders", "orders", e.s.ID)
	e.storages = `storages:
  disk: {type: local, path: "{root}"}
  s3: {type: s3, bucket: backups, endpoint: "` + e.s3url + `"}
  sftp: {type: sftp, host: ` + e.sftp.host + `, port: ` + e.sftp.port + `, user: bunker, path: upload, password_env: SFTPPW, known_hosts: "{dir}/known_hosts"}
defaults: {storage: disk}
lock_dir: "{locks}"
`
	e.sql(t, "orders", seedSQL)
	return e
}

func TestBlackBoxPostgres(t *testing.T) {
	e := startPG(t)
	t.Run("roundtrip", func(t *testing.T) { pgRoundTrips(t, e) })
	t.Run("restore", func(t *testing.T) { pgRestore(t, e) })
	t.Run("integrity", func(t *testing.T) { pgIntegrity(t, e) })
	t.Run("keys", func(t *testing.T) { pgKeys(t, e) })
	t.Run("list", func(t *testing.T) { pgListAndPrune(t, e) })
	t.Run("errors", func(t *testing.T) { pgErrors(t, e) })
	t.Run("large", func(t *testing.T) { pgLargeAndSignals(t, e) })
	t.Run("daemon", func(t *testing.T) { pgDaemon(t, e) })
}

// RT: every format, compressor, encryption setting and storage.
func pgRoundTrips(t *testing.T, e *pgEnv) {
	want := fingerprint(t, e.s, "orders")
	n := 0
	for _, storage := range []string{"disk", "s3", "sftp"} {
		for _, format := range []string{"custom", "plain"} {
			for _, compression := range []string{"none", "gzip", "zstd"} {
				for _, encrypted := range []bool{false, true} {
					n++
					id := fmt.Sprintf("RT-%02d %s %s %s encrypted=%v", n, storage, format, compression, encrypted)
					target := fmt.Sprintf("rt_%d", n)
					t.Run(id, func(t *testing.T) {
						b := e.new(t, "")
						key := filepath.Join(b.dir, "age.key")
						args := []string{"--db", "orders", "--storage", storage, "--format", format, "--compress", compression}
						if encrypted {
							out := b.ok("keygen", "--out", key, "-o", "json").out
							var k map[string]any
							b.decode(out, &k)
							args = append(args, "--recipient", fmt.Sprint(k["public_key"]))
						}
						res := b.backup(args...)
						if res.Encrypted != encrypted {
							t.Fatalf("encrypted = %v", res.Encrypted)
						}
						b.ok("verify", "--storage", storage, "--key", res.Key)
						e.freshDB(t, target)
						restore := []string{"restore", "--db", "orders", "--storage", storage, "--key", res.Key, "--target-db", target}
						if encrypted {
							restore = append(restore, "--identity", key)
						}
						b.ok(restore...)
						if got := fingerprint(t, e.s, target); got != want {
							t.Errorf("restored %s, want %s", got, want)
						}
					})
				}
			}
		}
	}
}

func pgRestore(t *testing.T, e *pgEnv) {
	want := fingerprint(t, e.s, "orders")

	t.Run("RST-01 over existing objects without --clean fails and changes nothing", func(t *testing.T) {
		b := e.new(t, "")
		key := b.backup("--db", "orders").Key
		db := e.freshDB(t, "rst1")
		e.sql(t, db, "create schema app; create table app.items(id int)")
		b.fails(1, "already exists", "restore", "--db", "orders", "--key", key, "--target-db", db)
		if got := e.sql(t, db, "select count(*) from information_schema.tables where table_schema='app'"); got != "1" {
			t.Errorf("a failed restore left %s tables", got)
		}
		t.Run("RST-02 --clean replaces them", func(t *testing.T) {
			e.sql(t, db, "drop schema app cascade")
			b.ok("restore", "--db", "orders", "--key", key, "--target-db", db)
			e.sql(t, db, "delete from app.items where id < 100")
			b.ok("restore", "--db", "orders", "--key", key, "--target-db", db, "--clean")
			if got := fingerprint(t, e.s, db); got != want {
				t.Errorf("after --clean: %s", got)
			}
		})
	})
	t.Run("RST-03 target database that does not exist", func(t *testing.T) {
		b := e.new(t, "")
		key := b.backup("--db", "orders").Key
		b.fails(1, "no_such_db", "restore", "--db", "orders", "--key", key, "--target-db", "no_such_db")
	})
	t.Run("RST-04 --create makes the database named in the archive", func(t *testing.T) {
		src := e.freshDB(t, "rst_create")
		e.sql(t, src, "create table t as select generate_series(1,10) x")
		b := e.new(t, "")
		b.config("databases:\n" + fmt.Sprintf(bbDB, "src", src, e.s.ID) + e.storages)
		key := b.backup("--db", "src").Key
		e.sql(t, "postgres", `drop database "`+src+`"`)
		b.ok("restore", "--db", "src", "--key", key, "--create")
		if got := e.sql(t, src, "select count(*) from t"); got != "10" {
			t.Errorf("rows = %s", got)
		}
		b.fails(1, "", "restore", "--db", "src", "--key", key, "--create", "--target-db", "other")
		b.fails(1, "", "restore", "--db", "src", "--key", key, "--create", "--clean")
	})
	t.Run("RST-05 flags that do not fit the format", func(t *testing.T) {
		b := e.new(t, "")
		plain := b.backup("--db", "orders", "--format", "plain").Key
		custom := b.backup("--db", "orders").Key
		for _, args := range [][]string{{"--key", plain, "--clean"}, {"--key", plain, "--create"}, {"--key", custom, "--jobs", "4"}} {
			if r := b.run(append([]string{"restore", "--db", "orders"}, args...)...); r.code == 0 {
				t.Errorf("%v accepted", args)
			}
		}
		if got := fingerprint(t, e.s, "orders"); got != want {
			t.Errorf("a refused restore changed the source: %s", got)
		}
	})
	t.Run("RST-06 another database's backup is refused unless allowed", func(t *testing.T) {
		other := e.freshDB(t, "rst_other")
		b := e.new(t, "")
		b.config("databases:\n" + fmt.Sprintf(bbDB, "orders", "orders", e.s.ID) + fmt.Sprintf(bbDB, "other", other, e.s.ID) + e.storages)
		key := b.backup("--db", "orders").Key
		b.fails(1, "--allow-database-mismatch", "restore", "--db", "other", "--key", key)
		b.ok("restore", "--db", "other", "--key", key, "--allow-database-mismatch")
		if got := fingerprint(t, e.s, other); got != want {
			t.Errorf("%s", got)
		}
	})
	t.Run("RST-07 empty database", func(t *testing.T) {
		src, dst := e.freshDB(t, "rst_empty"), e.freshDB(t, "rst_empty_copy")
		b := e.new(t, "")
		b.config("databases:\n" + fmt.Sprintf(bbDB, "empty", src, e.s.ID) + e.storages)
		for _, format := range []string{"custom", "plain"} {
			b.ok("restore", "--db", "empty", "--key", b.backup("--db", "empty", "--format", format).Key, "--target-db", dst)
		}
	})
	t.Run("RST-08 awkward names, large objects and odd values", func(t *testing.T) {
		src, dst := e.freshDB(t, "Ordérs db-1"), e.freshDB(t, "rst_odd_copy")
		e.sql(t, src, `create schema "Sch ema"; create table "Sch ema"."ta'ble" ("select" text, n numeric, j jsonb, a int[], t timestamptz);
			insert into "Sch ema"."ta'ble" values (E'line1\nline2\t\\. ; -- COMMIT;', 'NaN', '{"k":"✓"}', '{1,NULL}', 'infinity'), (NULL, NULL, NULL, '{}', NULL);
			select lo_from_bytea(9999, '\x00ff0a0d')`)
		b := e.new(t, "")
		b.config("databases:\n" + fmt.Sprintf(bbDB, "odd", src, e.s.ID) + e.storages)
		b.fails(1, "large objects", "backup", "--db", "odd", "--format", "plain")
		if f := b.files(); len(f) != 0 {
			t.Errorf("a refused backup left %v", f)
		}
		b.ok("restore", "--db", "odd", "--key", b.backup("--db", "odd").Key, "--target-db", dst)
		const q = `select md5(string_agg(x::text, ',' order by x::text)) || encode(lo_get(9999), 'hex') from "Sch ema"."ta'ble" x`
		if got, w := e.sql(t, dst, q), e.sql(t, src, q); got != w {
			t.Errorf("restored %s, want %s", got, w)
		}
	})
	t.Run("RST-09 docker-sidecar and auto executors", func(t *testing.T) {
		for _, executor := range []string{"docker-sidecar", "auto"} {
			b := e.new(t, "")
			b.config(fmt.Sprintf("databases:\n  orders: {type: postgres, database: orders, user: postgres, password_env: PW, executor: {type: %s, container: %s}}\n", executor, e.s.ID) + e.storages)
			db := e.freshDB(t, "rst_"+strings.ReplaceAll(executor, "-", "_"))
			b.ok("restore", "--db", "orders", "--key", b.backup("--db", "orders").Key, "--target-db", db)
			if got := fingerprint(t, e.s, db); got != want {
				t.Errorf("%s: %s", executor, got)
			}
		}
		out, err := exec.CommandContext(context.Background(), "docker", "ps", "-a", "--filter", "ancestor=postgres:16", "--format", "{{.Names}} {{.Labels}}").Output()
		if err != nil || strings.Contains(string(out), "bunker.sidecar") {
			t.Errorf("sidecars left behind: %s %v", out, err)
		}
	})
}

// INT: a damaged backup is exit 3 for verify and restore, and the target is not touched.
func pgIntegrity(t *testing.T, e *pgEnv) {
	damage := []struct {
		id, name string
		apply    func(b *bb, k bbBackup)
	}{
		{"INT-01", "one flipped byte", func(b *bb, k bbBackup) {
			d := b.read(k.Key)
			d[len(d)/2] ^= 1
			b.write(k.Key, d)
		}},
		{"INT-02", "truncated object", func(b *bb, k bbBackup) { d := b.read(k.Key); b.write(k.Key, d[:len(d)/2]) }},
		{"INT-03", "bytes appended", func(b *bb, k bbBackup) { b.write(k.Key, append(b.read(k.Key), 'x')) }},
		{"INT-04", "empty object", func(b *bb, k bbBackup) { b.write(k.Key, nil) }},
		{"INT-05", "manifest removed", func(b *bb, k bbBackup) { _ = os.Remove(filepath.Join(b.root, k.ManifestKey)) }},
		{"INT-06", "manifest is garbage", func(b *bb, k bbBackup) { b.write(k.ManifestKey, []byte("{not json")) }},
		{"INT-07", "manifest of another backup", func(b *bb, k bbBackup) {
			other := b.backup("--db", "orders")
			b.write(k.ManifestKey, b.read(other.ManifestKey))
		}},
	}
	for _, c := range damage {
		t.Run(c.id+" "+c.name, func(t *testing.T) {
			b := e.new(t, "")
			k := b.backup("--db", "orders", "--compress", "zstd")
			db := e.freshDB(t, "int_"+strings.ToLower(c.id[4:]))
			e.sql(t, db, "create table marker(x int)")
			c.apply(b, k)
			b.fails(3, "", "verify", "--key", k.Key)
			b.fails(3, "", "restore", "--db", "orders", "--key", k.Key, "--target-db", db)
			if got := e.sql(t, db, "select count(*) from information_schema.tables where table_schema in ('public','app')"); got != "1" {
				t.Errorf("target touched: %s tables", got)
			}
			for _, row := range b.list() {
				if row.Key == k.Key && c.id != "INT-01" && row.Status == "ok" {
					t.Errorf("list calls the damaged backup ok")
				}
			}
		})
	}
	t.Run("INT-08 deleted object", func(t *testing.T) {
		b := e.new(t, "")
		k := b.backup("--db", "orders")
		_ = os.Remove(filepath.Join(b.root, k.Key))
		b.fails(3, "", "verify")
		if r := b.run("restore", "--db", "orders", "--key", k.Key); r.code == 0 {
			t.Error("restored a missing object")
		}
	})
	t.Run("INT-09 verify of an empty storage", func(t *testing.T) { e.new(t, "").ok("verify") })
	t.Run("INT-10 restore from a local file", func(t *testing.T) {
		b := e.new(t, "")
		k := b.backup("--db", "orders", "--compress", "gzip", "--format", "plain")
		file := filepath.Join(b.dir, "copy-with-no-useful.extension")
		data := b.read(k.Key)
		if err := os.WriteFile(file, data, 0o600); err != nil {
			t.Fatal(err)
		}
		db := e.freshDB(t, "int_file")
		restore := []string{"restore", "--db", "orders", "--file", file, "--target-db", db}
		b.fails(3, "", restore...)
		b.fails(3, "", append(restore, "--sha256", strings.Repeat("0", 64))...)
		var m struct {
			SHA256 string `json:"sha256"`
		}
		if err := json.Unmarshal(b.read(k.ManifestKey), &m); err != nil {
			t.Fatal(err)
		}
		b.ok(append(restore, "--sha256", m.SHA256)...)
		if got, want := fingerprint(t, e.s, db), fingerprint(t, e.s, "orders"); got != want {
			t.Errorf("%s", got)
		}
	})
	t.Run("INT-11 truncated dump with --insecure-skip-verify rolls back", func(t *testing.T) {
		for _, format := range []string{"plain", "custom"} {
			b := e.new(t, "")
			k := b.backup("--db", "orders", "--compress", "none", "--format", format)
			file := filepath.Join(b.dir, "cut")
			data := b.read(k.Key)
			if err := os.WriteFile(file, data[:len(data)-len(data)/4], 0o600); err != nil {
				t.Fatal(err)
			}
			db := e.freshDB(t, "int_cut_"+format)
			if r := b.run("restore", "--db", "orders", "--file", file, "--target-db", db, "--insecure-skip-verify"); r.code == 0 {
				t.Errorf("%s: a truncated dump restored", format)
			}
			if got := e.sql(t, db, "select count(*) from pg_tables where schemaname='app'"); got != "0" {
				t.Errorf("%s: %s tables left behind", format, got)
			}
		}
	})
	t.Run("INT-12 random bytes restored with --insecure-skip-verify", func(t *testing.T) {
		b := e.new(t, "")
		file := filepath.Join(b.dir, "junk")
		for _, junk := range [][]byte{nil, {0x1f, 0x8b, 1, 2}, {0x28, 0xb5, 0x2f, 0xfd, 9}, []byte("PGDMPjunk"), bytes.Repeat([]byte{0xfe, 0}, 4096)} {
			if err := os.WriteFile(file, junk, 0o600); err != nil {
				t.Fatal(err)
			}
			if r := b.run("restore", "--db", "orders", "--file", file, "--insecure-skip-verify"); r.code == 0 || strings.Contains(r.errOut, "panic") {
				t.Errorf("%.8q: exit %d %s", junk, r.code, r.errOut)
			}
		}
	})
}

// ENC and SIG.
func pgKeys(t *testing.T, e *pgEnv) {
	keygen := func(t *testing.T, b *bb, kind, name string) (path, public string) {
		t.Helper()
		path = filepath.Join(b.dir, name)
		var k map[string]any
		b.decode(b.ok("keygen", "--type", kind, "--out", path, "-o", "json").out, &k)
		return path, fmt.Sprint(k["public_key"])
	}

	t.Run("ENC-01 two recipients, either identity restores, a third cannot", func(t *testing.T) {
		b := e.new(t, "")
		k1, p1 := keygen(t, b, "age", "one")
		k2, p2 := keygen(t, b, "age", "two")
		k3, _ := keygen(t, b, "age", "three")
		b.config(e.yaml("encryption: {enabled: true, recipients: [" + p1 + ", " + p2 + "]}\n"))
		res := b.backup("--db", "orders", "--format", "plain", "--compress", "none")
		if data := b.read(res.Key); !bytes.HasPrefix(data, []byte("age-encryption.org/v1")) || bytes.Contains(data, []byte("PostgreSQL database dump")) {
			t.Fatal("the stored object is not encrypted")
		}
		db := e.freshDB(t, "enc1")
		restore := []string{"restore", "--db", "orders", "--key", res.Key, "--target-db", db}
		if r := b.run(restore...); r.code == 0 {
			t.Error("ENC-02 restored with no identity")
		}
		if r := b.run(append(restore, "--identity", k3)...); r.code == 0 {
			t.Error("ENC-03 restored with the wrong identity")
		}
		b.ok(append(restore, "--identity", k1)...)
		e.sql(t, db, "drop schema app cascade")
		b.ok(append(restore, "--identity", k2)...)
		if err := os.Chmod(k1, 0o644); err != nil {
			t.Fatal(err)
		}
		if r := b.run(append(restore, "--identity", k1)...); r.code == 0 || !strings.Contains(r.errOut, "600") {
			t.Errorf("ENC-04 identity readable by others: exit %d %s", r.code, r.errOut)
		}
		b.ok("verify", "--key", res.Key)
		b.fails(3, "", "verify", "--key", res.Key, "--strict")
	})
	t.Run("ENC-05 an ssh ed25519 key as recipient", func(t *testing.T) {
		b := e.new(t, "")
		key := filepath.Join(b.dir, "ssh")
		if out, err := exec.CommandContext(context.Background(), "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "me@host", "-f", key).CombinedOutput(); err != nil {
			t.Skipf("no ssh-keygen: %v %s", err, out)
		}
		pub, _ := os.ReadFile(key + ".pub")
		res := b.backup("--db", "orders", "--recipient", strings.TrimSpace(string(pub)))
		db := e.freshDB(t, "enc5")
		b.ok("restore", "--db", "orders", "--key", res.Key, "--target-db", db, "--identity", key)
	})
	t.Run("ENC-06 an unusable recipient never falls back to plaintext", func(t *testing.T) {
		b := e.new(t, "")
		b.fails(2, "", "backup", "--db", "orders", "--recipient", "age1nonsense")
		if f := b.files(); len(f) != 0 {
			t.Errorf("wrote %v", f)
		}
	})
	t.Run("SIG-01 signed backups", func(t *testing.T) {
		b := e.new(t, "")
		unsigned := b.backup("--db", "orders")
		sk, pub := keygen(t, b, "signing", "sign")
		_, otherPub := keygen(t, b, "signing", "other")
		signing := func(public string) string {
			return "signing: {enabled: true, private_key_file: " + sk + ", public_key: \"" + public + "\"}\n"
		}
		b.config(e.yaml(signing(pub)))
		res := b.backup("--db", "orders")
		if !res.Signed {
			t.Fatal("not signed")
		}
		b.ok("verify", "--key", res.Key)
		db := e.freshDB(t, "sig1")
		restore := func(key string, more ...string) []string {
			return append([]string{"restore", "--db", "orders", "--key", key, "--target-db", db}, more...)
		}
		b.ok(restore(res.Key)...)
		b.fails(3, "", restore(unsigned.Key)...)

		manifest := b.read(res.ManifestKey)
		b.write(res.ManifestKey, bytes.Replace(manifest, []byte(`"server_version"`), []byte(`"server_version_"`), 1))
		b.fails(3, "", restore(res.Key)...)
		b.write(res.ManifestKey, manifest)

		b.config(e.yaml(signing(otherPub)))
		b.fails(3, "", restore(res.Key)...)
		if r := b.run("backup", "--db", "orders"); r.code == 0 {
			t.Error("SIG-02 backed up with a private key that does not match public_key")
		}
		b.config(e.yaml(signing(pub)))
		if err := os.Chmod(sk, 0o640); err != nil {
			t.Fatal(err)
		}
		before := len(b.files())
		if r := b.run("backup", "--db", "orders"); r.code == 0 || len(b.files()) != before {
			t.Errorf("SIG-03 signing key readable by others: exit %d", r.code)
		}
	})
}

// LST and RET.
func pgListAndPrune(t *testing.T, e *pgEnv) {
	t.Run("LST-01 empty storage is an empty JSON array", func(t *testing.T) {
		for _, st := range []string{"disk", "s3"} { // the sftp folder is shared with other cases
			b := e.new(t, "")
			b.config(strings.Replace(e.yaml(""), "bucket: backups", "bucket: backups, prefix: empty/", 1))
			if out := strings.TrimSpace(b.ok("list", "--storage", st, "-o", "json").out); out != "[]" {
				t.Errorf("%s: %q", st, out)
			}
		}
	})
	t.Run("LST-02 output formats, sorting and limit", func(t *testing.T) {
		b := e.new(t, "")
		b.backup("--db", "orders", "--compress", "none", "--format", "plain")
		b.backup("--db", "orders", "--compress", "zstd")
		last := b.backup("--db", "orders", "--compress", "gzip")
		rows := b.list()
		if len(rows) != 3 || rows[0].Key != last.Key {
			t.Fatalf("newest first: %+v", rows)
		}
		bySize := b.list("--sort", "size", "--limit", "2")
		if len(bySize) != 2 || bySize[0].Size < bySize[1].Size {
			t.Errorf("by size: %+v", bySize)
		}
		records, err := csv.NewReader(strings.NewReader(b.ok("list", "-o", "csv").out)).ReadAll()
		if err != nil || len(records) != 4 {
			t.Errorf("csv: %v %v", records, err)
		}
		for format, want := range map[string]string{"table": "KEY", "wide": "SHA256", "yaml": "size_bytes:"} {
			if out := b.ok("list", "-o", format).out; !strings.Contains(out, want) || strings.Contains(out, "\x1b[") {
				t.Errorf("%s: %q", format, out)
			}
		}
		if out := b.ok("list").out; !strings.HasPrefix(out, "[") {
			t.Errorf("piped output should default to JSON: %q", out)
		}
	})
	t.Run("LST-03 stray files and control characters", func(t *testing.T) {
		b := e.new(t, "")
		b.backup("--db", "orders")
		b.write("orders/evil\x1b[2Jname", []byte("x"))
		b.write("orders/.half.123.partial", []byte("x"))
		out := b.ok("list", "-o", "table").out
		if strings.Contains(out, "\x1b") || strings.Contains(out, "partial") {
			t.Errorf("%q", out)
		}
	})
	for i, st := range []string{"disk", "s3"} {
		t.Run(fmt.Sprintf("RET-%02d prune on %s", i+1, st), func(t *testing.T) {
			b := e.new(t, "")
			b.config(strings.Replace(e.yaml(""), "bucket: backups", "bucket: backups, prefix: ret/", 1))
			var keys []string
			for range 5 {
				keys = append(keys, b.backup("--db", "orders", "--storage", st).Key)
				time.Sleep(5 * time.Millisecond)
			}
			count := func() int { return len(b.list("--storage", st)) }
			b.ok("prune", "--storage", st, "--keep-last", "2", "--dry-run")
			if count() != 5 {
				t.Fatalf("dry run deleted: %d left", count())
			}
			b.ok("prune", "--storage", st, "--keep-within", "1h")
			if count() != 5 {
				t.Fatalf("keep-within 1h deleted recent backups: %d left", count())
			}
			b.ok("prune", "--storage", st, "--keep-last", "2")
			rows := b.list("--storage", st)
			if len(rows) != 2 || rows[0].Key != keys[4] || rows[1].Key != keys[3] {
				t.Fatalf("kept %+v", rows)
			}
			b.ok("verify", "--storage", st)
		})
	}
	t.Run("RET-03 broken backups are neither deleted nor counted", func(t *testing.T) {
		b := e.new(t, "")
		good := b.backup("--db", "orders")
		time.Sleep(5 * time.Millisecond)
		broken := b.backup("--db", "orders")
		b.write(broken.Key, []byte("short"))
		b.write("orders/notes.txt", []byte("not a backup"))
		b.ok("prune", "--keep-last", "1")
		for _, f := range []string{good.Key, broken.Key, "orders/notes.txt"} {
			b.read(f) // fails the test if it is gone
		}
	})
	t.Run("RET-04 the newest good backup survives keep-within 0", func(t *testing.T) {
		b := e.new(t, "")
		b.backup("--db", "orders")
		time.Sleep(1100 * time.Millisecond)
		b.ok("prune", "--keep-within", "1s")
		if n := len(b.list()); n != 1 {
			t.Errorf("%d left", n)
		}
	})
}

// ERR, DOC and SEC.
func pgErrors(t *testing.T, e *pgEnv) {
	run := func(id, name, old, new, want string, args ...string) {
		t.Run(id+" "+name, func(t *testing.T) {
			b := e.new(t, "")
			b.config(strings.Replace(e.yaml(""), old, new, 1))
			if args == nil {
				args = []string{"backup", "--db", "orders"}
			}
			b.fails(1, want, args...)
			if f := b.files(); len(f) != 0 {
				t.Errorf("files left: %v", f)
			}
		})
	}
	run("ERR-01", "container does not exist", e.s.ID, "no-such-container", "no-such-container")
	run("ERR-02", "database does not exist", "database: \"orders\"", "database: \"nope\"", "nope")
	run("ERR-03", "role does not exist", "user: postgres", "user: ghost", "ghost")
	run("ERR-04", "wrong password over TCP", "database: \"orders\", user: postgres", "database: \"orders\", user: postgres, host: "+e.containerIP(t)+", password_env: BADPW", "password")
	run("ERR-05", "server not listening", "database: \"orders\", user: postgres", "database: \"orders\", user: postgres, host: 127.0.0.1, port: 1", "")
	run("ERR-06", "password_env not set", "user: postgres", "user: postgres, password_env: UNSET_VAR", "UNSET_VAR")
	run("ERR-07", "s3 bucket does not exist", "bucket: backups", "bucket: missing-bucket", `to storage "s3"`, "backup", "--db", "orders", "--storage", "s3")
	run("ERR-08", "s3 server unreachable", e.s3url, "http://127.0.0.1:1", "", "backup", "--db", "orders", "--storage", "s3")
	run("ERR-09", "sftp wrong password", "password_env: SFTPPW", "password_env: BADPW", "", "backup", "--db", "orders", "--storage", "sftp")
	run("ERR-10", "sftp folder missing", "path: upload", "path: nope", "nope", "backup", "--db", "orders", "--storage", "sftp")
	t.Run("ERR-11 sftp host key unknown or changed", func(t *testing.T) {
		b := e.new(t, "")
		other := strings.Fields(e.hosts)
		for _, hosts := range []string{"", other[0] + " ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n"} {
			if err := os.WriteFile(filepath.Join(b.dir, "known_hosts"), []byte(hosts), 0o600); err != nil {
				t.Fatal(err)
			}
			b.fails(1, "", "backup", "--db", "orders", "--storage", "sftp")
		}
	})
	t.Run("ERR-12 read-only local storage", func(t *testing.T) {
		if os.Getuid() == 0 {
			t.Skip("root ignores permissions")
		}
		b := e.new(t, "")
		if err := os.Chmod(b.root, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(b.root, 0o700) })
		b.fails(1, "permission denied", "backup", "--db", "orders")
	})
	t.Run("DOC-01 doctor passes on a good setup", func(t *testing.T) {
		b := e.new(t, "")
		b.ok("doctor")
		for _, st := range []string{"disk", "s3", "sftp"} {
			b.ok("doctor", "--storage", st, "--db", "orders")
		}
		if n := len(b.list()); n != 0 {
			t.Errorf("doctor left %d probes visible", n)
		}
	})
	t.Run("DOC-02 doctor fails and names what is wrong", func(t *testing.T) {
		b := e.new(t, "")
		b.config(strings.Replace(e.yaml(""), e.s.ID, "no-such-container", 1))
		r := b.run("doctor", "-o", "json")
		var report map[string]any
		b.decode(r.out, &report)
		if r.code == 0 || !strings.Contains(r.out, "no-such-container") {
			t.Errorf("exit %d %s", r.code, r.out)
		}
	})
	t.Run("SEC-01 passwords stay out of logs, manifests and config show", func(t *testing.T) {
		b := e.new(t, "")
		b.config(strings.Replace(e.yaml(""), "user: postgres", "user: postgres, password_env: PW, host: "+e.containerIP(t), 1))
		for _, st := range []string{"disk", "s3", "sftp"} {
			res := b.backup("--db", "orders", "--storage", st, "--log-level", "debug")
			db := e.freshDB(t, "sec_"+st)
			b.ok("--log-level", "debug", "restore", "--db", "orders", "--storage", st, "--key", res.Key, "--target-db", db)
		}
		b.ok("config", "show", "-o", "yaml")
		for _, f := range b.files() {
			b.noSecrets("stored "+f, string(b.read(f)))
		}
	})
}

// containerIP is the server's address on the Docker network: TCP there needs the password.
func (e *pgEnv) containerIP(t *testing.T) string {
	t.Helper()
	out, err := exec.CommandContext(context.Background(), "docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", e.s.ID).Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

// start runs bunker in the background.
func (b *bb) start(args ...string) (cmd *exec.Cmd, out, errOut *lockedBuffer) {
	b.t.Helper()
	cmd = b.command(context.Background(), args...)
	out, errOut = &lockedBuffer{}, &lockedBuffer{}
	cmd.Stdout, cmd.Stderr = out, errOut
	if err := cmd.Start(); err != nil {
		b.t.Fatal(err)
	}
	b.t.Cleanup(func() { _ = cmd.Process.Kill() })
	return cmd, out, errOut
}

// stop signals cmd and returns its exit code, failing if it does not end.
func (b *bb) stop(cmd *exec.Cmd, sig syscall.Signal) int {
	b.t.Helper()
	if sig != 0 {
		if err := cmd.Process.Signal(sig); err != nil {
			b.t.Fatalf("signal: %v (did it finish early?)", err)
		}
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Minute):
		b.t.Fatal("bunker did not stop")
	}
	return cmd.ProcessState.ExitCode()
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(time.Minute); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// BIG: streaming, cancellation and locks, on a dump of about 800 MB.
func pgLargeAndSignals(t *testing.T, e *pgEnv) {
	big := e.freshDB(t, "big")
	e.sql(t, big, "create table t as select i, repeat(md5(random()::text), 16) pad from generate_series(1, 1500000) i")
	dbs := "databases:\n" + fmt.Sprintf(bbDB, "big", big, e.s.ID)
	const limitKiB = 350 * 1024

	noPgDump := func(t *testing.T) {
		t.Helper()
		waitFor(t, "pg_dump to stop", func() bool {
			return e.sql(t, "postgres", "select count(*) from pg_stat_activity where application_name='pg_dump'") == "0"
		})
	}
	uploads := func(t *testing.T) int {
		out, err := e.s3.ListMultipartUploads(context.Background(), &awss3.ListMultipartUploadsInput{Bucket: aws.String("backups")})
		if err != nil {
			t.Fatal(err)
		}
		return len(out.Uploads)
	}
	sftpFiles := func(t *testing.T) string {
		out, _ := e.sftp.exec(t, "find", "/home/bunker/upload/big", "-type", "f")
		if strings.Contains(out, "No such") {
			return ""
		}
		return out
	}
	args := func(st string) []string {
		return []string{"backup", "--db", "big", "--storage", st, "--format", "plain", "--compress", "none"}
	}

	for i, st := range []string{"disk", "s3", "sftp"} {
		t.Run(fmt.Sprintf("BIG-%02d memory stays flat: %s", i+1, st), func(t *testing.T) {
			b := e.new(t, "")
			b.config(dbs + e.storages)
			r := b.ok(args(st)...)
			var res bbBackup
			b.decode(r.out, &res)
			if res.Size < 700<<20 || r.maxRSSKiB > limitKiB {
				t.Errorf("backup of %d MiB used %d MiB", res.Size>>20, r.maxRSSKiB>>10)
			}
			dst := e.freshDB(t, "big_"+st)
			rr := b.ok("restore", "--db", "big", "--storage", st, "--key", res.Key, "--target-db", dst)
			t.Logf("%s: %d MiB stored, peak %d MiB backup, %d MiB restore", st, res.Size>>20, r.maxRSSKiB>>10, rr.maxRSSKiB>>10)
			if rr.maxRSSKiB > limitKiB {
				t.Errorf("restore used %d MiB", rr.maxRSSKiB>>10)
			}
			const q = "select count(*) || md5(string_agg(pad, '' order by i) filter (where i % 100 = 0)) from t"
			if got, want := e.sql(t, dst, q), e.sql(t, big, q); got != want {
				t.Errorf("restored %s, want %s", got, want)
			}
			b.ok("verify", "--storage", st, "--key", res.Key)
			if st != "disk" { // keep the shared servers small
				b.ok("prune", "--storage", st, "--db", "big", "--keep-last", "1")
			}
		})
	}
	e.sftp.exec(t, "sh", "-c", "rm -rf /home/bunker/upload/big")

	for i, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM} {
		for j, st := range []string{"disk", "s3", "sftp"} {
			t.Run(fmt.Sprintf("SIG-K%02d %v during a backup to %s leaves nothing", i*3+j+1, sig, st), func(t *testing.T) {
				b := e.new(t, "")
				b.config(dbs + strings.Replace(e.storages, "bucket: backups", "bucket: backups, prefix: cancel/", 1))
				before := sftpFiles(t)
				cmd, out, errOut := b.start(args(st)...)
				waitFor(t, "the upload to start", func() bool {
					switch st {
					case "disk":
						return len(b.files()) > 0
					case "s3":
						return uploads(t) > 0
					}
					return sftpFiles(t) != before
				})
				if code := b.stop(cmd, sig); code != 1 {
					t.Errorf("exit %d: %s%s", code, out, errOut)
				}
				b.noSecrets("cancelled backup", errOut.String())
				noPgDump(t)
				switch st {
				case "disk":
					if f := b.files(); len(f) != 0 {
						t.Errorf("left %v", f)
					}
				case "s3":
					if n := uploads(t); n != 0 {
						t.Errorf("%d multipart uploads left", n)
					}
					if rows := b.list("--storage", st); len(rows) != 0 {
						t.Errorf("left %+v", rows)
					}
				case "sftp":
					if after := sftpFiles(t); after != before {
						t.Errorf("left %q", after)
					}
				}
			})
		}
	}
	t.Run("SIG-K07 kill -9 leaves no complete-looking backup and no stale lock", func(t *testing.T) {
		b := e.new(t, "")
		b.config(dbs + e.storages)
		cmd, _, _ := b.start(args("disk")...)
		waitFor(t, "the upload to start", func() bool { return len(b.files()) > 0 })
		b.stop(cmd, syscall.SIGKILL)
		if rows := b.list(); len(rows) != 0 {
			t.Errorf("a killed backup is listed: %+v", rows)
		}
		for _, f := range b.files() {
			if !strings.HasSuffix(f, ".partial") {
				t.Errorf("left %s", f)
			}
		}
		waitFor(t, "the orphaned pg_dump to end", func() bool {
			return e.sql(t, "postgres", "select count(*) from pg_stat_activity where application_name='pg_dump'") == "0"
		})
		b.ok(args("disk")...)
	})
	for i, format := range []string{"plain", "custom"} {
		for j, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGKILL} {
			t.Run(fmt.Sprintf("SIG-R%02d %v during a %s restore commits nothing", i*2+j+1, sig, format), func(t *testing.T) {
				b := e.new(t, "")
				b.config(dbs + e.storages)
				key := b.backup("--db", "big", "--format", format).Key
				dst := e.freshDB(t, fmt.Sprintf("sigr%d%d", i, j))
				cmd, _, errOut := b.start("restore", "--db", "big", "--key", key, "--target-db", dst)
				waitFor(t, "the rows to start loading", func() bool {
					return e.sql(t, "postgres", "select count(*) from pg_stat_activity where datname='"+dst+"' and state='active' and query ilike 'copy%'") != "0"
				})
				if code := b.stop(cmd, sig); code == 0 {
					t.Errorf("a cancelled restore reported success: %s", errOut)
				}
				waitFor(t, "the server session to end", func() bool {
					return e.sql(t, "postgres", "select count(*) from pg_stat_activity where datname='"+dst+"'") == "0"
				})
				if got := e.sql(t, dst, "select count(*) from pg_tables where schemaname='public'"); got != "0" {
					t.Errorf("%s tables committed by a cancelled restore", got)
				}
			})
		}
	}
	t.Run("LCK-01 a second run on a busy database exits 4", func(t *testing.T) {
		b := e.new(t, "")
		b.config(dbs + e.storages + "retention: {keep_last: 1}\n")
		cmd, _, errOut := b.start(args("disk")...)
		waitFor(t, "the upload to start", func() bool { return len(b.files()) > 0 })
		b.fails(4, "holds the lock", "backup", "--db", "big")
		b.fails(4, "holds the lock", "prune", "--db", "big")
		b.fails(4, "holds the lock", "restore", "--db", "big", "--key", "big/x")
		b.ok("list")
		b.ok("prune", "--db", "big", "--dry-run")
		if code := b.stop(cmd, 0); code != 0 {
			t.Errorf("the first backup failed: %d %s", code, errOut)
		}
		if n := len(b.list()); n != 1 {
			t.Errorf("%d backups", n)
		}
	})
	t.Run("ERR-13 storage server dies during an upload", func(t *testing.T) {
		url, _, ctr := bbS3(t)
		b := e.new(t, "")
		b.config(dbs + strings.Replace(e.storages, e.s3url, url, 1))
		cmd, _, errOut := b.start(args("s3")...)
		time.Sleep(2 * time.Second)
		grace := time.Second
		if err := ctr.Stop(context.Background(), &grace); err != nil {
			t.Fatal(err)
		}
		if code := b.stop(cmd, 0); code != 1 {
			t.Errorf("exit %d: %s", code, errOut)
		}
		noPgDump(t)
	})
}

// DMN and NTF.
func pgDaemon(t *testing.T, e *pgEnv) {
	var mu sync.Mutex
	var events []map[string]any
	hook := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var ev map[string]any
		_ = json.Unmarshal(body, &ev)
		ev["raw"] = string(body)
		mu.Lock()
		defer mu.Unlock()
		events = append(events, ev)
	}))
	t.Cleanup(hook.Close)
	seen := func(job, event string) (found []map[string]any) {
		mu.Lock()
		defer mu.Unlock()
		for _, ev := range events {
			if ev["job"] == job && ev["event"] == event {
				found = append(found, ev)
			}
		}
		return found
	}
	const notify = "notifications: {webhook: {url_env: HOOK, on: [success, failure]}}\n"
	schedule := func(job, db string) string {
		return fmt.Sprintf("schedules: [{name: %s, cron: \"@every 2s\", database: %s}]\n", job, db)
	}
	newDaemon := func(t *testing.T, yaml string) *bb {
		b := e.new(t, "")
		b.config(yaml)
		b.env["HOOK"] = hook.URL + "/" + bbHookToken
		return b
	}

	t.Run("DMN-01 schedule, retention, notification, lock and clean stop", func(t *testing.T) {
		b := newDaemon(t, e.yaml("retention: {keep_last: 2}\n"+notify+schedule("good", "orders")))
		cmd, out, errOut := b.start("daemon")
		waitFor(t, "four backups", func() bool { return len(seen("good", "success")) >= 4 })
		b.fails(4, "holds the lock", "daemon")
		if code := b.stop(cmd, syscall.SIGTERM); code != 0 {
			t.Errorf("exit %d: %s", code, errOut)
		}
		if out.String() != "" {
			t.Errorf("stdout: %q", out)
		}
		b.noSecrets("daemon", errOut.String())
		rows := b.list()
		if len(rows) < 1 || len(rows) > 3 {
			t.Errorf("retention kept %d backups", len(rows))
		}
		b.ok("verify")
		for _, ev := range seen("good", "success") {
			b.noSecrets("webhook", fmt.Sprint(ev["raw"]))
		}
	})
	t.Run("NTF-01 failures are reported and the daemon carries on", func(t *testing.T) {
		b := newDaemon(t, strings.Replace(e.yaml(notify+schedule("bad", "orders")), "database: \"orders\"", "database: \"nope\"", 1))
		cmd, _, errOut := b.start("daemon")
		waitFor(t, "two failures", func() bool { return len(seen("bad", "failure")) >= 2 })
		b.stop(cmd, syscall.SIGINT)
		for _, ev := range seen("bad", "failure") {
			b.noSecrets("webhook", fmt.Sprint(ev["raw"]))
		}
		b.noSecrets("daemon", errOut.String())
	})
	t.Run("NTF-02 backup --notify, and a dead webhook does not fail the backup", func(t *testing.T) {
		b := newDaemon(t, e.yaml(notify))
		b.ok("backup", "--db", "orders", "--notify")
		b.env["HOOK"] = "http://127.0.0.1:1/" + bbHookToken
		b.ok("backup", "--db", "orders", "--notify")
		delete(b.env, "HOOK")
		b.fails(2, "HOOK", "backup", "--db", "orders", "--notify")
		b.env["HOOK"] = "not a url " + bbHookToken
		b.fails(2, "HOOK", "backup", "--db", "orders", "--notify")
	})
}
