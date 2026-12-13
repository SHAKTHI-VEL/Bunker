//go:build integration

package main

// Command line, configuration and key generation: no server is needed.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const bbPlainConfig = `
databases:
  orders: {type: postgres, database: orders, user: postgres, password_env: PW, executor: {type: local}}
  shop: {type: mysql, database: shop, password_env: PW, executor: {type: local}}
  events: {type: mongodb, database: events, executor: {type: local}}
storages:
  disk: {type: local, path: "{root}"}
  gone: {type: local, path: "{dir}/not-mounted"}
defaults: {storage: disk}
lock_dir: "{locks}"
`

func TestBlackBoxCommandLine(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		id, name, want string
		code           int
		args           []string
	}{
		{"CLI-01", "no command shows help", "Usage:", 0, nil},
		{"CLI-02", "version", "bunker ", 0, []string{"--version"}},
		{"CLI-03", "unknown command", "unknown command", 2, []string{"bakup"}},
		{"CLI-04", "unknown flag", "unknown flag", 2, []string{"list", "--nope"}},
		{"CLI-05", "positional argument", "", 2, []string{"list", "extra"}},
		{"CLI-06", "bad log level", "log-level", 2, []string{"--log-level", "loud", "list"}},
		{"CLI-07", "bad output format", "xml", 2, []string{"-o", "xml", "list"}},
		{"CLI-08", "backup of an unknown database", "nope", 2, []string{"backup", "--db", "nope"}},
		{"CLI-09", "backup to an unknown storage", "nope", 2, []string{"backup", "--db", "orders", "--storage", "nope"}},
		{"CLI-10", "backup with an unknown compressor", "lz4", 2, []string{"backup", "--db", "orders", "--compress", "lz4"}},
		{"CLI-11", "backup with an unknown format", "tar", 2, []string{"backup", "--db", "orders", "--format", "tar"}},
		{"CLI-12", "mysql in custom format", "plain", 2, []string{"backup", "--db", "shop", "--format", "custom"}},
		{"CLI-13", "mongodb in plain format", "archive", 2, []string{"backup", "--db", "events", "--format", "plain"}},
		{"CLI-14", "restore without --db", "--db", 2, []string{"restore", "--key", "a/b"}},
		{"CLI-15", "restore without a source", "exactly one", 2, []string{"restore", "--db", "orders"}},
		{"CLI-16", "restore with two sources", "exactly one", 2, []string{"restore", "--db", "orders", "--key", "a/b", "--file", "x"}},
		{"CLI-17", "--sha256 with --key", "--sha256", 2, []string{"restore", "--db", "orders", "--key", "a/b", "--sha256", "00"}},
		{"CLI-18", "key that climbs out of the storage", "", 2, []string{"restore", "--db", "orders", "--key", "../../etc/passwd"}},
		{"CLI-19", "absolute key", "", 2, []string{"restore", "--db", "orders", "--key", "/etc/passwd"}},
		{"CLI-20", "bad --sort", "sort", 2, []string{"list", "--sort", "name"}},
		{"CLI-21", "negative --limit", "limit", 2, []string{"list", "--limit", "-1"}},
		{"CLI-22", "prune with no retention rule", "retention", 2, []string{"prune"}},
		{"CLI-23", "prune with a negative keep-last", "keep-last", 2, []string{"prune", "--keep-last", "-1"}},
		{"CLI-24", "prune with a bad duration", "keep-within", 2, []string{"prune", "--keep-within", "soon"}},
		{"CLI-25", "daemon with no schedules", "schedules", 2, []string{"daemon"}},
		{"CLI-26", "list of an unmounted local storage", "not-mounted", 1, []string{"list", "--storage", "gone"}},
		{"CLI-27", "keygen without --out", "out", 2, []string{"keygen"}},
		{"CLI-28", "keygen of an unknown type", "rsa", 2, []string{"keygen", "--type", "rsa", "--out", "k"}},
		{"DEP-01", "postgres client tools missing", "install-pg-client", 5, []string{"backup", "--db", "orders"}},
		{"DEP-02", "mysql client tools missing", "not installed", 5, []string{"backup", "--db", "shop"}},
		{"DEP-03", "mongodb tools missing", "not installed", 5, []string{"backup", "--db", "events"}},
	} {
		t.Run(c.id+" "+c.name, func(t *testing.T) {
			t.Parallel()
			b := bbNew(t, bbPlainConfig)
			if strings.HasPrefix(c.id, "DEP") {
				b.env["PATH"] = b.dir // nothing to run
			}
			b.fails(c.code, c.want, c.args...)
			if _, err := os.Stat(filepath.Join(b.dir, "not-mounted")); err == nil {
				t.Error("bunker created a missing storage folder")
			}
			if f := b.files(); len(f) != 0 {
				t.Errorf("files left in storage: %v", f)
			}
		})
	}
}

func TestBlackBoxConfig(t *testing.T) {
	t.Parallel()

	const db = "databases:\n  a: {type: postgres, database: x, executor: {type: local}}\n"
	const st = "storages:\n  s: {type: local, path: /tmp}\n"
	for _, c := range []struct{ id, name, yaml, want string }{
		{"CFG-02", "not YAML", "databases: [", ""},
		{"CFG-03", "no database type", "databases:\n  a: {database: x}\n" + st, "type"},
		{"CFG-04", "unsupported database type", "databases:\n  a: {type: oracle, database: x}\n" + st, "type"},
		{"CFG-05", "relative local path", db + "storages:\n  s: {type: local, path: backups}\n", "path"},
		{"CFG-06", "unsupported storage type", db + "storages:\n  s: {type: ftp}\n", "type"},
		{"CFG-07", "s3 without a bucket", db + "storages:\n  s: {type: s3}\n", "bucket"},
		{"CFG-08", "unknown default storage", db + st + "defaults: {storage: nope}\n", "nope"},
		{"CFG-09", "bad default compressor", db + st + "defaults: {compress: rar}\n", "rar"},
		{"CFG-10", "bad retention duration", db + st + "retention: {keep_within: soon}\n", "keep_within"},
		{"CFG-11", "negative keep_last", db + st + "retention: {keep_last: -3}\n", "keep_last"},
		{"CFG-12", "bad cron expression", db + st + "schedules: [{name: n, cron: \"every day\", database: a, storage: s}]\n", "cron"},
		{"CFG-13", "bad time zone", db + st + "schedules: [{name: n, cron: \"0 1 * * *\", timezone: Mars/Base, database: a, storage: s}]\n", "timezone"},
		{"CFG-14", "schedule for an unknown database", db + st + "schedules: [{name: n, cron: \"0 1 * * *\", database: zz, storage: s}]\n", "zz"},
		{"CFG-15", "relative lock_dir", db + st + "lock_dir: locks\n", "lock_dir"},
		{"CFG-16", "misspelled setting", db + st + "retention: {keep_lats: 3}\n", "keep_lats"},
		{"CFG-17", "password written into the file", "databases:\n  a: {type: postgres, database: x, password: hunter2, executor: {type: local}}\n" + st, "password"},
		{"CFG-18", "port out of range", "databases:\n  a: {type: postgres, database: x, port: 70000, executor: {type: local}}\n" + st, "port"},
		{"CFG-19", "docker-exec without a container", "databases:\n  a: {type: postgres, database: x, executor: {type: docker-exec}}\n" + st, "container"},
		{"CFG-20", "database name that is a connection string", "databases:\n  a: {type: postgres, database: \"x host=evil\", executor: {type: local}}\n" + st, "database"},
		{"CFG-21", "encryption without recipients", db + st + "encryption: {enabled: true}\n", "recipient"},
		{"CFG-22", "signing without keys", db + st + "signing: {enabled: true}\n", "signing"},
	} {
		t.Run(c.id+" "+c.name, func(t *testing.T) {
			t.Parallel()
			b := bbNew(t, c.yaml)
			r := b.run("config", "validate")
			if r.code == 0 || !strings.Contains(r.out+r.errOut, c.want) {
				t.Errorf("exit %d, want a refusal mentioning %q\n%s%s", r.code, c.want, r.out, r.errOut)
			}
		})
	}
	t.Run("CFG-01 the example file is valid", func(t *testing.T) {
		t.Parallel()
		example, err := os.ReadFile("../../config.example.yaml")
		if err != nil {
			t.Fatal(err)
		}
		bbNew(t, string(example)).ok("config", "validate")
	})
	t.Run("CFG-23 missing config file", func(t *testing.T) {
		t.Parallel()
		b := bbNew(t, db+st)
		b.cfg = filepath.Join(b.dir, "nope.yaml")
		b.fails(1, "nope.yaml", "config", "validate")
	})
	t.Run("CFG-24 environment overrides the file", func(t *testing.T) {
		t.Parallel()
		b := bbNew(t, db+st)
		b.env["BUNKER_STORAGES_S_PATH"] = "/srv/override"
		if r := b.ok("config", "show", "-o", "json"); !strings.Contains(r.out, "/srv/override") {
			t.Errorf("%s", r.out)
		}
	})
}

func TestBlackBoxKeygen(t *testing.T) {
	t.Parallel()

	for _, c := range []struct{ id, kind, public string }{
		{"KEY-01", "age", "age1"},
		{"KEY-02", "signing", "="},
	} {
		t.Run(c.id+" keygen "+c.kind, func(t *testing.T) {
			t.Parallel()
			b := bbNew(t, bbPlainConfig)
			key := filepath.Join(b.dir, "k")
			r := b.ok("keygen", "--type", c.kind, "--out", key)
			fi, err := os.Stat(key)
			if err != nil || fi.Mode().Perm() != 0o600 {
				t.Fatalf("key file: %v %v", fi.Mode(), err)
			}
			if !strings.Contains(r.out, c.public) || strings.Contains(r.out+r.errOut, "SECRET-KEY") {
				t.Errorf("output: %s", r.out)
			}
			before, _ := os.ReadFile(key)
			if r := b.run("keygen", "--type", c.kind, "--out", key); r.code == 0 {
				t.Error("KEY-03 overwrote an existing key")
			}
			if after, _ := os.ReadFile(key); string(after) != string(before) {
				t.Error("KEY-03 the key changed")
			}
		})
	}
}
