//go:build integration

package main

// MySQL, MariaDB and MongoDB through the binary on every storage, and the
// container image with its own PostgreSQL client tools (executor "local").

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/testcontainers/testcontainers-go"

	"github.com/YOUR_ORG/bunker/internal/pgtest"
)

type engine struct {
	id, typ, image string
	env            map[string]string
	query          func(db, q string) []string // client command line
	create         func(db string) string
	seed, sum      string
}

func sqlEngine(id, typ, image, client, passEnv string) engine {
	return engine{
		id: id, typ: typ, image: image,
		env: map[string]string{passEnv: bbDBPassword},
		query: func(db, q string) []string {
			return []string{"env", "MYSQL_PWD=" + bbDBPassword, client, "--protocol=tcp", "--host=127.0.0.1", "-uroot", "-N", "-B", "-D", db, "-e", q}
		},
		create: func(db string) string { return "CREATE DATABASE " + db + " CHARACTER SET utf8mb4" },
		seed: "CREATE TABLE items (id int PRIMARY KEY, name text, bin blob); INSERT INTO items VALUES (1,'héllo ✓ 😀',0x00ff0d0a1a),(2,'it''s; -- x',NULL),(3,'',''); " +
			"CREATE TABLE nothing (x int); CREATE VIEW v AS SELECT id FROM items; CREATE PROCEDURE p() SELECT 1",
		sum: "SELECT CONCAT_WS('/', (SELECT GROUP_CONCAT(CONCAT_WS('|', id, HEX(name), IFNULL(HEX(bin),'null')) ORDER BY id) FROM items), " +
			"(SELECT COUNT(*) FROM v), (SELECT COUNT(*) FROM nothing), (SELECT COUNT(*) FROM information_schema.routines WHERE routine_schema = DATABASE()))",
	}
}

var engines = []engine{
	sqlEngine("MY", "mysql", "mysql:8.4", "mysql", "MYSQL_ROOT_PASSWORD"),
	sqlEngine("MA", "mariadb", "mariadb:11", "mariadb", "MARIADB_ROOT_PASSWORD"),
	{
		id: "MG", typ: "mongodb", image: "mongo:7",
		env: map[string]string{"MONGO_INITDB_ROOT_USERNAME": "root", "MONGO_INITDB_ROOT_PASSWORD": bbDBPassword},
		query: func(db, q string) []string {
			return []string{"mongosh", "--quiet", "mongodb://root:" + bbDBPassword + "@127.0.0.1:27017/" + db + "?authSource=admin", "--eval", q}
		},
		seed: `db.items.insertMany([{_id:1,name:"héllo ✓ 😀",bin:Buffer.from([0,255,13,10])},{_id:2,d:new Date(0),n:NumberDecimal("1.5"),a:[null,{}]}]); db.items.createIndex({name:1}); db.createCollection("nothing"); db.createView("v","items",[])`,
		sum:  `print(EJSON.stringify([db.items.find().sort({_id:1}).toArray(), db.items.getIndexes().length, db.getCollectionNames().sort(), db.v.countDocuments()]))`,
	},
}

func TestBlackBoxEngines(t *testing.T) {
	s3url, _, _ := bbS3(t)
	sftp, hosts := bbSFTP(t)

	for _, g := range engines {
		t.Run(g.typ, func(t *testing.T) {
			s := bbStart(t, testcontainers.ContainerRequest{Image: g.image, Env: g.env}, "")
			s.until(t, g.query(adminDB(g.typ), ping(g.typ))...)
			query := func(t *testing.T, db, q string) string {
				t.Helper()
				out, code := s.exec(t, g.query(db, q)...)
				if code != 0 {
					t.Fatalf("%s: %s", q, out)
				}
				var lines []string
				for _, l := range strings.Split(out, "\n") {
					if !strings.HasPrefix(l, "WARNING:") && !strings.Contains(l, "Using a password") {
						lines = append(lines, l)
					}
				}
				return strings.Join(lines, "\n")
			}
			create := func(t *testing.T, db string) {
				if g.create != nil {
					query(t, adminDB(g.typ), g.create(db))
				}
			}
			create(t, "shop")
			query(t, "shop", g.seed)
			want := query(t, "shop", g.sum)

			yaml := fmt.Sprintf(`databases:
  shop: {type: %s, database: shop, user: root, password_env: DBPW, executor: {type: docker-exec, container: %s}}
  typo: {type: %s, database: shpo, user: root, password_env: DBPW, executor: {type: docker-exec, container: %s}}
  badpw: {type: %s, database: shop, user: root, password_env: BADPW, executor: {type: docker-exec, container: %s}}
storages:
  disk: {type: local, path: "{root}"}
  s3: {type: s3, bucket: backups, prefix: %s/, endpoint: "%s"}
  sftp: {type: sftp, host: %s, port: %s, user: bunker, path: upload, password_env: SFTPPW, known_hosts: "{dir}/known_hosts"}
defaults: {storage: disk}
lock_dir: "{locks}"
`, g.typ, s.id, g.typ, s.id, g.typ, s.id, g.typ, s3url, sftp.host, sftp.port)
			newBB := func(t *testing.T) *bb {
				b := bbNew(t, yaml)
				if err := os.WriteFile(filepath.Join(b.dir, "known_hosts"), []byte(hosts), 0o600); err != nil {
					t.Fatal(err)
				}
				return b
			}

			n := 0
			for _, storage := range []string{"disk", "s3", "sftp"} {
				for _, compression := range []string{"none", "gzip", "zstd"} {
					n++
					encrypted := compression != "none"
					target := fmt.Sprintf("copy%d", n)
					t.Run(fmt.Sprintf("%s-%02d %s %s encrypted=%v", g.id, n, storage, compression, encrypted), func(t *testing.T) {
						b := newBB(t)
						args := []string{"--db", "shop", "--storage", storage, "--compress", compression}
						key := filepath.Join(b.dir, "age.key")
						if encrypted {
							var k map[string]any
							b.decode(b.ok("keygen", "--out", key, "-o", "json").out, &k)
							args = append(args, "--recipient", fmt.Sprint(k["public_key"]))
						}
						res := b.backup(args...)
						b.ok("verify", "--storage", storage, "--key", res.Key)
						create(t, target)
						restore := []string{"restore", "--db", "shop", "--storage", storage, "--key", res.Key, "--target-db", target}
						if encrypted {
							restore = append(restore, "--identity", key)
						}
						b.ok(restore...)
						if got := query(t, target, g.sum); got != want {
							t.Errorf("restored %s, want %s", got, want)
						}
					})
				}
			}
			t.Run(g.id+"-10 damaged backup exits 3 and leaves the target alone", func(t *testing.T) {
				b := newBB(t)
				res := b.backup("--db", "shop")
				d := b.read(res.Key)
				b.write(res.Key, d[:len(d)-10])
				create(t, "untouched")
				b.fails(3, "", "verify")
				b.fails(3, "", "restore", "--db", "shop", "--key", res.Key, "--target-db", "untouched")
			})
			t.Run(g.id+"-11 truncated dump with --insecure-skip-verify is not success", func(t *testing.T) {
				b := newBB(t)
				res := b.backup("--db", "shop", "--compress", "none")
				d := b.read(res.Key)
				file := filepath.Join(b.dir, "cut")
				for _, cut := range []int{len(d) - 30, len(d) / 2, 10} {
					if err := os.WriteFile(file, d[:cut], 0o600); err != nil {
						t.Fatal(err)
					}
					create(t, fmt.Sprintf("cut%d", cut))
					if r := b.run("restore", "--db", "shop", "--file", file, "--target-db", fmt.Sprintf("cut%d", cut), "--insecure-skip-verify"); r.code == 0 {
						t.Errorf("cut to %d of %d bytes: reported success", cut, len(d))
					}
				}
			})
			t.Run(g.id+"-12 wrong password, missing database, wrong flags", func(t *testing.T) {
				b := newBB(t)
				b.fails(1, "", "backup", "--db", "badpw")
				b.fails(1, "shpo", "backup", "--db", "typo")
				if f := b.files(); len(f) != 0 {
					t.Errorf("left %v", f)
				}
				res := b.backup("--db", "shop")
				for _, flag := range []string{"--create", "--jobs=4"} {
					if r := b.run("restore", "--db", "shop", "--key", res.Key, flag); r.code == 0 {
						t.Errorf("%s accepted", flag)
					}
				}
				b.ok("doctor", "--db", "shop", "--storage", "disk")
				b.fails(1, "", "doctor", "--db", "badpw")
			})
			t.Run(g.id+"-13 a backup of another engine is refused", func(t *testing.T) {
				b := newBB(t)
				res := b.backup("--db", "shop")
				other := "mariadb"
				if g.typ == other {
					other = "mysql"
				}
				b.config(strings.Replace(yaml, "shop: {type: "+g.typ, "shop: {type: "+other, 1))
				b.fails(1, g.typ, "restore", "--db", "shop", "--key", res.Key, "--allow-database-mismatch")
			})
		})
	}
}

func adminDB(typ string) string {
	switch typ {
	case "mongodb":
		return "admin"
	default:
		return "mysql"
	}
}

func ping(typ string) string {
	if typ == "mongodb" {
		return "db.adminCommand({ping:1})"
	}
	return "SELECT 1"
}

// IMG: the shipped image, with a read-only root filesystem, runs pg_dump itself.
func TestBlackBoxImage(t *testing.T) {
	const image = "bunker:dev" // make docker
	if err := exec.CommandContext(context.Background(), "docker", "image", "inspect", image).Run(); err != nil {
		t.Skip("build the image first: make docker")
	}
	inImage := func(t *testing.T, b *bb, mounts []string, args ...string) bbRun {
		t.Helper()
		docker := []string{"run", "--rm", "--network", "host", "--read-only", "--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()),
			"-e", "PW", "-e", "HOME=/tmp", "--tmpfs", "/tmp", "-v", b.dir + ":" + b.dir}
		docker = append(append(docker, mounts...), image, "--config", b.cfg)
		cmd := exec.CommandContext(context.Background(), "docker", append(docker, args...)...)
		cmd.Env = append(os.Environ(), "PW="+pgtest.Password)
		var out, errOut strings.Builder
		cmd.Stdout, cmd.Stderr = &out, &errOut
		_ = cmd.Run()
		b.noSecrets("image "+strings.Join(args, " "), out.String()+errOut.String())
		return bbRun{code: cmd.ProcessState.ExitCode(), out: out.String(), errOut: errOut.String()}
	}

	for i, version := range pgtest.Versions {
		t.Run(fmt.Sprintf("IMG-%02d local executor against PostgreSQL %s", i+1, version), func(t *testing.T) {
			t.Parallel()
			s := pgtest.Start(t, version)
			pgtest.SQL(t, s, "orders", seedSQL)
			pgtest.SQL(t, s, "postgres", "create database copy")
			b := bbNew(t, fmt.Sprintf(`databases:
  orders: {type: postgres, host: %s, port: %s, database: orders, user: postgres, password_env: PW, executor: {type: local}}
storages: {disk: {type: local, path: "{root}"}}
defaults: {storage: disk}
lock_dir: "{locks}"
`, s.Host, s.Port))
			for _, format := range []string{"custom", "plain"} {
				r := inImage(t, b, nil, "backup", "--db", "orders", "--format", format, "-o", "json")
				if r.code != 0 {
					t.Fatalf("backup: %s", r.errOut)
				}
				var res bbBackup
				b.decode(r.out, &res)
				pgtest.SQL(t, s, "copy", "drop schema if exists app cascade")
				if r := inImage(t, b, nil, "restore", "--db", "orders", "--key", res.Key, "--target-db", "copy"); r.code != 0 {
					t.Fatalf("restore: %s", r.errOut)
				}
				if got, want := fingerprint(t, s, "copy"), fingerprint(t, s, "orders"); got != want {
					t.Errorf("%s: %s, want %s", format, got, want)
				}
			}
			if r := inImage(t, b, nil, "doctor"); r.code != 0 {
				t.Errorf("doctor: %s%s", r.out, r.errOut)
			}
			if i != len(pgtest.Versions)-1 {
				return
			}
			// A full disk: an error, and nothing that looks like a backup.
			full := []string{"--tmpfs", "/full:rw,size=64k,mode=1777"}
			b.config(fmt.Sprintf(`databases:
  orders: {type: postgres, host: %s, port: %s, database: orders, user: postgres, password_env: PW, executor: {type: local}}
storages: {disk: {type: local, path: /full}}
defaults: {storage: disk, compress: none}
lock_dir: "{locks}"
`, s.Host, s.Port))
			if r := inImage(t, b, full, "backup", "--db", "orders"); r.code != 1 || !strings.Contains(r.errOut, "no space left") {
				t.Errorf("IMG-05 full disk: exit %d %s", r.code, r.errOut)
			}
		})
	}
}
