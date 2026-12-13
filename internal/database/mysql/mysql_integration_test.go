//go:build integration

package mysql_test

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	tcexec "github.com/testcontainers/testcontainers-go/exec"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/database"
	"github.com/YOUR_ORG/bunker/internal/database/mysql"
	"github.com/YOUR_ORG/bunker/internal/detect"
	"github.com/YOUR_ORG/bunker/internal/executor/dockerexec"
)

const password = "it-pw"

func TestRoundTrip(t *testing.T) {
	t.Setenv("BUNKER_MYSQL_IT_PW", password)
	for typ, image := range map[string]string{mysql.Type: "mysql:8.4", mysql.TypeMariaDB: "mariadb:11"} {
		t.Run(typ, func(t *testing.T) {
			roundTrip(t, typ, image)
		})
	}
}

func roundTrip(t *testing.T, typ, image string) {
	ctx := context.Background()
	ctr, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image: image,
			Env:   map[string]string{"MYSQL_ROOT_PASSWORD": password, "MARIADB_ROOT_PASSWORD": password},
		},
		Started: true,
	})
	testcontainers.CleanupContainer(t, ctr)
	if err != nil {
		t.Fatal(err)
	}
	client := "mysql"
	if typ == mysql.TypeMariaDB {
		client = "mariadb"
	}
	sql := func(db, q string) string {
		t.Helper()
		code, out, err := ctr.Exec(ctx, []string{"env", "MYSQL_PWD=" + password, client, "--protocol=tcp", "--host=127.0.0.1", "-uroot", "-N", "-B", "-D", db, "-e", q}, tcexec.Multiplexed())
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(out)
		var lines []string // the client's warnings (stderr) are not part of the answer
		for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			if !strings.HasPrefix(l, "WARNING:") {
				lines = append(lines, l)
			}
		}
		s := strings.Join(lines, "\n")
		if code != 0 {
			t.Fatalf("%s: exit %d: %s", q, code, s)
		}
		return s
	}
	// The server is up once TCP answers (the init server listens on the socket only).
	deadline := time.Now().Add(3 * time.Minute)
	for {
		code, _, err := ctr.Exec(ctx, []string{"env", "MYSQL_PWD=" + password, client, "--protocol=tcp", "--host=127.0.0.1", "-uroot", "-e", "SELECT 1"})
		if err == nil && code == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the server never came up")
		}
		time.Sleep(time.Second)
	}

	sql("mysql", "CREATE DATABASE shop CHARACTER SET utf8mb4; CREATE DATABASE copy CHARACTER SET utf8mb4")
	sql("shop", "CREATE TABLE items (id int PRIMARY KEY, name text, bin blob); "+
		"INSERT INTO items VALUES (1,'héllo ✓ -- Dump completed', 0x00ff0d0a1a27), (2,'it''s ; \\\\! id', NULL); "+
		"CREATE VIEW v AS SELECT id FROM items; CREATE TRIGGER tr BEFORE INSERT ON items FOR EACH ROW SET NEW.name = NEW.name")
	sql("shop", "CREATE PROCEDURE p() SELECT id FROM items USE INDEX (PRIMARY)")
	const sum = "SELECT GROUP_CONCAT(CONCAT_WS('|', id, HEX(name), HEX(bin)) ORDER BY id) FROM items"
	want := sql("shop", sum)

	e, err := dockerexec.New(config.Executor{Type: "docker-exec", Container: ctr.GetContainerID()})
	if err != nil {
		t.Fatal(err)
	}
	db, err := mysql.New("shop", config.Database{Type: typ, User: "root", Database: "shop", PasswordEnv: "BUNKER_MYSQL_IT_PW"}, e)
	if err != nil {
		t.Fatal(err)
	}
	var dump bytes.Buffer
	if err := db.Backup(ctx, database.BackupOptions{}, &dump); err != nil {
		t.Fatal(err)
	}
	if err := db.Restore(ctx, database.RestoreOptions{TargetDB: "copy"}, bytes.NewReader(dump.Bytes()), detect.PlainSQL); err != nil {
		t.Fatal(err)
	}
	if got := sql("copy", sum); got != want {
		t.Errorf("restored %s, want %s", got, want)
	}
	if got := sql("copy", "SELECT count(*) FROM v"); got != "2" {
		t.Errorf("view: %s", got)
	}
	cut := dump.Bytes()[:dump.Len()-200]
	if err := db.Restore(ctx, database.RestoreOptions{TargetDB: "copy"}, bytes.NewReader(cut), detect.PlainSQL); err == nil {
		t.Error("a truncated dump restored without error")
	}

	// Hostile dumps: each must fail, and leave the other database alone.
	sql("mysql", "CREATE DATABASE prod; CREATE TABLE prod.t (x int); INSERT INTO prod.t VALUES (1); CREATE TABLE copy.leak (l text)")
	for name, stmt := range map[string]string{
		"use":        "USE `prod`;\nDELETE FROM t;",
		"local file": "LOAD DATA LOCAL INFILE '/etc/hostname' INTO TABLE leak;",
		"bad insert": "INSERT INTO items VALUES (1, 'secretvalue', NULL);",
	} {
		err := db.Restore(ctx, database.RestoreOptions{TargetDB: "copy"}, strings.NewReader(stmt+"\n-- Dump completed\n"), detect.PlainSQL)
		if err == nil || strings.Contains(err.Error(), "secretvalue") || strings.Contains(err.Error(), "'1'") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got := sql("mysql", "SELECT (SELECT count(*) FROM prod.t), (SELECT count(*) FROM copy.leak)"); got != "1\t0" {
		t.Errorf("rows in prod.t and copy.leak: %q", got)
	}
}
