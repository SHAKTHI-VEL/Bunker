//go:build integration

package mongodb_test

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
	"github.com/YOUR_ORG/bunker/internal/database/mongodb"
	"github.com/YOUR_ORG/bunker/internal/detect"
	"github.com/YOUR_ORG/bunker/internal/executor/dockerexec"
)

// A password with everything that could upset a shell, a here-document or YAML.
const password = `p w'"$(id) \n #: {x} END`

func TestRoundTrip(t *testing.T) {
	ctx := context.Background()
	ctr, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image: "mongo:7", // 8 does not start on Linux 6.19+ (SERVER-121912)
			Env:   map[string]string{"MONGO_INITDB_ROOT_USERNAME": "root", "MONGO_INITDB_ROOT_PASSWORD": password},
		},
		Started: true,
	})
	testcontainers.CleanupContainer(t, ctr)
	if err != nil {
		t.Fatal(err)
	}
	try := func(js string) (string, int) {
		code, out, err := ctr.Exec(ctx, []string{"sh", "-c",
			`mongosh --quiet --host 127.0.0.1 -u root -p "$MONGO_INITDB_ROOT_PASSWORD" --authenticationDatabase admin --eval "$1"`, "sh", js}, tcexec.Multiplexed())
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(out)
		return strings.TrimSpace(string(b)), code
	}
	js := func(s string) string {
		t.Helper()
		out, code := try(s)
		if code != 0 {
			t.Fatalf("%s: %s", s, out)
		}
		return out
	}
	// The real server listens on TCP only after the init scripts have run.
	for deadline := time.Now().Add(3 * time.Minute); ; time.Sleep(time.Second) {
		if _, code := try("1"); code == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the server never came up")
		}
	}
	js(`const d = db.getSiblingDB("shop");
		d.items.insertMany([...Array(5000).keys()].map(i => ({_id: i, name: "héllo " + i, bin: Buffer.from([0,255,13,10,i%256])})));
		d.items.createIndex({name: 1}); d.other.insertOne({_id: 1})`)
	sum := func(name string) string {
		return js(`const d = db.getSiblingDB("` + name + `"); const h = x => require("crypto").createHash("sha256").update(EJSON.stringify(x)).digest("hex");
			print([d.items.countDocuments(), d.items.getIndexes().length, d.other.countDocuments(), h(d.items.find().sort({_id: 1}).toArray())].join(" "))`)
	}
	want := sum("shop")

	e, err := dockerexec.New(config.Executor{Type: "docker-exec", Container: ctr.GetContainerID()})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("BUNKER_MONGO_IT_PW", password)
	cfg := config.Database{Type: mongodb.Type, User: "root", Database: "shop", PasswordEnv: "BUNKER_MONGO_IT_PW"}
	db, err := mongodb.New("shop", cfg, e)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := db.Version(ctx); err != nil || !strings.HasPrefix(v, "7.") {
		t.Fatalf("Version = %q, %v", v, err)
	}
	var dump bytes.Buffer
	if err := db.Backup(ctx, database.BackupOptions{}, &dump); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(dump.String(), detect.MagicMongoArchive) {
		t.Fatalf("archive starts with %x", dump.Bytes()[:4])
	}
	restore := func(opts database.RestoreOptions, b []byte) error {
		return db.Restore(ctx, opts, bytes.NewReader(b), detect.MongoArchive)
	}
	if err := restore(database.RestoreOptions{TargetDB: "copy"}, dump.Bytes()); err != nil {
		t.Fatal(err)
	}
	if got := sum("copy"); got != want {
		t.Errorf("copy = %s, want %s", got, want)
	}
	// Over existing documents: fails without --clean, replaces with it.
	if err := restore(database.RestoreOptions{TargetDB: "copy"}, dump.Bytes()); err == nil {
		t.Error("restoring over existing documents reported success")
	}
	js(`db.getSiblingDB("copy").items.deleteMany({_id: {$lt: 100}})`)
	if err := restore(database.RestoreOptions{TargetDB: "copy", Clean: true}, dump.Bytes()); err != nil {
		t.Fatal(err)
	}
	if got := sum("copy"); got != want {
		t.Errorf("after --clean: %s, want %s", got, want)
	}
	for name, cut := range map[string]int{"half": dump.Len() / 2, "no terminator": dump.Len() - 4, "last block": dump.Len() - 100} {
		if err := restore(database.RestoreOptions{TargetDB: "cut", Clean: true}, dump.Bytes()[:cut]); err == nil {
			t.Errorf("a truncated archive (%s) restored without error", name)
		}
	}

	typo := cfg
	typo.Database = "shpo"
	missing, _ := mongodb.New("shop", typo, e)
	if err := missing.Backup(ctx, database.BackupOptions{}, io.Discard); err == nil {
		t.Error("a database that does not exist was backed up")
	}
	js(`db.getSiblingDB("copy").system.js.insertOne({_id: "f", value: Code("function(){}")})`)
	if err := restore(database.RestoreOptions{TargetDB: "copy", Clean: true}, dump.Bytes()); err == nil || !strings.Contains(err.Error(), "stored JavaScript") {
		t.Errorf("--clean over stored JavaScript: %v", err)
	}

	bad := cfg
	bad.PasswordEnv = "BUNKER_MONGO_IT_BAD"
	t.Setenv("BUNKER_MONGO_IT_BAD", "wrong-guess")
	wrong, _ := mongodb.New("shop", bad, e)
	if _, err := wrong.Version(ctx); err == nil || strings.Contains(err.Error(), "wrong-guess") {
		t.Errorf("wrong password: %v", err)
	}
}
