package mysql

import (
	"context"
	"errors"
	"io"
	"os/exec"
	"reflect"
	"strings"
	"testing"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/database"
	"github.com/YOUR_ORG/bunker/internal/detect"
)

type fake struct {
	trailer string // the end of the fake dump
	version string
	missing bool
	argv    [][]string
	env     map[string]string
	stdin   string
}

func (f *fake) Describe() string { return "fake" }

func (f *fake) Run(_ context.Context, argv []string, env map[string]string, stdin io.Reader, stdout io.Writer) error {
	if f.missing {
		return &exec.Error{Name: argv[0], Err: exec.ErrNotFound}
	}
	f.argv, f.env = append(f.argv, argv), env
	if strings.HasPrefix(argv[len(argv)-1], "--execute=") {
		_, err := io.WriteString(stdout, f.version+"\n")
		return err
	}
	if strings.HasSuffix(argv[0], "dump") {
		_, err := io.WriteString(stdout, "CREATE TABLE a (x int);\n"+f.trailer)
		return err
	}
	if stdin != nil {
		b, err := io.ReadAll(stdin)
		f.stdin = string(b)
		return err
	}
	return nil
}

func driver(t *testing.T, typ string, f *fake) *Driver {
	t.Helper()
	d, err := New("shop", config.Database{Type: typ, Host: "db", Port: 3306, User: "backup", Database: "shop", PasswordEnv: "PW"}, f)
	if err != nil {
		t.Fatal(err)
	}
	d.getenv = func(string) string { return "s3cret" }
	return d
}

func TestBackupAndRestoreCommands(t *testing.T) {
	t.Parallel()

	conn := []string{"--no-defaults", "--host=db", "--protocol=tcp", "--port=3306", "--user=backup"}
	dumpFlags := []string{"--single-transaction", "--quick", "--routines", "--events", "--triggers", "--hex-blob", "--no-tablespaces"}
	for _, tt := range []struct {
		typ, version, client, dump string
		extra                      []string
	}{
		{Type, "8.4.1", "mysql", "mysqldump", []string{"--set-gtid-purged=OFF"}},
		{TypeMariaDB, "11.4.2-MariaDB", "mariadb", "mariadb-dump", nil},
	} {
		f := &fake{version: tt.version, trailer: "-- Dump completed\n"}
		d := driver(t, tt.typ, f)
		if err := d.Backup(context.Background(), database.BackupOptions{}, io.Discard); err != nil {
			t.Fatal(err)
		}
		want := append(append(append(append([]string{tt.dump}, conn...), dumpFlags...), tt.extra...), "shop")
		if got := f.argv[len(f.argv)-1]; !reflect.DeepEqual(got, want) {
			t.Errorf("dump argv = %v\nwant %v", got, want)
		}
		const dump = "CREATE TABLE a (x int);\n-- Dump completed on 2026-12-13\n"
		if err := d.Restore(context.Background(), database.RestoreOptions{TargetDB: "copy"}, strings.NewReader(dump), detect.PlainSQL); err != nil {
			t.Fatal(err)
		}
		want = append(append([]string{tt.client}, conn...), "--binary-mode", "--batch", "--local-infile=0", "--skip-force", "--database=copy")
		if got := f.argv[len(f.argv)-1]; !reflect.DeepEqual(got, want) {
			t.Errorf("restore argv = %v\nwant %v", got, want)
		}
		if f.stdin != dump || f.env["MYSQL_PWD"] != "s3cret" {
			t.Errorf("stdin = %q env = %v", f.stdin, f.env)
		}
		if strings.Contains(strings.Join(want, " "), "s3cret") {
			t.Error("password in argv")
		}
	}
}

func TestBackupWithoutTheClosingLineFails(t *testing.T) {
	t.Parallel()

	err := driver(t, Type, &fake{version: "8.4"}).Backup(context.Background(), database.BackupOptions{}, io.Discard)
	if !errors.Is(err, errTruncated) {
		t.Errorf("dump with no closing line: %v", err)
	}
}

func TestRefusals(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	err := driver(t, Type, &fake{version: "8.4"}).Restore(ctx, database.RestoreOptions{}, strings.NewReader("DROP TABLE a;\n"), detect.PlainSQL)
	if !errors.Is(err, errTruncated) {
		t.Errorf("cut off dump: %v", err)
	}
	for name, opts := range map[string]database.RestoreOptions{"clean": {Clean: true}, "create": {Create: true}, "bad target": {TargetDB: "-e"}} {
		if err := driver(t, Type, &fake{version: "8.4"}).Restore(ctx, opts, strings.NewReader("x"), detect.PlainSQL); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if err := driver(t, Type, &fake{}).Restore(ctx, database.RestoreOptions{}, strings.NewReader("x"), detect.PostgresCustom); err == nil {
		t.Error("a postgres archive was accepted")
	}
	if _, err := driver(t, Type, &fake{version: "11.4-MariaDB"}).Version(ctx); err == nil || !strings.Contains(err.Error(), "type: mariadb") {
		t.Errorf("wrong flavour: %v", err)
	}
	_, err = driver(t, Type, &fake{missing: true}).Version(ctx)
	var coded interface{ ExitCode() int }
	if !errors.As(err, &coded) || coded.ExitCode() != 5 {
		t.Errorf("missing tool: %v, want exit code 5", err)
	}
}
