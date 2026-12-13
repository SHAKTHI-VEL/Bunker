package mongodb

import (
	"context"
	"errors"
	"io"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/database"
	"github.com/YOUR_ORG/bunker/internal/detect"
)

type fake struct {
	argv  [][]string
	env   []map[string]string
	fail  error
	count string // the answer to "how many"; "" means 1
}

func (f *fake) Describe() string { return "fake" }

func (f *fake) Run(_ context.Context, argv []string, env map[string]string, stdin io.Reader, stdout io.Writer) error {
	f.argv, f.env = append(f.argv, argv), append(f.env, env)
	if f.fail != nil {
		return f.fail
	}
	if argv[0] == "mongosh" {
		out := "Warning: Could not access file: mkdir '/home/x/.mongodb'\n" + answerMark + "7.0.1\n"
		if env["BUNKER_MONGO_ASK"] != "" {
			n := f.count
			if n == "" {
				n = "1"
			}
			if env["BUNKER_MONGO_ASK"] == "functions" && f.count == "" {
				n = "0"
			}
			out += answerMark + n + "\n"
		}
		_, err := io.WriteString(stdout, out)
		return err
	}
	if stdin != nil {
		_, err := io.Copy(io.Discard, stdin)
		return err
	}
	return nil
}

const secret = "s3cret \"x\"\nsecond"

func driver(t *testing.T, f *fake) *Driver {
	t.Helper()
	d, err := New("shop", config.Database{Type: Type, Host: "db", Port: 27017, User: "backup", Database: "shop", PasswordEnv: "PW"}, f)
	if err != nil {
		t.Fatal(err)
	}
	d.getenv = func(string) string { return secret }
	return d
}

func TestCommands(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := &fake{}
	d := driver(t, f)
	if err := d.Backup(ctx, database.BackupOptions{}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := d.Restore(ctx, database.RestoreOptions{TargetDB: "copy", Clean: true}, strings.NewReader("x"), detect.MongoArchive); err != nil {
		t.Fatal(err)
	}
	conn := []string{"--archive", "--host=db", "--port=27017", "--username=backup", "--authenticationDatabase=admin"}
	wrap := []string{"sh", "-c", withConfig, "sh"}
	dump := slices.Concat(wrap, []string{"mongodump"}, conn, []string{"--db=shop"})
	restore := slices.Concat(wrap, []string{"mongorestore"}, conn,
		[]string{"--stopOnError", "--nsFrom=$db$.$coll$", "--nsTo=copy.$coll$", "--drop"})
	if !slices.Equal(f.argv[1], dump) || !slices.Equal(f.argv[3], restore) {
		t.Errorf("dump = %q\nrestore = %q", f.argv[1], f.argv[3])
	}
	for _, argv := range f.argv {
		if strings.Contains(strings.Join(argv, " "), "s3cret") {
			t.Errorf("password in argv: %q", argv)
		}
	}
	// One line, so that it survives the here-document and kube-exec.
	if got, want := f.env[1][envConfig], `password: "s3cret \"x\"\nsecond"`; got != want {
		t.Errorf("config = %q, want %q", got, want)
	}
}

func TestRefusals(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := &fake{}
	d := driver(t, f)
	for name, tc := range map[string]struct {
		opts   database.RestoreOptions
		format detect.Format
	}{
		"sql stream": {format: detect.PlainSQL},
		"create":     {database.RestoreOptions{Create: true}, detect.MongoArchive},
		"namespace":  {database.RestoreOptions{TargetDB: "a.b"}, detect.MongoArchive},
		"pattern":    {database.RestoreOptions{TargetDB: "$db$"}, detect.MongoArchive},
		"flag":       {database.RestoreOptions{TargetDB: "-v"}, detect.MongoArchive},
	} {
		if err := d.Restore(ctx, tc.opts, strings.NewReader("x"), tc.format); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := d.Backup(ctx, database.BackupOptions{Format: database.FormatPlain}, io.Discard); err == nil {
		t.Error("plain format accepted")
	}
	if len(f.argv) != 0 {
		t.Errorf("tools ran: %q", f.argv)
	}
}

func TestEmptyDatabaseAndStoredJavaScript(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := &fake{count: "0"}
	if err := driver(t, f).Backup(ctx, database.BackupOptions{}, io.Discard); err == nil || len(f.argv) != 1 {
		t.Errorf("empty database: %v after %q", err, f.argv)
	}
	f = &fake{count: "2"}
	err := driver(t, f).Restore(ctx, database.RestoreOptions{Clean: true}, strings.NewReader("x"), detect.MongoArchive)
	if err == nil || len(f.argv) != 1 {
		t.Errorf("--clean over stored JavaScript: %v after %q", err, f.argv)
	}
}

func TestMissingToolExit5(t *testing.T) {
	t.Parallel()
	for _, fail := range []error{exec.ErrNotFound, errors.New("running mongosh in the container: exit status 127")} {
		d := driver(t, &fake{fail: fail})
		_, err := d.Version(context.Background())
		var coded interface{ ExitCode() int }
		if !errors.As(err, &coded) || coded.ExitCode() != 5 {
			t.Errorf("%v: %v", fail, err)
		}
		err = run(context.Background(), d.exec, "mongodump", []string{"sh"}, nil, nil, io.Discard)
		if !errors.As(err, &coded) || coded.ExitCode() != 5 {
			t.Errorf("wrapped %v: %v", fail, err)
		}
	}
}
