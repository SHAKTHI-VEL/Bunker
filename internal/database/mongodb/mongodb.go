// Package mongodb backs up and restores one MongoDB database as a mongodump
// archive, with mongodump, mongorestore and mongosh.
//
// The MongoDB tools take a password only on the command line or from a config
// file, so a small sh wrapper hands them the file through a file descriptor:
// the password travels in the environment, never in argv and never in a file
// bunker leaves behind. mongosh reads it from the environment too.
package mongodb

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/database"
	"github.com/YOUR_ORG/bunker/internal/detect"
	"github.com/YOUR_ORG/bunker/internal/executor"
)

// Type is the database type name used in config and the registry.
const Type = "mongodb"

const (
	// Both names hold "password", so executors mask their values in errors.
	envPassword = "BUNKER_MONGO_PASSWORD"
	envConfig   = "BUNKER_MONGO_PASSWORD_CONFIG"

	// withConfig runs "$@" with a --config file, read from fd 3, holding the
	// password. The expansion inside the here-document is not evaluated again.
	withConfig = `exec 3<<END
$` + envConfig + `
END
exec "$@" --config=/dev/fd/3`

	// answerMark starts the lines of versionScript's answer: mongosh also prints warnings to stdout
	// (for example when its home folder is read-only).
	answerMark = "bunker-answer:"
	// versionScript gets every setting from the environment: nothing to inject.
	versionScript = `const e = process.env;
const m = new Mongo("mongodb://" + e.BUNKER_MONGO_ADDR + "/?directConnection=true");
if (e.BUNKER_MONGO_USER) m.getDB(e.BUNKER_MONGO_AUTHDB).auth(e.BUNKER_MONGO_USER, e.` + envPassword + `);
print("` + answerMark + `" + m.getDB("admin").runCommand({buildInfo: 1}).version);
if (e.BUNKER_MONGO_ASK) {
  const d = m.getDB(e.BUNKER_MONGO_DB);
  print("` + answerMark + `" + (e.BUNKER_MONGO_ASK === "collections" ? d.getCollectionNames().length : d.getCollection("system.js").countDocuments()));
}`
)

// Driver backs up and restores one MongoDB database.
type Driver struct {
	name   string
	cfg    config.Database
	exec   executor.Executor
	getenv func(string) string
}

var _ database.Database = (*Driver)(nil)

// New returns a driver for the config entry name. exec runs the client tools.
func New(name string, cfg config.Database, e executor.Executor) (*Driver, error) {
	if e == nil {
		return nil, errors.New("no executor given")
	}
	if err := checkName("database", cfg.Database); err != nil {
		return nil, err
	}
	return &Driver{name: name, cfg: cfg, exec: e, getenv: os.Getenv}, nil
}

// Factory is the database.Factory for type "mongodb".
func Factory(name string, cfg config.Database, e executor.Executor) (database.Database, error) {
	return New(name, cfg, e)
}

// Name implements database.Database.
func (d *Driver) Name() string { return d.name }

// checkName applies MongoDB's database name rules. They also keep "$" and "."
// out of the namespace patterns a restore builds.
func checkName(what, v string) error {
	if v == "" || strings.HasPrefix(v, "-") || strings.ContainsAny(v, "/\\. \"$*<>:|?") ||
		strings.ContainsFunc(v, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return fmt.Errorf("invalid %s %q: not a MongoDB database name", what, v)
	}
	return nil
}

func (d *Driver) authDB() string {
	if d.cfg.AuthDatabase != "" {
		return d.cfg.AuthDatabase
	}
	return "admin"
}

func (d *Driver) password() (string, error) {
	if d.cfg.PasswordEnv == "" {
		return "", nil
	}
	pw := d.getenv(d.cfg.PasswordEnv)
	if pw == "" {
		return "", fmt.Errorf("environment variable %s (databases.%s.password_env) is not set: export it in the environment bunker runs in", d.cfg.PasswordEnv, d.name)
	}
	return pw, nil
}

// tool builds the command line and environment for mongodump or mongorestore.
func (d *Driver) tool(name string, args ...string) (argv []string, env map[string]string, err error) {
	argv = []string{name, "--archive"}
	if d.cfg.Host != "" {
		argv = append(argv, "--host="+d.cfg.Host)
	}
	if d.cfg.Port > 0 {
		argv = append(argv, "--port="+strconv.Itoa(d.cfg.Port))
	}
	if d.cfg.User != "" {
		argv = append(argv, "--username="+d.cfg.User, "--authenticationDatabase="+d.authDB())
	}
	argv = append(argv, args...)
	pw, err := d.password()
	if err != nil {
		return nil, nil, err
	}
	env = map[string]string{}
	if pw != "" {
		quoted, err := json.Marshal(pw) // a JSON string is a YAML string
		if err != nil {
			return nil, nil, errors.New("the password cannot be encoded")
		}
		env[envConfig] = "password: " + string(quoted)
		env[envPassword] = pw // so that an echo of the bare password is masked too
		argv = append([]string{"sh", "-c", withConfig, "sh"}, argv...)
	}
	return argv, env, nil
}

// missingTool turns "not found on this host" into the exit code 5 error.
type missingTool struct {
	tool string
	err  error
}

func (e *missingTool) Error() string {
	return fmt.Sprintf("%s is not installed: run ./scripts/install-db-client.sh mongodb yourself (local executor), or set executor.type: docker-exec to use the ones in the database's container: %v", e.tool, e.err)
}
func (e *missingTool) Unwrap() error { return e.err }

// ExitCode is the process exit code for a missing dependency.
func (e *missingTool) ExitCode() int { return 5 }

// tools binds the executor to the client tools of one server release. tag is
// "latest" until the server has said which release it is.
func (d *Driver) tools(tag string) executor.Executor {
	return executor.ForToolset(d.exec, executor.Toolset{Image: "mongo", Tag: tag,
		Names: []string{"mongodump", "mongorestore", "mongosh"}, Install: Type, Loopback: executor.Loopback(d.cfg.Host)})
}

// toolsFor is tools for a server version such as "7.0.12".
func (d *Driver) toolsFor(version string) executor.Executor {
	if release := releaseRe.FindString(version); release != "" {
		return d.tools(release)
	}
	return d.tools("latest")
}

var releaseRe = regexp.MustCompile(`^\d+\.\d+`)

func run(ctx context.Context, ex executor.Executor, tool string, argv []string, env map[string]string, stdin io.Reader, stdout io.Writer) error {
	err := ex.Run(ctx, argv, env, stdin, stdout)
	// In a container or pod, and behind the sh wrapper, a missing tool is exit status 127.
	if errors.Is(err, exec.ErrNotFound) || (err != nil && strings.Contains(err.Error(), "exit status 127")) {
		return &missingTool{tool: tool, err: err}
	}
	return err
}

// Version implements database.Database.
func (d *Driver) Version(ctx context.Context) (string, error) {
	answer, err := d.query(ctx, "", "")
	if err != nil {
		return "", err
	}
	return answer[0], nil
}

// query returns the server version and, when ask is "collections" or
// "functions", how many of those the database db has.
func (d *Driver) query(ctx context.Context, ask, db string) ([]string, error) {
	pw, err := d.password()
	if err != nil {
		return nil, err
	}
	host, port := d.cfg.Host, d.cfg.Port
	if host == "" {
		host = "127.0.0.1"
	}
	if port == 0 {
		port = 27017
	}
	env := map[string]string{"BUNKER_MONGO_ADDR": net.JoinHostPort(host, strconv.Itoa(port))}
	if d.cfg.User != "" {
		env["BUNKER_MONGO_USER"], env["BUNKER_MONGO_AUTHDB"], env[envPassword] = d.cfg.User, d.authDB(), pw
	}
	want := 1
	if ask != "" {
		env["BUNKER_MONGO_ASK"], env["BUNKER_MONGO_DB"], want = ask, db, 2
	}
	out := &shortBuffer{}
	argv := []string{"mongosh", "--nodb", "--quiet", "--norc", "--eval", versionScript}
	probe := d.tools("latest")
	if err := run(ctx, probe, "mongosh", argv, env, nil, out); err != nil {
		return nil, fmt.Errorf("querying the server version of %q via %s: %w", d.name, probe.Describe(), err)
	}
	var answer []string
	for _, line := range strings.Split(out.b.String(), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), answerMark); ok {
			answer = append(answer, v)
		}
	}
	if len(answer) != want {
		return nil, fmt.Errorf("querying the server version of %q: unexpected answer", d.name)
	}
	return answer, nil
}

type shortBuffer struct{ b strings.Builder }

func (s *shortBuffer) Write(p []byte) (int, error) {
	if s.b.Len()+len(p) > 4096 {
		return 0, errors.New("unexpectedly long output")
	}
	return s.b.Write(p)
}

// Backup implements database.Database. The archive streams to w. It is not a
// point-in-time snapshot: collections are read one after another.
func (d *Driver) Backup(ctx context.Context, opts database.BackupOptions, w io.Writer) error {
	if opts.Format != "" && opts.Format != database.FormatArchive {
		return fmt.Errorf("mongodb backups are archives: format %q is not available", opts.Format)
	}
	if w == nil {
		return errors.New("backup: no output writer")
	}
	answer, err := d.query(ctx, "collections", d.cfg.Database)
	if err != nil {
		return err
	}
	version := answer[0]
	// mongodump exits 0 for a database that does not exist. Such a "good" empty
	// backup would let retention remove the real ones.
	if answer[1] == "0" {
		return fmt.Errorf("database %q has no collections: check databases.%s.database", d.cfg.Database, d.name)
	}
	argv, env, err := d.tool("mongodump", "--db="+d.cfg.Database)
	if err != nil {
		return err
	}
	ex := d.toolsFor(version)
	if err := run(ctx, ex, "mongodump", argv, env, nil, w); err != nil {
		return fmt.Errorf("mongodump of %q (server %s) via %s: %w", d.name, version, ex.Describe(), err)
	}
	return nil
}

// Restore implements database.Database.
func (d *Driver) Restore(ctx context.Context, opts database.RestoreOptions, r io.Reader, f detect.Format) error {
	if f != detect.MongoArchive {
		return fmt.Errorf("cannot restore a %q stream into mongodb: it takes a mongodump archive", f)
	}
	if opts.Create || opts.Jobs > 1 || opts.SingleTransaction {
		return errors.New("create, jobs and single-transaction are not available for mongodb: databases and collections are created as needed")
	}
	if r == nil {
		return errors.New("restore: no input reader")
	}
	target := opts.TargetDB
	if target == "" {
		target = d.cfg.Database
	}
	if err := checkName("target database", target); err != nil {
		return err
	}
	ask := ""
	if opts.Clean {
		ask = "functions"
	}
	answer, err := d.query(ctx, ask, target)
	if err != nil {
		return err
	}
	version := answer[0]
	// --drop cannot drop system.js, so its documents would collide half way in.
	if opts.Clean && answer[1] != "0" {
		return fmt.Errorf("database %q has stored JavaScript, which --clean cannot replace: run db.getSiblingDB(%q).system.js.deleteMany({}) first", target, target)
	}
	// The rename covers whatever database the archive holds, so the data always
	// lands in the named target and nowhere else. Without --stopOnError,
	// mongorestore skips documents it cannot insert and still exits 0.
	args := []string{"--stopOnError", "--nsFrom=$db$.$coll$", "--nsTo=" + target + ".$coll$"}
	if opts.Clean {
		args = append(args, "--drop")
	}
	argv, env, err := d.tool("mongorestore", args...)
	if err != nil {
		return err
	}
	ex := d.toolsFor(version)
	if err := run(ctx, ex, "mongorestore", argv, env, r, io.Discard); err != nil {
		return fmt.Errorf("mongorestore into database %q (server %s) via %s; the database may be partly restored: %w", target, version, ex.Describe(), err)
	}
	return nil
}
