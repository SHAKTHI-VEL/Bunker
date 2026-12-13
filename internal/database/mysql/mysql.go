// Package mysql backs up and restores MySQL and MariaDB databases as plain SQL,
// with mysqldump/mysql (type "mysql") or mariadb-dump/mariadb (type "mariadb").
//
// The password travels in MYSQL_PWD (or a --defaults-file passfile),
// never in argv. Unlike PostgreSQL, a restore is not all-or-nothing: MySQL
// commits every DDL statement at once, so a failed restore leaves the target
// partly restored.
package mysql

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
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

// The database type names used in config and the registry.
const (
	Type        = "mysql"
	TypeMariaDB = "mariadb"
)

// CompleteMarker ends every dump mysqldump and mariadb-dump finish writing.
const CompleteMarker = "-- Dump completed"

var errTruncated = errors.New("the dump ends without the \"" + CompleteMarker + "\" line: it is truncated or was not written by mysqldump")

// switchRe matches the lines "mysqldump --databases" writes to change, create
// or drop a database. A dump of one database has none. Row data cannot start a
// line with them, because the dump tools escape newlines.
var switchRe = regexp.MustCompile("^(USE `(``|[^`])*`;\r?\n|CREATE DATABASE /\\*!32312 |/\\*!40000 DROP DATABASE )")

var errOtherDatabase = errors.New("the dump creates, drops or switches to a database of its own (mysqldump --databases or --all-databases): restore only takes a dump of one database")

// oneDatabase passes a dump through and fails at the first line that would
// leave the target database, before that line reaches the client.
type oneDatabase struct {
	r    *bufio.Reader
	rest []byte
	mid  bool // inside a line longer than the buffer
	err  error
}

func (o *oneDatabase) Read(p []byte) (int, error) {
	if len(o.rest) == 0 && o.err == nil {
		line, err := o.r.ReadSlice('\n')
		if !o.mid && switchRe.Match(line) {
			o.err = errOtherDatabase
			return 0, o.err
		}
		if o.mid = errors.Is(err, bufio.ErrBufferFull); o.mid {
			err = nil
		}
		o.rest, o.err = line, err
	}
	if len(o.rest) == 0 {
		return 0, o.err
	}
	n := copy(p, o.rest)
	o.rest = o.rest[n:]
	return n, nil
}

// switchCheck looks for switchRe in a dump as it is written, so that a dump
// restore would refuse (a routine comment can hold such a line) fails while the
// database still exists.
type switchCheck struct {
	line  []byte // the start of the current line
	found bool
}

func (c *switchCheck) Write(p []byte) (int, error) {
	const keep = 512 // longer than any line switchRe can match whole
	n := len(p)
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		part := p
		if i >= 0 {
			part = p[:i+1]
		}
		c.line = append(c.line, part[:min(len(part), keep-len(c.line))]...)
		if i < 0 {
			break
		}
		c.found = c.found || switchRe.Match(c.line)
		c.line, p = c.line[:0], p[i+1:]
	}
	return n, nil
}

// Driver backs up and restores one MySQL or MariaDB database.
type Driver struct {
	name         string
	cfg          config.Database
	exec         executor.Executor
	client, dump string // tool names
	getenv       func(string) string
}

var _ database.Database = (*Driver)(nil)

// New returns a driver for the config entry name. exec runs the client tools.
func New(name string, cfg config.Database, e executor.Executor) (*Driver, error) {
	if e == nil {
		return nil, errors.New("no executor given")
	}
	if err := checkIdent("database", cfg.Database); err != nil {
		return nil, err
	}
	d := &Driver{name: name, cfg: cfg, exec: e, client: "mysql", dump: "mysqldump", getenv: os.Getenv}
	if cfg.Type == TypeMariaDB {
		d.client, d.dump = "mariadb", "mariadb-dump"
	}
	return d, nil
}

// Factory is the database.Factory for both types.
func Factory(name string, cfg config.Database, e executor.Executor) (database.Database, error) {
	return New(name, cfg, e)
}

// Name implements database.Database.
func (d *Driver) Name() string { return d.name }

// checkIdent rejects names the tools would read as something else.
func checkIdent(what, v string) error {
	if v == "" || strings.HasPrefix(v, "-") || strings.ContainsFunc(v, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return fmt.Errorf("invalid %s %q: must not be empty, start with '-' or hold control characters", what, v)
	}
	return nil
}

// command builds the tool's connection arguments and environment. None of
// them is a secret; values are attached to their flag so none can act as one.
func (d *Driver) command(tool string) (argv []string, env map[string]string, err error) {
	argv, env = []string{tool}, map[string]string{}
	// Must come first. Option files on the machine (such as ~/.my.cnf) could
	// hide errors with "force", leave the dump's end off or redirect the connection.
	if d.cfg.Passfile != "" {
		argv = append(argv, "--defaults-file="+d.cfg.Passfile)
	} else {
		argv = append(argv, "--no-defaults")
	}
	host := d.cfg.Host
	if host == "" && d.cfg.Port > 0 && d.cfg.Port != 3306 {
		host = "127.0.0.1" // the default socket would ignore the port
	}
	if host == "" && (d.cfg.Executor.Type == "docker-sidecar" || d.cfg.Executor.Type == "auto") {
		host = "127.0.0.1" // a sidecar shares the target's network but not its socket
	}
	if host != "" {
		argv = append(argv, "--host="+host, "--protocol=tcp")
		if d.cfg.Port > 0 {
			argv = append(argv, "--port="+strconv.Itoa(d.cfg.Port))
		}
	}
	if d.cfg.User != "" {
		argv = append(argv, "--user="+d.cfg.User)
	}
	if d.cfg.PasswordEnv != "" {
		pw := d.getenv(d.cfg.PasswordEnv)
		if pw == "" {
			return nil, nil, fmt.Errorf("environment variable %s (databases.%s.password_env) is not set: export it in the environment bunker runs in", d.cfg.PasswordEnv, d.name)
		}
		env["MYSQL_PWD"] = pw
	}
	return argv, env, nil
}

// missingTool turns "not found on this host" into the exit code 5 error.
type missingTool struct {
	tool string
	err  error
}

func (e *missingTool) Error() string {
	db := "mysql"
	if strings.HasPrefix(e.tool, "mariadb") {
		db = "mariadb"
	}
	return fmt.Sprintf("%s is not installed: check that databases.*.type (mysql or mariadb) matches your server, then run ./scripts/install-db-client.sh %s yourself (local executor), or set executor.type: docker-exec to use the ones in the database's container: %v", e.tool, db, e.err)
}
func (e *missingTool) Unwrap() error { return e.err }

// ExitCode is the process exit code for a missing dependency.
func (e *missingTool) ExitCode() int { return 5 }

// tools binds the executor to the client tools of one server release. tag is
// "lts" until the server has said which release it is.
func (d *Driver) tools(tag string) executor.Executor {
	t := executor.Toolset{Image: d.cfg.Type, Tag: tag, Names: []string{d.dump, d.client}, Install: d.cfg.Type, Loopback: executor.Loopback(d.cfg.Host)}
	if d.cfg.Type == Type {
		t.Reject = "MariaDB"
	}
	return executor.ForToolset(d.exec, t)
}

var releaseRe = regexp.MustCompile(`^\d+\.\d+`)

func run(ctx context.Context, ex executor.Executor, argv []string, env map[string]string, stdin io.Reader, stdout io.Writer) error {
	err := ex.Run(ctx, argv, env, stdin, stdout)
	// Inside a container or pod a missing tool is exit status 127.
	if errors.Is(err, exec.ErrNotFound) || (err != nil && strings.Contains(err.Error(), "exit status 127")) {
		return &missingTool{tool: argv[0], err: err}
	}
	return err
}

// Version implements database.Database.
func (d *Driver) Version(ctx context.Context) (string, error) {
	v, _, err := d.connect(ctx)
	return v, err
}

// connect asks the server for its version and returns the executor to use for it.
func (d *Driver) connect(ctx context.Context) (string, executor.Executor, error) {
	argv, env, err := d.command(d.client)
	if err != nil {
		return "", nil, err
	}
	argv = append(argv, "--batch", "--skip-column-names", "--execute=SELECT VERSION()")
	probe := d.tools("lts")
	out := &shortBuffer{}
	if err := run(ctx, probe, argv, env, nil, out); err != nil {
		return "", nil, fmt.Errorf("querying the server version of %q via %s: %w", d.name, probe.Describe(), err)
	}
	v := strings.TrimSpace(out.b.String())
	if v == "" {
		return "", nil, fmt.Errorf("querying the server version of %q: empty answer", d.name)
	}
	// The two dumps differ enough that the wrong tools make unrestorable files.
	if maria := strings.Contains(v, "MariaDB"); maria != (d.cfg.Type == TypeMariaDB) {
		want := Type
		if maria {
			want = TypeMariaDB
		}
		return "", nil, fmt.Errorf("%q runs %s: set databases.%s.type: %s", d.name, v, d.name, want)
	}
	release := releaseRe.FindString(v)
	if release == "" {
		return "", nil, fmt.Errorf("querying the server version of %q: unexpected answer", d.name)
	}
	return v, d.tools(release), nil
}

type shortBuffer struct{ b strings.Builder }

func (s *shortBuffer) Write(p []byte) (int, error) {
	if s.b.Len()+len(p) > 4096 {
		return 0, errors.New("unexpectedly long output")
	}
	return s.b.Write(p)
}

// Backup implements database.Database. The dump streams to w.
func (d *Driver) Backup(ctx context.Context, opts database.BackupOptions, w io.Writer) error {
	if opts.Format != "" && opts.Format != database.FormatPlain {
		return fmt.Errorf("%s backups are plain SQL: format %q is not available", d.cfg.Type, opts.Format)
	}
	if w == nil {
		return errors.New("backup: no output writer")
	}
	version, ex, err := d.connect(ctx)
	if err != nil {
		return err
	}
	argv, env, err := d.command(d.dump)
	if err != nil {
		return err
	}
	argv = append(argv,
		"--single-transaction", "--quick", // a consistent InnoDB snapshot, streamed row by row
		"--routines", "--events", "--triggers", "--hex-blob",
		"--no-tablespaces") // tablespace statements need the PROCESS privilege
	if d.cfg.Type == Type {
		argv = append(argv, "--set-gtid-purged=OFF") // otherwise the dump cannot be restored beside its source
	}
	argv = append(argv, d.cfg.Database)
	tail := &database.Tail{}
	check := &switchCheck{}
	err = run(ctx, ex, argv, env, nil, io.MultiWriter(w, tail, check))
	if err == nil && !tail.LastLineStarts(CompleteMarker) {
		err = errTruncated // never keep a backup that restore would refuse
	}
	if err == nil && check.found {
		err = errors.New("a routine or trigger holds a line that reads as a USE or database statement, so restore would refuse this dump: change that line in the routine")
	}
	if err != nil {
		return fmt.Errorf("%s of %q (server %s) via %s: %w", d.dump, d.name, version, ex.Describe(), err)
	}
	return nil
}

// Restore implements database.Database. The target database must exist.
func (d *Driver) Restore(ctx context.Context, opts database.RestoreOptions, r io.Reader, f detect.Format) error {
	if f != detect.PlainSQL {
		return fmt.Errorf("cannot restore a %q stream into %s: it takes plain SQL", f, d.cfg.Type)
	}
	if opts.Clean || opts.Create || opts.Jobs > 1 {
		return fmt.Errorf("clean, create and jobs are not available for %s: the dump already replaces its tables, and the target database must exist", d.cfg.Type)
	}
	if r == nil {
		return errors.New("restore: no input reader")
	}
	target := opts.TargetDB
	if target == "" {
		target = d.cfg.Database
	}
	if err := checkIdent("target database", target); err != nil {
		return err
	}
	version, ex, err := d.connect(ctx)
	if err != nil {
		return err
	}
	argv, env, err := d.command(d.client)
	if err != nil {
		return err
	}
	// binary-mode: the client must not run its own commands (such as \! for a shell) found in a dump.
	// local-infile: a hostile dump must not read files from this machine.
	// Not --one-database: without a USE line it skips every statement and exits 0.
	argv = append(argv, "--binary-mode", "--batch", "--local-infile=0", "--skip-force", "--database="+target)
	in := &oneDatabase{r: bufio.NewReaderSize(database.RequireLastLine(r, CompleteMarker, errTruncated), 64<<10)}
	if err := run(ctx, ex, argv, env, in, io.Discard); err != nil {
		return fmt.Errorf("%s into database %q (server %s) via %s; the database may be partly restored: %w", d.client, target, version, ex.Describe(), err)
	}
	return nil
}
