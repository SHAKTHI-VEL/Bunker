// Package postgres is the PostgreSQL driver. It builds pg_dump, pg_restore and
// psql command lines and runs them through an executor, so the same code works
// on the host, inside the database's container, or in a sidecar.
//
// Conventions:
//   - Tools are named bare ("pg_dump"). The executor decides where they come
//     from (the auto and local executors replace them with full paths found
//     by internal/pgtools; Docker executors use the container's own).
//   - Connection settings (host, port, user, database) and the password travel
//     in PG* environment variables, never in argv. That keeps secrets out of
//     process listings and makes a hostile name unable to act as a flag.
//   - Dumps and restores stream through the executor; nothing is buffered or
//     written to a temporary file.
package postgres

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/database"
	"github.com/YOUR_ORG/bunker/internal/detect"
	"github.com/YOUR_ORG/bunker/internal/executor"
)

// Type is the database type name used in config and the registry.
const Type = "postgres"

const (
	maintenanceDB     = "postgres" // where pg_restore --create connects
	connectTimeoutSec = "10"
	maxVersionOutput  = 4096
	minServerNum      = 100000 // PostgreSQL 10: older majors have no usable sidecar image tag

	// completeMarker ends every plain dump pg_dump finishes writing.
	completeMarker = "-- PostgreSQL database dump complete"
)

// errTruncatedPlain is returned in place of the end of a plain dump that lacks
// pg_dump's completion marker. The restore tool then never sees a clean end
// of input, so a single-transaction restore rolls back instead of committing.
var errTruncatedPlain = errors.New("plain dump ends without pg_dump's completion marker (\"" + completeMarker + "\"): it is truncated or was not written by pg_dump")

// Driver backs up and restores one PostgreSQL database.
type Driver struct {
	name   string
	cfg    config.Database
	exec   executor.Executor
	getenv func(string) string
}

var _ database.Database = (*Driver)(nil)

// New returns a driver for the config entry name. exec runs the client tools.
func New(name string, cfg config.Database, exec executor.Executor) (*Driver, error) {
	if exec == nil {
		return nil, errors.New("no executor given")
	}
	if err := checkIdent("database", cfg.Database); err != nil {
		return nil, err
	}
	return &Driver{name: name, cfg: cfg, exec: exec, getenv: os.Getenv}, nil
}

// Factory is the database.Factory for type "postgres".
func Factory(name string, cfg config.Database, exec executor.Executor) (database.Database, error) {
	return New(name, cfg, exec)
}

// Name implements database.Database.
func (d *Driver) Name() string { return d.name }

// checkIdent rejects names libpq would treat specially: an empty name, a name
// that starts with "-", one holding "=" or control characters, or a URI. The
// config validator checks the same; this is the last line of defence for
// values that come from flags such as --target-db.
func checkIdent(what, v string) error {
	switch {
	case v == "":
		return fmt.Errorf("invalid %s: empty", what)
	case strings.HasPrefix(v, "-"):
		return fmt.Errorf("invalid %s %q: must not start with '-'", what, v)
	case strings.Contains(v, "="):
		return fmt.Errorf("invalid %s %q: must not contain '=' (libpq would read it as a connection string)", what, v)
	case strings.HasPrefix(v, "postgres://"), strings.HasPrefix(v, "postgresql://"):
		return fmt.Errorf("invalid %s %q: must be a name, not a connection URI", what, v)
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("invalid %s: contains a control character", what)
		}
	}
	return nil
}

// env builds the child's environment for a connection to dbname.
func (d *Driver) env(dbname string) (map[string]string, error) {
	env := map[string]string{
		"PGDATABASE":        dbname,
		"PGCONNECT_TIMEOUT": connectTimeoutSec,
		"PGAPPNAME":         "bunker",
	}
	host := d.cfg.Host
	if host == "" {
		switch d.cfg.Executor.Type {
		case "docker-sidecar", "auto":
			// A sidecar shares the target's network but not its unix socket.
			host = "127.0.0.1"
		}
	}
	if host != "" {
		env["PGHOST"] = host
	}
	if d.cfg.Port > 0 {
		env["PGPORT"] = strconv.Itoa(d.cfg.Port)
	}
	if d.cfg.User != "" {
		env["PGUSER"] = d.cfg.User
	}
	switch {
	case d.cfg.PasswordEnv != "":
		pw := d.getenv(d.cfg.PasswordEnv)
		if pw == "" {
			return nil, fmt.Errorf("environment variable %s (databases.%s.password_env) is not set: export it in the environment bunker runs in", d.cfg.PasswordEnv, d.name)
		}
		env["PGPASSWORD"] = pw
	case d.cfg.Passfile != "":
		env["PGPASSFILE"] = d.cfg.Passfile
	}
	return env, nil
}

// probe asks the server for its version, connecting to dbname, and returns it
// with an executor bound to that major version (docker-sidecar then runs
// postgres:<major>). It runs every time: a long-lived daemon must notice a
// server upgrade, so nothing is cached, including the executors' tool choice.
func (d *Driver) probe(ctx context.Context, dbname string) (version string, exec executor.Executor, err error) {
	env, err := d.env(dbname)
	if err != nil {
		return "", nil, err
	}
	probeExec := d.exec
	if sa, ok := d.exec.(executor.ServerAware); ok {
		probeExec = sa.ForServerMajor(0) // a fresh, unbound copy
	}
	out := &limitedBuffer{max: maxVersionOutput}
	argv := []string{
		"psql", "--no-psqlrc", "--no-password", "--quiet", "--tuples-only", "--no-align",
		"--command", "SELECT current_setting('server_version_num')",
	}
	if err := probeExec.Run(ctx, argv, env, nil, out); err != nil {
		return "", nil, fmt.Errorf("querying the server version of %q via %s: %w", d.name, probeExec.Describe(), err)
	}
	num, err := strconv.Atoi(strings.TrimSpace(out.String()))
	if err != nil || num <= 0 {
		return "", nil, fmt.Errorf("querying the server version of %q: unexpected answer %q", d.name, truncate(strings.TrimSpace(out.String()), 40))
	}
	if num < minServerNum {
		return "", nil, fmt.Errorf("%q runs PostgreSQL %s, which bunker does not support: use PostgreSQL 10 or newer", d.name, formatVersion(num))
	}
	exec = d.exec
	if sa, ok := d.exec.(executor.ServerAware); ok {
		exec = sa.ForServerMajor(num / 10000)
	}
	return formatVersion(num), exec, nil
}

// formatVersion turns server_version_num into a readable version:
// 160004 -> "16.4", 90624 -> "9.6.24".
func formatVersion(num int) string {
	if num >= 100000 {
		return fmt.Sprintf("%d.%d", num/10000, num%10000)
	}
	return fmt.Sprintf("%d.%d.%d", num/10000, num/100%100, num%100)
}

// Version implements database.Database.
func (d *Driver) Version(ctx context.Context) (string, error) {
	v, _, err := d.probe(ctx, d.cfg.Database)
	return v, err
}

// dumpArgv builds the pg_dump command line.
func dumpArgv(format string, compressed bool) []string {
	argv := []string{"pg_dump", "--no-password", "--format=" + format}
	if format == database.FormatCustom && compressed {
		argv = append(argv, "--compress=0") // bunker compresses; do not do it twice
	}
	return argv
}

// Backup implements database.Database. The dump streams to w.
func (d *Driver) Backup(ctx context.Context, opts database.BackupOptions, w io.Writer) error {
	if err := opts.Validate(); err != nil {
		return err
	}
	if w == nil {
		return errors.New("backup: no output writer")
	}
	format := opts.Format
	if format == "" {
		format = d.cfg.Format
	}
	if format == "" {
		format = database.FormatCustom
	}
	if err := (database.BackupOptions{Format: format}).Validate(); err != nil {
		return fmt.Errorf("databases.%s.format: %w", d.name, err)
	}
	version, exec, err := d.probe(ctx, d.cfg.Database)
	if err != nil {
		return err
	}
	env, err := d.env(d.cfg.Database)
	if err != nil {
		return err
	}
	if format == database.FormatPlain {
		if err := d.refuseLargeObjects(ctx, exec, env); err != nil {
			return err
		}
	}
	if err := exec.Run(ctx, dumpArgv(format, opts.Compressed), env, nil, w); err != nil {
		return fmt.Errorf("pg_dump of %q (server %s, %s format) via %s: %w", d.name, version, format, exec.Describe(), err)
	}
	return nil
}

// refuseLargeObjects stops a plain dump of a database with large objects:
// pg_dump writes its own BEGIN and COMMIT around them, so restoring such a dump
// is not all-or-nothing.
func (d *Driver) refuseLargeObjects(ctx context.Context, exec executor.Executor, env map[string]string) error {
	out := &limitedBuffer{max: maxVersionOutput}
	argv := []string{
		"psql", "--no-psqlrc", "--no-password", "--quiet", "--tuples-only", "--no-align",
		"--command", "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_largeobject_metadata)",
	}
	if err := exec.Run(ctx, argv, env, nil, out); err != nil {
		return fmt.Errorf("looking for large objects in %q via %s: %w", d.name, exec.Describe(), err)
	}
	if strings.TrimSpace(out.String()) != "f" {
		return fmt.Errorf("%q has large objects, which a plain dump cannot restore all-or-nothing: use format custom (databases.%s.format or --format custom)", d.name, d.name)
	}
	return nil
}

// Restore implements database.Database.
func (d *Driver) Restore(ctx context.Context, opts database.RestoreOptions, r io.Reader, f detect.Format) error {
	if err := opts.Validate(f); err != nil {
		return err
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

	var argv []string
	connectDB := target
	targetDesc := fmt.Sprintf("database %q", target)
	input := r
	switch f {
	case detect.PostgresCustom:
		if opts.Jobs > 1 {
			return fmt.Errorf("invalid jobs %d: parallel restore needs a seekable file, but bunker streams the dump and never writes temporary files; restore with 1 job", opts.Jobs)
		}
		if opts.Create && opts.TargetDB != "" {
			return errors.New("create restores into the database name stored in the dump, so it cannot be combined with a target database: drop one of them")
		}
		if opts.Create && opts.Clean {
			return errors.New("clean with create would drop the database named inside the archive, which bunker cannot check while streaming: drop that database yourself, then restore with create only")
		}
		argv = []string{"pg_restore", "--no-password", "--exit-on-error"}
		if opts.Create {
			argv = append(argv, "--create")
			connectDB = maintenanceDB
			targetDesc = "the database stored in the archive"
		} else {
			argv = append(argv, "--single-transaction") // all or nothing: never a half-restored database
		}
		if opts.Clean {
			argv = append(argv, "--clean", "--if-exists")
		}
		argv = append(argv, "--dbname="+connectDB)
	case detect.PlainSQL:
		if opts.Clean || opts.Create {
			return errors.New("clean and create only apply to the custom format: for a plain dump, add DROP/CREATE statements when dumping")
		}
		// Always one transaction (opts.SingleTransaction is therefore implied).
		// Not psql --single-transaction: that commits at any end of input, and a
		// cancelled or broken stream looks like one. COMMIT is only sent once the
		// whole dump, ending in pg_dump's marker, has been read.
		argv = []string{"psql", "--no-psqlrc", "--no-password", "--quiet", "--set=ON_ERROR_STOP=1", "--file=-"}
		input = io.MultiReader(strings.NewReader("BEGIN;\n"), database.RequireTrailer(r, completeMarker, errTruncatedPlain), strings.NewReader("\nCOMMIT;\n"))
	default:
		return fmt.Errorf("cannot restore a %q stream into postgres: decrypt and decompress it first", f)
	}

	version, exec, err := d.probe(ctx, connectDB)
	if err != nil {
		return err
	}
	env, err := d.env(connectDB)
	if err != nil {
		return err
	}
	if err := exec.Run(ctx, argv, env, input, io.Discard); err != nil {
		return fmt.Errorf("%s into %s (server %s) via %s: %w", argv[0], targetDesc, version, exec.Describe(), err)
	}
	return nil
}

// limitedBuffer collects a small answer and fails the command if it grows,
// since a version query never needs more than a few bytes.
type limitedBuffer struct {
	b   strings.Builder
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.b.Len()+len(p) > l.max {
		return 0, fmt.Errorf("unexpectedly long output (more than %d bytes)", l.max)
	}
	return l.b.Write(p)
}

func (l *limitedBuffer) String() string { return l.b.String() }

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
