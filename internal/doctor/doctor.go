package doctor

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"time"

	"github.com/YOUR_ORG/bunker/internal/crypto"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/database"
	"github.com/YOUR_ORG/bunker/internal/executor"
	"github.com/YOUR_ORG/bunker/internal/executor/executil"
	"github.com/YOUR_ORG/bunker/internal/pgtools"
	"github.com/YOUR_ORG/bunker/internal/storage"
)

const (
	checkTimeout   = 30 * time.Second
	cleanupTimeout = 10 * time.Second
)

// Docker is what doctor needs from Docker.
type Docker interface {
	Ping(ctx context.Context, dockerHost string) error
	// Target finds the running container named by cfg.Container or cfg.Label.
	Target(ctx context.Context, cfg config.Executor) error
	// Strays lists stopped bunker.sidecar containers left by an earlier crash.
	Strays(ctx context.Context, dockerHost string) ([]string, error)
}

// Deps are the outside world. Zero fields use the real thing (see DefaultDeps).
type Deps struct {
	NewExecutor func(cfg config.Executor) (executor.Executor, error)
	NewDatabase func(name string, cfg config.Database, e executor.Executor) (database.Database, error)
	NewStorage  func(name string, cfg config.Storage) (storage.Storage, error)
	// DatabaseTypes and StorageTypes list what is built in; types not listed
	// are reported as skipped, not failed.
	DatabaseTypes func() []string
	StorageTypes  func() []string
	FindTools     func(ctx context.Context, serverMajor int, binDir string) (*pgtools.Tools, error)
	Docker        Docker
	Getenv        func(string) string
	Stat          func(string) (fs.FileInfo, error)
	// ParseRecipient checks one age recipient. Nil means age support is not
	// built in yet, and the recipient check is skipped.
	ParseRecipient func(string) error
	GOOS           string
}

// DefaultDeps returns the real dependencies.
func DefaultDeps() Deps {
	return Deps{
		NewExecutor:    executor.New,
		NewDatabase:    database.New,
		NewStorage:     storage.New,
		DatabaseTypes:  database.Types,
		StorageTypes:   storage.Types,
		FindTools:      pgtools.Find,
		Docker:         realDocker{},
		Getenv:         os.Getenv,
		Stat:           os.Stat,
		GOOS:           runtime.GOOS,
		ParseRecipient: crypto.CheckRecipient,
	}
}

// Selection limits the run. With neither set, everything is checked.
type Selection struct {
	Database string
	Storage  string
}

// Run checks cfg. A bad Selection (unknown name) is an error. Check failures
// are not: they are rows in the report; see Report.Err.
func Run(ctx context.Context, cfg *config.Config, sel Selection, deps Deps) (*Report, error) {
	if sel.Database != "" {
		if _, ok := cfg.Databases[sel.Database]; !ok {
			return nil, fmt.Errorf("unknown database %q: configured databases are %s", sel.Database, names(cfg.Databases))
		}
	}
	if sel.Storage != "" {
		if _, ok := cfg.Storages[sel.Storage]; !ok {
			return nil, fmt.Errorf("unknown storage %q: configured storages are %s", sel.Storage, names(cfg.Storages))
		}
	}
	d := &doc{deps: deps.withDefaults(), report: &Report{}}
	d.report.add(Check{Scope: "config", Name: "valid", Status: OK, Detail: "no problems found"})

	filtered := sel.Database != "" || sel.Storage != ""
	for _, name := range sortedKeys(cfg.Databases) {
		if err := ctx.Err(); err != nil { // Ctrl-C: no wall of "context canceled" rows
			return nil, err
		}
		if sel.Database != "" && sel.Database != name || sel.Database == "" && sel.Storage != "" {
			continue
		}
		d.database(ctx, name, cfg.Databases[name])
	}
	for _, name := range sortedKeys(cfg.Storages) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if sel.Storage != "" && sel.Storage != name || sel.Storage == "" && sel.Database != "" {
			continue
		}
		d.storage(ctx, name, cfg.Storages[name])
	}
	if !filtered {
		d.encryption(cfg.Encryption)
		d.signing(cfg.Signing)
	}
	return d.report, nil
}

// ConfigFailure is the report for a config that cannot be loaded or is
// invalid: nothing else can be checked until it is fixed.
func ConfigFailure(path string, err error) *Report {
	r := &Report{}
	r.add(Check{
		Scope: "config", Name: "valid", Status: Fail,
		Detail: executil.Redact(fmt.Sprintf("%s: %v", path, err), nil),
		Fix:    "edit the file and run 'bunker config validate' for the full list",
	})
	return r
}

type doc struct {
	deps   Deps
	report *Report
	// secrets are values (such as the database password) that must never
	// reach a row even if a tool echoes them without a "password=" label.
	secrets map[string]string
}

func (d Deps) withDefaults() Deps {
	def := DefaultDeps()
	if d.NewExecutor == nil {
		d.NewExecutor = def.NewExecutor
	}
	if d.NewDatabase == nil {
		d.NewDatabase = def.NewDatabase
	}
	if d.NewStorage == nil {
		d.NewStorage = def.NewStorage
	}
	if d.DatabaseTypes == nil {
		d.DatabaseTypes = def.DatabaseTypes
	}
	if d.StorageTypes == nil {
		d.StorageTypes = def.StorageTypes
	}
	if d.FindTools == nil {
		d.FindTools = def.FindTools
	}
	if d.Docker == nil {
		d.Docker = def.Docker
	}
	if d.Getenv == nil {
		d.Getenv = def.Getenv
	}
	if d.Stat == nil {
		d.Stat = def.Stat
	}
	if d.GOOS == "" {
		d.GOOS = def.GOOS
	}
	return d
}

func (d *doc) add(scope, name string, s Status, detail, fix string) *Check {
	d.report.add(Check{Scope: scope, Name: name, Status: s, Detail: executil.Redact(detail, d.secrets), Fix: fix})
	return &d.report.Checks[len(d.report.Checks)-1]
}

// ---- databases ---------------------------------------------------------------

var majorRe = regexp.MustCompile(`\d+`)

func (d *doc) database(ctx context.Context, name string, cfg config.Database) {
	scope := "db:" + name
	d.secrets = nil
	if cfg.PasswordEnv != "" {
		d.secrets = map[string]string{"PGPASSWORD": d.deps.Getenv(cfg.PasswordEnv)}
	}
	defer func() { d.secrets = nil }()
	d.password(scope, cfg)

	serverMajor := d.reachable(ctx, scope, name, cfg)
	// The client tool search is for PostgreSQL; for the others "reachable" runs the tool.
	if cfg.Type != "postgres" {
		switch cfg.Executor.Type {
		case "local":
			return
		case "auto":
			// Docker only matters if the host's tools did not reach the server.
			if serverMajor == 0 && (cfg.Executor.Container != "" || cfg.Executor.Label != "") {
				d.docker(ctx, scope, cfg.Executor)
			}
			return
		}
	}

	switch cfg.Executor.Type {
	case "local":
		d.tools(ctx, scope, serverMajor, cfg.Executor, false)
	case "auto":
		if (cfg.Executor.Container != "" || cfg.Executor.Label != "") && executor.Loopback(cfg.Host) {
			d.docker(ctx, scope, cfg.Executor) // auto only uses the sidecar then
			return
		}
		d.auto(ctx, scope, serverMajor, cfg.Executor)
	case "docker-exec", "docker-sidecar":
		d.docker(ctx, scope, cfg.Executor)
	case "kube-exec":
		d.kube(ctx, scope, cfg.Executor)
	}
}

// password checks that a password is available, without ever printing it.
func (d *doc) password(scope string, cfg config.Database) {
	switch {
	case cfg.PasswordEnv != "":
		if d.deps.Getenv(cfg.PasswordEnv) == "" {
			d.add(scope, "password", Warn, "environment variable "+cfg.PasswordEnv+" is not set or empty",
				"export "+cfg.PasswordEnv+"=... in the environment bunker runs in")
			return
		}
		d.add(scope, "password", OK, "read from environment variable "+cfg.PasswordEnv, "")
	case cfg.Passfile != "":
		d.keyFile(scope, "passfile", cfg.Passfile, "libpq ignores a passfile that others can read")
	default:
		d.add(scope, "password", Skip, "no password_env or passfile set; relying on trust or peer authentication", "")
	}
}

// reachable asks the server for its version and returns its major (0 if unknown).
func (d *doc) reachable(ctx context.Context, scope, name string, cfg config.Database) int {
	if !slices.Contains(d.deps.DatabaseTypes(), cfg.Type) {
		d.add(scope, "reachable", Skip, fmt.Sprintf("the %s driver is not built in yet", cfg.Type), "")
		return 0
	}
	exec, err := d.deps.NewExecutor(cfg.Executor)
	if err != nil {
		d.add(scope, "reachable", Fail, err.Error(), "check the executor section of this database")
		return 0
	}
	db, err := d.deps.NewDatabase(name, cfg, exec)
	if err != nil {
		d.add(scope, "reachable", Fail, err.Error(), "check this database's settings")
		return 0
	}
	cctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	v, err := db.Version(cctx)
	if err != nil {
		c := d.add(scope, "reachable", Fail, err.Error(), "check host, port, user and password, and that the server accepts connections from here")
		if _, ok := pgtools.AsMissingDependency(err); ok {
			c.Fix = "see the client tools row below for the fixes"
			c.dependency = cfg.Executor.Type != "auto" // auto may still fall back to Docker
		}
		return 0
	}
	d.add(scope, "reachable", OK, "server version "+v+" via "+exec.Describe(), "")
	if m := majorRe.FindString(v); m != "" {
		n, _ := strconv.Atoi(m)
		return n
	}
	return 0
}

// tools checks local client tools. With softFail, a failure is a warning.
func (d *doc) tools(ctx context.Context, scope string, serverMajor int, cfg config.Executor, softFail bool) bool {
	cctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	t, err := d.deps.FindTools(cctx, serverMajor, cfg.PgBinDir)
	if err == nil {
		detail := fmt.Sprintf("pg_dump, pg_restore and psql %s in %s", t.Version, t.Dir)
		if serverMajor == 0 {
			detail += " (server version unknown, so compatibility is not confirmed)"
		}
		d.add(scope, "client tools", OK, detail, "")
		return true
	}
	status := Fail
	if softFail {
		status = Warn
	}
	fix := "install matching client tools: ./scripts/install-pg-client.sh <major> (run it yourself, with sudo on Linux)"
	detail := firstLine(err.Error())
	if dep, ok := pgtools.AsMissingDependency(err); ok {
		if dep.ServerMajor == 0 { // the server was unreachable, so its version is unknown
			detail = "no pg_dump, pg_restore and psql found"
			fix = "install client tools for your server's major version: ./scripts/install-pg-client.sh <major> (run it yourself, with sudo on Linux)"
		} else {
			fix = dep.Fixes()[0]
		}
	}
	c := d.add(scope, "client tools", status, detail, fix)
	c.dependency = status == Fail
	return false
}

// auto: local tools are preferred; Docker is the fallback.
func (d *doc) auto(ctx context.Context, scope string, serverMajor int, cfg config.Executor) {
	if d.tools(ctx, scope, serverMajor, cfg, true) {
		return
	}
	if !d.docker(ctx, scope, cfg) {
		// Neither works: the tools row was only a warning, so make the outcome a failure.
		c := d.add(scope, "executor auto", Fail,
			"no usable local client tools and no usable Docker target, so no backup can run",
			"fix either the client tools row or the Docker rows")
		c.dependency = true
		return
	}
	d.add(scope, "executor auto", OK, "will fall back to docker-sidecar", "")
}

// kube checks that the target pod and container can be found.
func (d *doc) kube(ctx context.Context, scope string, cfg config.Executor) {
	cctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	e, err := d.deps.NewExecutor(cfg)
	if err == nil {
		c, ok := e.(executor.Checker)
		if !ok {
			return
		}
		err = c.Check(cctx)
	}
	if err != nil {
		d.add(scope, "kubernetes pod", Fail, firstLine(err.Error()),
			"check the kubeconfig, executor.namespace, executor.pod or executor.label, and RBAC (get/list pods, get/create pods/exec)").dependency = true
		return
	}
	d.add(scope, "kubernetes pod", OK, "pod found and running", "")
}

// docker checks the daemon, the target container and leftover sidecars.
func (d *doc) docker(ctx context.Context, scope string, cfg config.Executor) bool {
	cctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	if cfg.Container == "" && cfg.Label == "" {
		d.add(scope, "docker target", Fail, "no executor.container or executor.label set",
			"set executor.container (or executor.label) to the database's container").dependency = true
		return false
	}
	if err := d.deps.Docker.Ping(cctx, cfg.DockerHost); err != nil {
		d.add(scope, "docker", Fail, firstLine(err.Error()),
			"start Docker, or fix executor.docker_host / DOCKER_HOST").dependency = true
		return false
	}
	d.add(scope, "docker", OK, "daemon reachable", "")
	if err := d.deps.Docker.Target(cctx, cfg); err != nil {
		d.add(scope, "docker target", Fail, firstLine(err.Error()), "check executor.container or executor.label").dependency = true
		return false
	}
	d.add(scope, "docker target", OK, "container found and running", "")

	if cfg.Type == "docker-exec" {
		return true
	}
	if strays, err := d.deps.Docker.Strays(cctx, cfg.DockerHost); err == nil && len(strays) > 0 {
		d.add(scope, "leftover sidecars", Warn,
			fmt.Sprintf("%d stopped sidecar container(s) from an earlier run: %v", len(strays), strays),
			"docker rm -f "+joinArgs(strays))
	}
	return true
}

// ---- storage -----------------------------------------------------------------

func (d *doc) storage(ctx context.Context, name string, cfg config.Storage) {
	scope := "storage:" + name
	if !slices.Contains(d.deps.StorageTypes(), cfg.Type) {
		d.add(scope, "writable", Skip, fmt.Sprintf("the %s backend is not built in yet", cfg.Type), "")
		return
	}
	st, err := d.deps.NewStorage(name, cfg)
	if err != nil {
		d.add(scope, "writable", Fail, err.Error(), "check this storage's settings")
		return
	}
	cctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()

	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		d.add(scope, "writable", Fail, err.Error(), "")
		return
	}
	key := storage.ProbePrefix + hex.EncodeToString(b[:]) + storage.ProbeSuffix
	// Deletes must not depend on the check's own deadline having room left.
	dctx, dcancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer dcancel()
	if err := st.Put(cctx, key, bytes.NewReader([]byte("bunker doctor probe"))); err != nil {
		detail := "cannot write a probe object: " + err.Error()
		// A timeout or dropped connection can happen after the store committed it.
		if derr := st.Delete(dctx, key); derr != nil && !errors.Is(derr, storage.ErrNotFound) {
			// Only claim a leftover if a listing confirms it: when the storage
			// is unreachable the write failed for that reason, not by leaving a probe.
			if objs, lerr := st.List(dctx, key); lerr == nil && len(objs) > 0 {
				detail += "; the probe " + key + " is left behind, remove it by hand"
			}
		}
		d.add(scope, "writable", Fail, detail,
			"check the path or bucket, its permissions and the credentials in the environment")
		return
	}
	if err := st.Delete(dctx, key); err != nil {
		d.add(scope, "writable", Fail, fmt.Sprintf("wrote probe %s but could not delete it: %v", key, err),
			"grant delete permission (retention needs it too) and remove "+key+" by hand")
		return
	}
	d.add(scope, "writable", OK, "wrote and deleted a probe object", "")
}

// ---- keys --------------------------------------------------------------------

func (d *doc) encryption(e config.Encryption) {
	if !e.Enabled {
		d.add("encryption", "enabled", Skip, "encryption is off: backups are stored unencrypted", "set encryption.enabled and encryption.recipients")
		return
	}
	if len(e.Recipients) == 0 {
		d.add("encryption", "recipients", Fail, "encryption is enabled but no recipients are configured", "add at least one age public key to encryption.recipients")
	} else if d.deps.ParseRecipient == nil {
		d.add("encryption", "recipients", Skip, fmt.Sprintf("%d recipient(s) configured; age support is not built in yet, so they were not parsed", len(e.Recipients)), "")
	} else {
		bad := 0
		for i, r := range e.Recipients {
			if err := d.deps.ParseRecipient(r); err != nil {
				bad++
				d.add("encryption", fmt.Sprintf("recipient %d", i+1), Fail, err.Error(), "use an age1... public key or an ssh-ed25519/ssh-rsa public key")
			}
		}
		if bad == 0 {
			d.add("encryption", "recipients", OK, fmt.Sprintf("%d recipient(s) parse", len(e.Recipients)), "")
		}
	}
	if len(e.Recipients) < 2 {
		d.add("encryption", "break-glass", Warn, "only one recipient: losing that key loses every backup", "add an offline break-glass recipient")
	}
	if e.IdentityFile != "" {
		d.keyFile("encryption", "identity file", e.IdentityFile, "bunker refuses private keys that others can read")
	}
}

func (d *doc) signing(s config.Signing) {
	if !s.Enabled {
		d.add("signing", "enabled", Skip, "manifest signing is off", "")
		return
	}
	if s.PrivateKeyFile == "" && s.PublicKey == "" {
		d.add("signing", "keys", Fail, "signing is enabled but neither private_key_file nor public_key is set", "run 'bunker keygen' and set the keys")
		return
	}
	if s.PrivateKeyFile != "" {
		d.keyFile("signing", "private key", s.PrivateKeyFile, "bunker refuses private keys that others can read")
	} else {
		d.add("signing", "private key", Warn, "no private_key_file: this machine can verify but not sign backups", "set signing.private_key_file on machines that run backups")
	}
	if s.PublicKey != "" {
		raw, err := base64.StdEncoding.DecodeString(s.PublicKey)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			d.add("signing", "public key", Fail, "signing.public_key is not a base64 Ed25519 public key (32 bytes)", "copy the public key printed by 'bunker keygen'")
			return
		}
		d.add("signing", "public key", OK, "valid Ed25519 public key", "")
	}
}

// keyFile checks that a secret file exists and is readable by its owner only.
func (d *doc) keyFile(scope, name, path, why string) {
	fi, err := d.deps.Stat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		d.add(scope, name, Fail, path+" does not exist", "create it, or fix the path in the config")
	case err != nil:
		d.add(scope, name, Fail, fmt.Sprintf("cannot read %s: %v", path, err), "check the path and its permissions")
	case !fi.Mode().IsRegular():
		d.add(scope, name, Fail, path+" is not a regular file", "point the config at the key file itself")
	case d.deps.GOOS == "windows":
		d.add(scope, name, Skip, path+" exists; file permissions are not checked on Windows", "restrict the file to your account in its Properties > Security")
	case fi.Mode().Perm()&0o077 != 0:
		d.add(scope, name, Fail, fmt.Sprintf("%s has mode %04o; %s", path, fi.Mode().Perm(), why), "chmod 600 "+path)
	case fi.Mode().Perm()&0o400 == 0:
		d.add(scope, name, Fail, fmt.Sprintf("%s has mode %04o, so its owner cannot read it", path, fi.Mode().Perm()), "chmod 600 "+path)
	default:
		d.add(scope, name, OK, path+" is readable by its owner only", "")
	}
}

// ---- helpers -----------------------------------------------------------------

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func names[V any](m map[string]V) string {
	k := sortedKeys(m)
	if len(k) == 0 {
		return "(none)"
	}
	return fmt.Sprint(k)
}

func firstLine(s string) string {
	for i, r := range s {
		if r == '\n' {
			return s[:i]
		}
	}
	return s
}

func joinArgs(a []string) string {
	var b bytes.Buffer
	for i, s := range a {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(s)
	}
	return b.String()
}
