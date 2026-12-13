// Package auto picks an executor for you: the local one when suitable
// PostgreSQL client tools are installed, otherwise a docker-sidecar. It never
// installs anything. If neither works it fails with exit code 5 and the exact
// fixes.
//
// The choice depends on the server's major version, so auto implements
// executor.ServerAware and decides on the first Run after ForServerMajor.
// Callers always pass bare tool names ("pg_dump"); when auto picks the local
// executor it replaces them with the full path found by internal/pgtools.
package auto

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/executor"
	"github.com/YOUR_ORG/bunker/internal/executor/dockerutil"
	"github.com/YOUR_ORG/bunker/internal/pgtools"
)

const dockerCheckTimeout = 5 * time.Second

// Deps are the pieces auto chooses between. cmd/bunker supplies the real
// ones, so this package imports no concrete executor.
type Deps struct {
	Local executor.Executor
	// Sidecar builds the fallback. Nil means local only: the executor still
	// finds the client tools and fails with exit 5 and the fixes if none fit.
	Sidecar func(cfg config.Executor) (executor.Executor, error)
	// Name is what Describe returns before a choice is made. Default "auto".
	Name string

	// Find and DockerReachable default to pgtools.Find and a Docker ping.
	Find            func(ctx context.Context, serverMajor int, binDir string) (*pgtools.Tools, error)
	DockerReachable func(ctx context.Context, dockerHost string) error
	// LookPath defaults to exec.LookPath. It finds non-PostgreSQL tools.
	LookPath func(name string) (string, error)
}

// Executor chooses between local and docker-sidecar.
type Executor struct {
	cfg   config.Executor
	deps  Deps
	major int               // 0 until ForServerMajor
	set   *executor.Toolset // set for MySQL, MariaDB and MongoDB

	mu     sync.Mutex
	chosen executor.Executor
	tools  *pgtools.Tools // set when local was chosen

	described atomic.Pointer[string] // Describe never waits on I/O
}

var _ executor.ServerAware = (*Executor)(nil)

// New returns an auto executor. It checks nothing until the first Run.
func New(cfg config.Executor, deps Deps) (*Executor, error) {
	if deps.Local == nil {
		return nil, errors.New("auto executor needs a local implementation")
	}
	if deps.Name == "" {
		deps.Name = "auto"
	}
	if cfg.Container != "" && cfg.Label != "" {
		return nil, errors.New("set only one of executor.container or executor.label")
	}
	if deps.Find == nil {
		deps.Find = pgtools.Find
	}
	if deps.DockerReachable == nil {
		deps.DockerReachable = dockerutil.Ping
	}
	if deps.LookPath == nil {
		deps.LookPath = exec.LookPath
	}
	return &Executor{cfg: cfg, deps: deps}, nil
}

// Factory returns an executor.Factory for type "auto".
func Factory(deps Deps) executor.Factory {
	return func(cfg config.Executor) (executor.Executor, error) { return New(cfg, deps) }
}

// ForServerMajor implements executor.ServerAware. The receiver is unchanged
// and the result decides afresh for that version.
func (e *Executor) ForServerMajor(major int) executor.Executor {
	return &Executor{cfg: e.cfg, deps: e.deps, major: major}
}

// ForToolset implements executor.ToolsetAware. In local-only mode there is
// nothing to choose, so the receiver is returned.
func (e *Executor) ForToolset(t executor.Toolset) executor.Executor {
	if e.deps.Sidecar == nil {
		return e
	}
	return &Executor{cfg: e.cfg, deps: e.deps, set: &t}
}

// Describe implements executor.Executor. After the first Run it names the
// executor that was chosen.
func (e *Executor) Describe() string {
	if d := e.described.Load(); d != nil {
		return *d
	}
	return e.deps.Name
}

// Run implements executor.Executor.
func (e *Executor) Run(ctx context.Context, argv []string, env map[string]string,
	stdin io.Reader, stdout io.Writer) error {
	if e.deps.Sidecar == nil && len(argv) > 0 && !isPgTool(argv[0]) {
		// Local-only mode is the plain local executor for anything that is
		// not a PostgreSQL client tool: nothing to resolve.
		return e.deps.Local.Run(ctx, argv, env, stdin, stdout)
	}
	// With a target container and a loopback host, this machine's tools would
	// reach this machine's own server, so only a sidecar will do.
	loopback := env["PGHOST"] != "" && executor.Loopback(env["PGHOST"])
	if e.set != nil {
		loopback = e.set.Loopback
	}
	sidecarOnly := e.deps.Sidecar != nil && loopback && (e.cfg.Container != "" || e.cfg.Label != "")
	chosen, tools, err := e.resolve(ctx, sidecarOnly)
	if err != nil {
		return err
	}
	if tools != nil && len(argv) > 0 {
		argv = append([]string{toolPath(tools, argv[0])}, argv[1:]...)
	}
	return chosen.Run(ctx, argv, env, stdin, stdout)
}

func isPgTool(name string) bool {
	return name == "pg_dump" || name == "pg_restore" || name == "psql"
}

// toolPath maps a bare tool name to its full path; anything else is unchanged.
func toolPath(t *pgtools.Tools, name string) string {
	switch name {
	case "pg_dump":
		return t.PgDump
	case "pg_restore":
		return t.PgRestore
	case "psql":
		return t.Psql
	}
	return name
}

// resolve decides once per successful outcome; failures are retried, since
// the user may fix them (install tools, start Docker) while a daemon runs.
func (e *Executor) resolve(ctx context.Context, sidecarOnly bool) (executor.Executor, *pgtools.Tools, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.chosen != nil {
		return e.chosen, e.tools, nil
	}
	if sidecarOnly {
		s, err := e.sidecar(ctx)
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		if err != nil {
			return nil, nil, &targetError{reason: err.Error()}
		}
		slog.Info("executor auto: using docker-sidecar, the only way to the target container", "executor", s.Describe())
		e.choose(s, nil)
		return e.chosen, nil, nil
	}
	if e.set != nil {
		return e.resolveToolset(ctx)
	}

	tools, findErr := e.deps.Find(ctx, e.major, e.cfg.PgBinDir)
	if findErr == nil {
		slog.Info("executor auto: using local PostgreSQL client tools", "dir", tools.Dir, "version", tools.Version)
		e.choose(e.deps.Local, tools)
		return e.chosen, e.tools, nil
	}
	if ctx.Err() != nil { // a cancelled probe looks like "not found"
		return nil, nil, ctx.Err()
	}
	missing, ok := pgtools.AsMissingDependency(findErr)
	if !ok {
		return nil, nil, fmt.Errorf("looking for PostgreSQL client tools: %w", findErr)
	}

	if e.deps.Sidecar == nil {
		if missing.ServerMajor == 0 {
			return nil, nil, &fallbackError{missing: missing}
		}
		return nil, nil, missing
	}
	fallback, err := e.sidecar(ctx)
	if ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}
	if err != nil {
		// Keep the typed error so the CLI exits with 5 and prints the fixes.
		return nil, nil, &fallbackError{missing: missing, reason: err.Error()}
	}
	slog.Info("executor auto: no suitable local client tools, using docker-sidecar", "executor", fallback.Describe())
	e.choose(fallback, nil)
	return e.chosen, nil, nil
}

// targetError means a target container is configured and only a sidecar can
// reach it, but none can be started.
type targetError struct{ reason string }

func (e *targetError) Error() string {
	return "docker-sidecar is unavailable: " + e.reason +
		"\nwith a target container and no database host, only a sidecar reaches it: fix Docker, or for a server on this machine remove executor.container/label"
}

// ExitCode is the process exit code for a missing dependency.
func (e *targetError) ExitCode() int { return 5 }

// resolveToolset is resolve for the databases other than PostgreSQL.
// shortcut: host tools are not checked against the server's version, only for
// presence and flavour; add a version check if an old client proves a problem.
func (e *Executor) resolveToolset(ctx context.Context) (executor.Executor, *pgtools.Tools, error) {
	reason := e.localUnusable(ctx)
	if ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}
	if reason == "" {
		slog.Info("executor auto: using local client tools", "tools", strings.Join(e.set.Names, ", "))
		e.choose(e.deps.Local, nil)
		return e.chosen, nil, nil
	}
	fallback, err := e.sidecar(ctx)
	if ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}
	if err != nil {
		return nil, nil, &toolsetError{set: *e.set, local: reason, sidecar: err.Error()}
	}
	slog.Info("executor auto: no suitable local client tools, using docker-sidecar", "reason", reason, "executor", fallback.Describe())
	e.choose(fallback, nil)
	return e.chosen, nil, nil
}

// localUnusable says why the host's tools cannot be used, or "" if they can.
func (e *Executor) localUnusable(ctx context.Context) string {
	for _, name := range e.set.Names {
		if _, err := e.deps.LookPath(name); err != nil {
			return name + " is not installed"
		}
	}
	if e.set.Reject == "" {
		return ""
	}
	var out strings.Builder
	if err := e.deps.Local.Run(ctx, []string{e.set.Names[0], "--version"}, nil, nil, &out); err != nil {
		return e.set.Names[0] + " does not run"
	}
	if strings.Contains(out.String(), e.set.Reject) {
		return e.set.Names[0] + " here is the " + e.set.Reject + " one"
	}
	return ""
}

// toolsetError means neither the host nor a sidecar can supply a Toolset.
type toolsetError struct {
	set            executor.Toolset
	local, sidecar string
}

func (e *toolsetError) Error() string {
	return fmt.Sprintf("no usable %s: %s, and the docker-sidecar fallback is unavailable: %s\nrun ./scripts/install-db-client.sh %s yourself, or fix the docker-sidecar problem",
		strings.Join(e.set.Names, "/"), e.local, e.sidecar, e.set.Install)
}

// ExitCode is the process exit code for a missing dependency.
func (e *toolsetError) ExitCode() int { return 5 }

func (e *Executor) choose(x executor.Executor, tools *pgtools.Tools) {
	e.chosen, e.tools = x, tools
	d := x.Describe()
	e.described.Store(&d)
}

// fallbackError is the missing-dependency error plus why docker-sidecar could
// not take over. Unwrap keeps errors.As and the exit code 5 working.
type fallbackError struct {
	missing *pgtools.ErrMissingDependency
	reason  string
}

func (e *fallbackError) Error() string {
	if e.missing.ServerMajor == 0 {
		if e.reason == "" {
			return "no PostgreSQL client tools found\ninstall client tools for your server's major version: ./scripts/install-pg-client.sh <major>, or set executor.type: docker-sidecar"
		}
		return "no PostgreSQL client tools found, and the docker-sidecar fallback is unavailable: " + e.reason +
			"\ninstall client tools for your server's major version (./scripts/install-pg-client.sh <major>) or fix the docker-sidecar problem above"
	}
	return "docker-sidecar fallback is unavailable: " + e.reason + "\n" + e.missing.Error()
}

func (e *fallbackError) Unwrap() error { return e.missing }

func (e *Executor) sidecar(ctx context.Context) (executor.Executor, error) {
	if e.cfg.Container == "" && e.cfg.Label == "" {
		return nil, errors.New("set executor.container or executor.label so the sidecar knows whose network to join")
	}
	cctx, cancel := context.WithTimeout(ctx, dockerCheckTimeout)
	defer cancel()
	if err := e.deps.DockerReachable(cctx, e.cfg.DockerHost); err != nil {
		return nil, fmt.Errorf("%s", strings.TrimSpace(err.Error()))
	}
	sc := e.cfg
	sc.Type = "docker-sidecar"
	s, err := e.deps.Sidecar(sc)
	if err != nil {
		return nil, err
	}
	if sa, ok := s.(executor.ServerAware); ok && e.major > 0 {
		s = sa.ForServerMajor(e.major)
	}
	if e.set != nil {
		s = executor.ForToolset(s, *e.set)
	}
	return s, nil
}
