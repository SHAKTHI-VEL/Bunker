// Package executor defines where database client commands such as pg_dump run.
package executor

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/registry"
)

// Executor runs a command somewhere: on the host, in a container, in a sidecar.
type Executor interface {
	// Run runs cmd with env added to the child's environment. This is how
	// PGPASSWORD is passed: secrets never go in cmd, and env values are never
	// logged or put in errors. stdin may be nil.
	//
	// Streaming: stdout is streamed to the writer, never buffered. If writing
	// to stdout fails (for example a closed io.Pipe) or copying stdin fails,
	// Run kills the command and returns that error. Run does not close stdout.
	// Docker executors use Tty: false and demux with stdcopy.StdCopy.
	//
	// The stdout writer must return promptly once ctx is cancelled (the
	// pipeline closes its io.Pipe with the context error): Run waits for any
	// Write already in flight, so a writer that blocks forever blocks Run.
	//
	// Cancellation: when ctx is cancelled Run kills the command (and removes
	// any exec or sidecar container it created) and returns an error wrapping
	// ctx.Err().
	//
	// Completion: Run returns only after the command has exited and been
	// reaped and the stdout copy has finished, so nothing writes to stdout
	// after Run returns. A Read on stdin that was already blocked may still
	// be pending; its data is dropped. A non-zero exit is always an error, even if
	// output was already written; callers must not treat partial output as a
	// complete dump.
	//
	// Errors may carry a bounded tail of stderr (at most 4 KiB). Tools can
	// echo connection details there, so implementations must strip anything
	// that looks like a password or DSN userinfo first.
	Run(ctx context.Context, cmd []string, env map[string]string,
		stdin io.Reader, stdout io.Writer) error

	// Describe names the executor for logs and manifests, for example
	// "local" or "docker-exec:orders-postgres". It must not contain
	// credentials or DSNs.
	Describe() string
}

// ServerAware is implemented by executors whose behaviour depends on the
// database server's major version. docker-sidecar uses it to pick the
// postgres image. The Postgres driver calls ForServerMajor once it knows the
// version and uses the returned executor from then on; the receiver is not
// changed.
type ServerAware interface {
	ForServerMajor(major int) Executor
}

// Toolset describes the client programs a database driver runs, for executors
// that can supply them. PostgreSQL uses ServerAware instead.
type Toolset struct {
	Image string   // repository of the official image holding the tools
	Tag   string   // its tag, normally matching the server's version
	Names []string // programs that must be on PATH for the host's own to be used
	// Reject, if not empty, rules the host's tools out when "Names[0] --version"
	// contains it: MariaDB ships its tools under the MySQL names too.
	Reject  string
	Install string // argument for scripts/install-db-client.sh
	// Loopback means the database host is unset or a loopback address. With a
	// target container, only tools sharing its network then reach it.
	Loopback bool
}

// Loopback reports whether host means "this machine" (or is unset). A socket
// directory does not count: it can be shared with a container on purpose.
func Loopback(host string) bool {
	ip := net.ParseIP(host)
	return host == "" || strings.EqualFold(host, "localhost") || (ip != nil && ip.IsLoopback())
}

// ToolsetAware is implemented by executors that can supply a Toolset
// (docker-sidecar and auto). The receiver is not changed.
type ToolsetAware interface {
	ForToolset(t Toolset) Executor
}

// ForToolset binds e to t if it can use it, and otherwise returns e.
func ForToolset(e Executor, t Toolset) Executor {
	if ta, ok := e.(ToolsetAware); ok {
		return ta.ForToolset(t)
	}
	return e
}

// Checker is implemented by executors that can cheaply confirm their target
// exists, without running anything. bunker doctor uses it.
type Checker interface {
	Check(ctx context.Context) error
}

// Factory builds an Executor from its config section.
type Factory func(cfg config.Executor) (Executor, error)

var factories = registry.New[Factory]("executor type")

// Register makes an executor type available. Call it from cmd/bunker.
func Register(typ string, f Factory) { factories.Register(typ, f) }

// Types lists the registered executor types, sorted.
func Types() []string { return factories.Names() }

// New builds the executor for cfg.Type.
func New(cfg config.Executor) (Executor, error) {
	f, err := factories.Get(cfg.Type)
	if err != nil {
		return nil, err
	}
	e, err := f(cfg)
	if err != nil {
		return nil, fmt.Errorf("creating %s executor: %w", cfg.Type, err)
	}
	if e == nil {
		return nil, fmt.Errorf("creating %s executor: factory returned no executor", cfg.Type)
	}
	return e, nil
}
